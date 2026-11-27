"""scripts/deploy.ps1 refuses to replace a home's code under its running web UI or a running romulus command.

The check the deploy runs on the host is the `$guard` here-string of the script. It is run here under bash against a
stand-in home and a stand-in process table (a directory of <pid>/cmdline files, or stub pgrep and ps commands), so
nothing here needs Linux, SSH or the host. The PowerShell side is checked for how it sends and calls the guard, and,
where Windows PowerShell is present, that it parses.
"""
from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

DEPLOY = Path(__file__).resolve().parents[1] / "scripts" / "deploy.ps1"
REFUSED = 75


def _here_string(name: str) -> str:
    text = DEPLOY.read_text(encoding="utf-8")
    match = re.search(rf"^\${name} = @'\r?\n(.*?)\r?\n'@\r?$", text, re.DOTALL | re.MULTILINE)
    assert match, f"${name} here-string not found in {DEPLOY.name}"
    return match.group(1).replace("\r", "") + "\n"


GUARD = _here_string("guard")
REMOTE = _here_string("remote")


def _git_usr_bins() -> list[Path]:
    bases = [os.environ.get(name) for name in ("ProgramFiles", "ProgramW6432", "LocalAppData")]
    roots = [Path(base) / "Git" for base in bases if base] + [Path(base) / "Programs" / "Git" for base in bases if base]
    git = shutil.which("git")
    if git:
        roots.append(Path(git).resolve().parents[1])
    return [root / "usr" / "bin" for root in dict.fromkeys(roots) if (root / "usr" / "bin" / "bash.exe").is_file()]


def _bash() -> str | None:
    if os.name == "nt":
        found = _git_usr_bins()
        return str(found[0] / "bash.exe") if found else None
    return shutil.which("bash")


BASH = _bash()
needs_bash = pytest.mark.skipif(BASH is None, reason="needs bash")


def _environment() -> dict[str, str]:
    environment = dict(os.environ)
    path = environment.get("PATH", "")
    if os.name == "nt":
        path = os.pathsep.join([*(str(found) for found in _git_usr_bins()), path])
        environment.update({"MSYS_NO_PATHCONV": "1", "MSYS2_ARG_CONV_EXCL": "*"})
    environment["PATH"] = path
    return environment


def posix(path: Path) -> str:
    text = Path(path).resolve().as_posix()
    return f"/{text[0].lower()}{text[2:]}" if os.name == "nt" and text[1:3] == ":/" else text


def write_script(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode())
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


class Host:
    """A stand-in host: a ROMULUS home with app and venv, a process table, and the guard script."""

    def __init__(self, tmp_path: Path):
        self.tmp = tmp_path
        self.home = tmp_path / "srv" / "romulus"
        (self.home / "app").mkdir(parents=True)
        (self.home / "venv" / "bin").mkdir(parents=True)
        self.proc = tmp_path / "proc"
        (self.proc / "self").mkdir(parents=True)
        self.guard = write_script(tmp_path / "guard.sh", GUARD)
        self.stubs = tmp_path / "stubs"

    @property
    def h(self) -> str:
        return posix(self.home)

    def process(self, pid: int, *argv: str) -> None:
        (self.proc / str(pid)).mkdir()
        (self.proc / str(pid) / "cmdline").write_bytes(b"\0".join(part.encode() for part in argv) + b"\0")

    def run(self, *, force: bool = False, proc: str | None = None, before: str = "", after: str = "",
            stubs: bool = False) -> subprocess.CompletedProcess:
        table = proc if proc is not None else posix(self.proc)
        prefix = f'PATH="{posix(self.stubs)}:$PATH"; export PATH\n' if stubs else ""
        script = (f'{prefix}{before}\n"$0" "{posix(self.guard)}" "{self.h}" {1 if force else 0} "{table}"\nrc=$?\n'
                  f'{after}\nexit $rc\n')
        return subprocess.run([BASH, "-c", script, posix(Path(BASH))], capture_output=True, text=True, timeout=120,
                              check=False, env=_environment(), cwd=str(self.tmp))


@pytest.fixture
def host(tmp_path) -> Host:
    return Host(tmp_path)


def hunt_argv(h: str, action: str = "resume", hunt: str = "h-1") -> tuple[str, ...]:
    return (f"{h}/venv/bin/python3", f"{h}/venv/bin/romulus", "--env-file", f"{h}/.env", "hunt", action, hunt)


ADVICE = ("hunt stop <id>", "hunt status lists them", "stop the web UI", "deploy again", "hunt resume <id>",
          "app/scripts/web-restart.sh", "-Force deploys anyway", "Nothing was changed")


# ---- the guard -----------------------------------------------------------------------------------------------------

@needs_bash
def test_both_scripts_are_valid_shell():
    for text in (GUARD, REMOTE):
        result = subprocess.run([BASH, "-n"], input=text, capture_output=True, text=True, timeout=60, check=False,
                                env=_environment())
        assert result.returncode == 0, result.stderr


@needs_bash
def test_nothing_running_from_the_home_lets_the_deploy_go_on(host):
    h = host.h
    host.process(11, "/usr/sbin/sshd", "-D")
    # a command that only names the venv path in a later argument, and a process of another home whose path begins
    # with this one's, are not running from this home
    host.process(12, "grep", "-F", f"{h}/venv/bin/", "notes.txt")
    host.process(13, "/usr/bin/python3", "/srv/tool.py", f"--log={h}/venv/bin/x")
    host.process(14, f"{h}-old/venv/bin/python3", f"{h}-old/venv/bin/romulus", "web")
    result = host.run()
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout == "" and result.stderr == ""


@needs_bash
@pytest.mark.parametrize("argv", [
    hunt_argv("{h}"),
    ("{h}/venv/bin/python3", "-m", "romulus.cli", "--env-file", "{h}/.env", "hunt", "start", "--start", "x"),
    ("/usr/bin/python3", "{h}/venv/bin/romulus", "--env-file", "{h}/.env", "web"),
    ("{h}/venv/bin/pip", "install", "-e", "{h}/app"),
])
def test_a_command_running_from_the_venv_refuses_the_deploy_and_says_what_and_how(host, argv):
    host.process(4242, *(part.format(h=host.h) for part in argv))
    result = host.run()
    assert result.returncode == REFUSED, result.stdout + result.stderr
    err = result.stderr
    assert f"deploy refused: ROMULUS is running from {host.h}:" in err
    assert f"pid 4242: {' '.join(argv).format(h=host.h)}" in err
    assert f"{host.h}/venv/bin/romulus --env-file {host.h}/.env hunt stop <id>" in err
    for advice in ADVICE:
        assert advice in err, advice
    assert "the web UI (pid" not in err


@needs_bash
def test_a_live_web_ui_refuses_the_deploy(host):
    held = f'sleep 60 & held=$!; echo $held > "{host.h}/web.pid"'
    result = host.run(before=held, after="kill $held 2>/dev/null")
    assert result.returncode == REFUSED, result.stdout + result.stderr
    pid = re.search(r"the web UI \(pid (\d+)\)", result.stderr)
    assert pid and f"stop the web UI (kill {pid.group(1)})" in result.stderr
    for advice in ADVICE:
        assert advice in result.stderr, advice


@needs_bash
@pytest.mark.parametrize("pid_file", ["999999999\n", "not-a-pid\n", "", "12 34\n"])
def test_a_stale_or_unreadable_pid_file_does_not_block_the_deploy(host, pid_file):
    (host.home / "web.pid").write_text(pid_file)
    result = host.run()
    assert result.returncode == 0, result.stdout + result.stderr


@needs_bash
def test_force_deploys_anyway_and_names_what_runs(host):
    host.process(4242, *hunt_argv(host.h))
    held = f'sleep 60 & held=$!; echo $held > "{host.h}/web.pid"'
    result = host.run(force=True, before=held, after="kill $held 2>/dev/null")
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"warning: deploying under what runs from {host.h}, as -Force asks:" in result.stderr
    assert "the web UI (pid " in result.stderr and "pid 4242: " in result.stderr
    assert "web-restart.sh" in result.stderr and "deploy refused" not in result.stderr


@needs_bash
def test_a_trailing_slash_on_the_home_is_the_same_home(host):
    host.process(4242, *hunt_argv(host.h))
    result = subprocess.run([BASH, "-c", f'"$0" "{posix(host.guard)}" "{host.h}/" 0 "{posix(host.proc)}"',
                             posix(Path(BASH))], capture_output=True, text=True, timeout=120, check=False,
                            env=_environment())
    assert result.returncode == REFUSED, result.stdout + result.stderr


@needs_bash
def test_without_proc_the_guard_asks_pgrep(host):
    h = host.h
    write_script(host.stubs / "pgrep", '#!/bin/sh\nprintf "202\\n203\\n"\n')
    # 202 runs a hunt; 203 has ended by the time ps is asked
    write_script(host.stubs / "ps", f'#!/bin/sh\ncase "$4" in 202) echo "{" ".join(hunt_argv(h))}" ;; esac\n')
    result = host.run(proc=posix(host.tmp / "no-proc"), stubs=True)
    assert result.returncode == REFUSED, result.stdout + result.stderr
    assert f"pid 202: {' '.join(hunt_argv(h))}" in result.stderr and "pid 203" not in result.stderr


@needs_bash
def test_without_proc_or_pgrep_the_guard_warns_and_goes_on(host):
    probe = subprocess.run([BASH, "-c", "command -v pgrep"], capture_output=True, text=True, check=False,
                           env=_environment())
    if probe.returncode == 0:
        pytest.skip("pgrep is on this machine's PATH")
    result = host.run(proc=posix(host.tmp / "no-proc"))
    assert result.returncode == 0, result.stdout + result.stderr
    assert "neither /proc nor pgrep" in result.stderr


# ---- the deploy script -----------------------------------------------------------------------------------------------

def test_the_remote_install_runs_the_guard_before_it_changes_anything():
    lines = REMOTE.splitlines()
    guard = next(index for index, line in enumerate(lines) if "/tmp/romulus-deploy-guard.sh" in line)
    assert 'FORCE="$4"; EXTRAS="${5:-}"' in lines[guard - 1]
    assert lines[guard] == 'rc=0; bash /tmp/romulus-deploy-guard.sh "$H" "$FORCE" || rc=$?'
    assert lines[guard + 1] == 'if [ "$rc" != 0 ]; then rm -f /tmp/romulus-deploy.tgz; exit "$rc"; fi'
    for change in ("mkdir -p $H/app", "tar -xzf", "mv $H/app.new $H/app", "python3 -m venv", "pip install"):
        assert guard < next(index for index, line in enumerate(lines) if change in line), change


def test_the_deploy_sends_the_guard_passes_force_and_names_a_refusal():
    text = DEPLOY.read_text(encoding="utf-8")
    assert re.search(r"param\(.*\[switch\]\$Force\)", text, re.DOTALL)
    assert 'scp -q $guardFile $remoteFile "${Target}:/tmp/"' in text
    assert re.search(r'ssh \$Target "bash /tmp/romulus-deploy.sh \$stamp \$mode \$RemoteHome \$forced \$Extras; '
                     r'rc=`\$\?; rm -f /tmp/romulus-deploy.sh /tmp/romulus-deploy-guard.sh; exit `\$rc"', text)
    assert '$forced = if ($Force) { "1" } else { "0" }' in text
    assert re.search(r"\$Refused = 75\b", text) and "if ($LASTEXITCODE -eq $Refused)" in text
    # the refusal is told apart before the generic failure check
    assert text.index("if ($LASTEXITCODE -eq $Refused)") < text.index('Check "remote install"')


POWERSHELL = shutil.which("powershell") if os.name == "nt" else None


@pytest.mark.skipif(POWERSHELL is None, reason="needs Windows PowerShell")
def test_windows_powershell_parses_the_deploy_script():
    command = ("$errors = $null; [void][System.Management.Automation.Language.Parser]::ParseFile("
               f"'{DEPLOY}', [ref]$null, [ref]$errors); "
               "if ($errors.Count) { $errors | ForEach-Object { $_.Message }; exit 1 }")
    result = subprocess.run([POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", command], capture_output=True,
                            text=True, timeout=120, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
