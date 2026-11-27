# Deploy the working tree to a Linux host over SSH and install it into the venv under the remote ROMULUS_HOME.
# Usage: powershell -File scripts/deploy.ps1 -Target <ssh-host> -RemoteHome <absolute path> [-SkipInstall]
#          [-Extras <extra>[,<extra>]] [-Force]
#   (or set ROMULUS_DEPLOY_TARGET and ROMULUS_DEPLOY_HOME instead of passing them)
#   -Extras installs optional dependency groups too, e.g. -Extras anthropic for AGENT_PROVIDER=anthropic.
#   Without it the install is the plain package, as before.
#   -Force deploys although the web UI or another romulus command runs from the remote home (see $guard below).
# Fails loudly on any step: PowerShell 5.1 does not stop on failing native commands by itself, which
# once let a stale archive be uploaded. Every deploy is stamped with the git commit it shipped.
param([switch]$SkipInstall, [string]$Target = $env:ROMULUS_DEPLOY_TARGET, [string]$RemoteHome = $env:ROMULUS_DEPLOY_HOME,
      [string]$Extras = "", [switch]$Force)
$ErrorActionPreference = "Stop"
if ($Target -notmatch '^[A-Za-z0-9@._-]+$') { throw "set -Target (an ssh host or alias) or ROMULUS_DEPLOY_TARGET" }
if ($RemoteHome -notmatch '^/[A-Za-z0-9._/-]+$') { throw "set -RemoteHome (an absolute path) or ROMULUS_DEPLOY_HOME" }
if ($Extras -notmatch '^([a-z0-9_-]+(,[a-z0-9_-]+)*)?$') { throw "-Extras takes comma-separated extra names, e.g. anthropic" }
if ($Extras -and $SkipInstall) { throw "-Extras needs an install; drop -SkipInstall" }
function Check($what) { if ($LASTEXITCODE -ne 0) { throw "deploy failed at: $what (exit $LASTEXITCODE)" } }
# the remote guard's exit status when something runs from the home and -Force was not given (EX_TEMPFAIL)
$Refused = 75

$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
# Always Windows' own bsdtar: Git Bash puts GNU tar first on PATH, and GNU tar cannot read this file list.
$tar = Join-Path $env:SystemRoot "System32\tar.exe"
if (-not (Test-Path $tar)) { throw "Windows tar not found at $tar" }

$commit = (git rev-parse --short HEAD).Trim(); Check "git rev-parse"
$dirty = if (git status --porcelain --untracked-files=no) { "+dirty" } else { "" }
$stamp = "$commit$dirty"
$tmp = Join-Path $env:TEMP "romulus-deploy.tgz"
if (Test-Path $tmp) { Remove-Item $tmp -Force }
# tracked + untracked-but-not-ignored files that exist (never .env, .venv, data)
$files = git ls-files --cached --others --exclude-standard | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf }
Check "git ls-files"
$list = Join-Path $env:TEMP "romulus-deploy.lst"
[IO.File]::WriteAllText($list, (($files -join "`n") + "`n"))
& $tar -czf $tmp -T $list; Check "tar"
if (-not (Test-Path $tmp)) { throw "deploy failed: archive was not created" }
scp -q $tmp "${Target}:/tmp/romulus-deploy.tgz"; Check "scp archive"
# Run on the host before anything there is changed: is anything running from the home? A hunt reads its modules and
# prompts when each phase starts, so code replaced under it can leave a hunt that finishes with one version's sweep
# and another version's agent code; the web UI keeps serving the code it started with. Arguments: the home, 1 to go
# ahead anyway (-Force), and the process table to read (default /proc). It looks for a live web.pid and for any
# process whose program, or the script it runs, is under <home>/venv/bin/ (a later argument that only names the
# path does not count), through /proc, else pgrep. Exit 0: nothing runs, or -Force; 75: refused, nothing changed.
$guard = @'
H="${1%/}"; FORCE="${2:-0}"; PROC="${3:-/proc}"
VENV="$H/venv/bin/"
web=""
if [ -f "$H/web.pid" ]; then
  read -r web < "$H/web.pid" 2>/dev/null || true
  case "$web" in ''|*[!0-9]*) web="" ;; esac
  if [ -n "$web" ] && ! kill -0 "$web" 2>/dev/null; then web=""; fi
fi
found=""
if [ -d "$PROC/self" ] || [ -d "$PROC/$$" ]; then
  listed=$(grep -l -a -F -- "$VENV" "$PROC"/[0-9]*/cmdline 2>/dev/null)
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    pid=${f#"$PROC"/}; pid=${pid%/cmdline}
    [ "$pid" = "$web" ] && continue
    if tr '\0' '\n' < "$f" 2>/dev/null | head -n 2 | grep -q -F -- "$VENV"; then
      found="$found
  pid $pid: $(tr '\0' ' ' < "$f" 2>/dev/null | cut -c 1-1000)"
    fi
  done <<EOF
$listed
EOF
elif command -v pgrep >/dev/null 2>&1; then
  for pid in $(pgrep -f -- "$VENV" 2>/dev/null); do
    [ "$pid" = "$web" ] && continue
    args=$(ps -o args= -p "$pid" 2>/dev/null | cut -c 1-1000)
    case "$args" in *"$VENV"*) found="$found
  pid $pid: $args" ;; esac
  done
else
  echo "warning: this host has neither /proc nor pgrep, so processes running from $H/venv cannot be looked for" >&2
fi
[ -n "$web$found" ] || exit 0
what="${web:+
  the web UI (pid $web)}$found"
if [ "$FORCE" = 1 ]; then
  echo "warning: deploying under what runs from $H, as -Force asks:$what
A running hunt may finish on mixed code. Restart the web UI afterwards: bash $H/app/scripts/web-restart.sh" >&2
  exit 0
fi
R="$H/venv/bin/romulus --env-file $H/.env"
echo "deploy refused: ROMULUS is running from $H:$what
Replacing the code under them can leave a hunt that finishes with one version's sweep and another version's agent code.
Stop running hunts ($R hunt stop <id>; $R hunt status lists them) and stop the web UI${web:+ (kill $web)}, deploy again,
then continue the hunts ($R hunt resume <id>) and restart the web UI (bash $H/app/scripts/web-restart.sh).
-Force deploys anyway. Nothing was changed." >&2
exit 75
'@
$remote = @'
set -e
STAMP="$1"; MODE="$2"; H="$3"; FORCE="$4"; EXTRAS="${5:-}"
rc=0; bash /tmp/romulus-deploy-guard.sh "$H" "$FORCE" || rc=$?
if [ "$rc" != 0 ]; then rm -f /tmp/romulus-deploy.tgz; exit "$rc"; fi
SPEC="$H/app"; if [ -n "$EXTRAS" ]; then SPEC="$H/app[$EXTRAS]"; fi
mkdir -p $H/app $H/db $H/logs $H/reports $H/cache && chmod 700 $H
rm -rf $H/app.new && mkdir $H/app.new && tar -xzf /tmp/romulus-deploy.tgz -C $H/app.new && rm -f /tmp/romulus-deploy.tgz
echo "$STAMP" > $H/app.new/DEPLOYED_COMMIT
rm -rf $H/app.old; if [ -d $H/app ]; then mv $H/app $H/app.old; fi; mv $H/app.new $H/app
[ -x $H/venv/bin/python ] || python3 -m venv $H/venv
if [ "$MODE" != "skip" ]; then $H/venv/bin/pip install -q --upgrade pip >/dev/null; $H/venv/bin/pip install -q -e "$SPEC" pytest respx; fi
echo "deployed commit $(cat $H/app/DEPLOYED_COMMIT): $(cd $H/app && ls | tr '\n' ' ')"
'@
$guardFile = Join-Path $env:TEMP "romulus-deploy-guard.sh"
[IO.File]::WriteAllText($guardFile, $guard.Replace("`r", ""))
$remoteFile = Join-Path $env:TEMP "romulus-deploy.sh"
[IO.File]::WriteAllText($remoteFile, $remote.Replace("`r", ""))
scp -q $guardFile $remoteFile "${Target}:/tmp/"; Check "scp scripts"
$mode = if ($SkipInstall) { "skip" } else { "install" }
$forced = if ($Force) { "1" } else { "0" }
ssh $Target "bash /tmp/romulus-deploy.sh $stamp $mode $RemoteHome $forced $Extras; rc=`$?; rm -f /tmp/romulus-deploy.sh /tmp/romulus-deploy-guard.sh; exit `$rc"
if ($LASTEXITCODE -eq $Refused) {
    throw "deploy refused: ROMULUS is running from $RemoteHome on $Target (named above). Nothing was changed; stop it first, or pass -Force"
}
Check "remote install"
