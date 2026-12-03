"""The content ROMULUS ships with (romulus.content.shipped) is found the same way from a checkout, an editable install
and a wheel install, and a missing content directory is an error and a doctor failure, never an empty set."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import textwrap
import tomllib
from pathlib import Path

import pytest

from romulus.config import Settings
from romulus.content import shipped
from romulus.doctor import check_shipped_content

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src" / "romulus"
# local working files under content/ that never ship (they are not tracked)
NEVER_SHIPPED = {"research"}


def _force_include() -> dict[str, str]:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    return dict(project["tool"]["hatch"]["build"]["targets"]["wheel"]["force-include"])


def test_every_content_directory_ships_in_the_wheel_under_the_package():
    forced = _force_include()
    on_disk = {path.name for path in (ROOT / "content").iterdir() if path.is_dir()} - NEVER_SHIPPED
    assert on_disk == set(shipped.NAMES)
    for name in shipped.NAMES:
        assert forced.get(f"content/{name}") == f"romulus/content/{name}", name
    # content/ is never forced whole: it also holds local working files
    assert not [source for source in forced if source.rstrip("/") == "content"
                or any(source.startswith(f"content/{name}") for name in NEVER_SHIPPED)]


def test_in_a_checkout_the_shipped_directories_are_the_repository_content():
    for name in shipped.NAMES:
        assert shipped.shipped_dir(name) == ROOT / "content" / name
    assert shipped.IMPORT_ROOT == ROOT / "src" and shipped.missing_shipped() == []
    with pytest.raises(ValueError, match="no shipped content directory"):
        shipped.shipped_dir("research")


def test_the_package_copy_is_looked_for_first(tmp_path, monkeypatch):
    package, checkout = tmp_path / "site" / "romulus" / "content", tmp_path / "repo" / "content"
    (package / "attack").mkdir(parents=True)
    (checkout / "attack").mkdir(parents=True)
    (checkout / "network").mkdir(parents=True)
    monkeypatch.setattr(shipped, "_PACKAGE", package)
    monkeypatch.setattr(shipped, "_CHECKOUT", checkout)
    assert shipped.shipped_dir("attack") == package / "attack"
    assert shipped.shipped_dir("network") == checkout / "network"
    assert shipped.shipped_dir("catalog") == checkout / "catalog"           # missing: the path, not an error
    missing = shipped.missing_shipped()
    assert [item.split(" ", 1)[0] for item in missing] == ["catalog", "indicators", "mentions", "questions"]
    assert str(package / "catalog") in missing[0] and str(checkout / "catalog") in missing[0]
    with pytest.raises(shipped.ContentMissingError, match="the rule tags: the directory .* does not exist"):
        shipped.require_dir(shipped.shipped_dir("catalog"), "the rule tags")


def test_no_module_finds_content_by_counting_parents():
    """Only romulus.content.shipped knows where content lives; a module that counts parents of its own file finds
    the repository in a checkout and nothing in a wheel install."""
    counted = re.compile(r"__file__.*(\.parents\[\d\]|\.parent\.parent)")
    offenders = [path.relative_to(SOURCE).as_posix() for path in SOURCE.rglob("*.py")
                 if path != SOURCE / "content" / "shipped.py" and counted.search(path.read_text(encoding="utf-8"))]
    assert offenders == []


def test_the_doctor_passes_on_the_checkout_and_fails_when_content_is_missing(tmp_path, monkeypatch):
    check = check_shipped_content(Settings(home=tmp_path))
    assert check.status == "ok", check.detail
    assert "Enterprise" in check.detail and "shipped indicators" in check.detail and "note names" in check.detail
    monkeypatch.setattr(shipped, "_PACKAGE", tmp_path / "package")
    monkeypatch.setattr(shipped, "_CHECKOUT", tmp_path / "checkout")
    check = check_shipped_content(Settings(home=tmp_path))
    assert check.status == "fail"
    assert all(f"missing shipped content: {name} (neither" in check.detail for name in shipped.NAMES)


def test_the_doctor_fails_on_an_indicator_setting_naming_a_missing_directory(tmp_path, monkeypatch):
    monkeypatch.setenv("ROMULUS_INDICATOR_DIR", str(tmp_path / "lists"))
    check = check_shipped_content(Settings(home=tmp_path))
    assert check.status == "fail" and "(ROMULUS_INDICATOR_DIR) does not exist" in check.detail
    (tmp_path / "lists").mkdir()
    check = check_shipped_content(Settings(home=tmp_path))
    assert check.status == "ok" and f"ROMULUS_INDICATOR_DIR {tmp_path / 'lists'}: 0 in 0 file(s)" in check.detail


# ---------------------------------------------------------------------------------------------------------------
# the wheel's layout: the package and its content in site-packages, no repository beside it

# The catalog is built first, before anything imports the rules, so its metadata probe runs in a child process that
# must import this same package.
PROBE = textwrap.dedent("""
    import json, sys
    from romulus.catalog import build_catalog
    probed = "romulus.detect.registry" not in sys.modules
    catalog = build_catalog()
    import romulus
    from romulus.catalog.attack import DEFAULT_ATTACK_BUNDLE, ICS_ATTACK_BUNDLE
    from romulus.catalog.browser import TAGS
    from romulus.content.mention_patterns import SHIPPED_DIR
    from romulus.detect.indicators import indicator_dir
    from romulus.detect.service_catalog import CATALOG_PATH
    from romulus.doctor import Settings, check_shipped_content
    paths = [romulus.__file__, DEFAULT_ATTACK_BUNDLE, ICS_ATTACK_BUNDLE, TAGS, SHIPPED_DIR, indicator_dir(),
             CATALOG_PATH]
    check = check_shipped_content(Settings(home=sys.argv[1]))
    print(json.dumps({"paths": [str(path) for path in paths], "status": check.status, "detail": check.detail,
                      "rules": len(catalog.rules), "probed": probed, "indicator_rule": catalog.rule(
                          "ioc.indicator_match").version}))
""")


def _wheel_layout(tmp_path: Path) -> Path:
    site = tmp_path / "site-packages"
    shutil.copytree(SOURCE, site / "romulus", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    for source, destination in _force_include().items():
        shutil.copytree(ROOT / source, site / destination)
    return site


def _run(site: Path, *args: str) -> subprocess.CompletedProcess:
    environment = {key: value for key, value in os.environ.items()
                   if key not in ("ROMULUS_MENTION_DIR", "ROMULUS_INDICATOR_DIR")}
    environment["PYTHONPATH"] = str(site)
    # run outside the repository, so nothing can be found beside it
    return subprocess.run([sys.executable, "-B", *args], capture_output=True, text=True, env=environment,
                          cwd=site.parent, check=False, timeout=300)


def test_a_wheel_layout_finds_all_its_content_inside_the_package(tmp_path):
    site = _wheel_layout(tmp_path)
    result = _run(site, str(ROOT / "scripts" / "install_check.py"), "--app", str(site))
    assert result.returncode == 0, result.stdout + result.stderr
    assert "install check passed" in result.stdout and "[FAIL]" not in result.stdout
    (tmp_path / "home").mkdir()
    probe = _run(site, "-c", PROBE, str(tmp_path / "home"))
    assert probe.returncode == 0, probe.stderr
    found = json.loads(probe.stdout)
    assert found["status"] == "ok", found["detail"]
    assert all(Path(path).is_relative_to(site) for path in found["paths"]), found["paths"]
    # the same rules and the same indicator digest as the checkout's
    from romulus.catalog import build_catalog
    here = build_catalog()
    assert found["probed"] and found["rules"] == len(here.rules)
    assert found["indicator_rule"] == here.rule("ioc.indicator_match").version
    # without one of its content directories the same install fails its checks and its doctor, never loads empty
    shutil.rmtree(site / "romulus" / "content" / "network")
    result = _run(site, str(ROOT / "scripts" / "install_check.py"), "--app", str(site))
    assert result.returncode == 1 and "[FAIL] network: FileNotFoundError" in result.stdout
    probe = _run(site, "-c", PROBE, str(tmp_path / "home"))
    assert probe.returncode == 0, probe.stderr
    found = json.loads(probe.stdout)
    assert found["status"] == "fail" and "missing shipped content: network (neither" in found["detail"]
