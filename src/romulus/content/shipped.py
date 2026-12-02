"""Where ROMULUS finds the content it ships with: the ATT&CK bundles (`attack`), the rule tags (`catalog`), the
indicator lists (`indicators`), the mention patterns (`mentions`), the network catalogs (`network`) and the question
engine's questions (`questions`).

A built wheel carries each of these directories inside the package, at `romulus/content/<name>` (the force-include
table in pyproject.toml). A source checkout or an editable install has them in the repository's `content/<name>`,
beside `src/`. The package copy is looked for first, so a wheel never reads a tree it was not built with. A setting
that names another directory (ROMULUS_INDICATOR_DIR, ROMULUS_MENTION_DIR) is applied by the loader that reads it.

Resolving a path never fails, so an incomplete install still imports and `romulus doctor` can name what it lacks.
Loading from a directory that is not there is an error (`require_dir`), never an empty set.
"""

from __future__ import annotations

from pathlib import Path

NAMES = ("attack", "catalog", "indicators", "mentions", "network", "questions")

_PACKAGE = Path(__file__).resolve().parent          # romulus/content, in a wheel the parent of the shipped copies
# the directory the romulus package is imported from: src/ in a checkout, site-packages in a wheel install
IMPORT_ROOT = _PACKAGE.parents[1]
_CHECKOUT = IMPORT_ROOT.parent / "content"          # a checkout's content/, beside src/


class ContentMissingError(FileNotFoundError):
    """A content directory ROMULUS reads is not there: the install is incomplete, or a setting names a wrong path."""


def shipped_dir(name: str) -> Path:
    """The shipped content directory `name`: the package's copy when it has one, else the checkout's. The path is
    returned whether or not it exists; a loader that reads it checks with `require_dir`."""
    if name not in NAMES:
        raise ValueError(f"no shipped content directory is called {name!r}")
    packaged = _PACKAGE / name
    return packaged if packaged.is_dir() else _CHECKOUT / name


def require_dir(path: Path, what: str) -> Path:
    """`path`, when it is a directory; else ContentMissingError naming `what` was looked for there."""
    path = Path(path)
    if not path.is_dir():
        raise ContentMissingError(f"{what}: the directory {path} does not exist")
    return path


def missing_shipped() -> list[str]:
    """The shipped content directories this install lacks, each named with the places it was looked for."""
    return [f"{name} (neither {_PACKAGE / name} nor {_CHECKOUT / name} exists)"
            for name in NAMES if not shipped_dir(name).is_dir()]
