"""Where a runtime keeps its badge on disk (SPEC.md §3.2).

A runtime ships its badge at :data:`BADGE_PATH` (``.sm/conformance.json``),
relative to the root of its repository or artifact.

Until 0.5.x the path was ``.nanda/conformance.json``. That path is a deprecated
alias (:data:`LEGACY_BADGE_PATHS`): a reader looks for the badge at
:data:`BADGE_PATH` first and then at each legacy path, in order. The alias is
accepted at least until the next minor version after 0.6 (0.7.0) and may be
removed after that. A writer uses :data:`BADGE_PATH` only.

The badge bytes do not depend on where the file lives, so a badge moved from the
old path to the new one verifies unchanged.
"""

from __future__ import annotations

from pathlib import Path

#: The path a runtime ships its badge at, relative to its root. Writers use this.
BADGE_PATH = ".sm/conformance.json"

#: Deprecated paths a reader still accepts, after :data:`BADGE_PATH`, in this order.
#: Accepted at least until 0.7.0.
LEGACY_BADGE_PATHS: tuple[str, ...] = (".nanda/conformance.json",)

#: Every path a reader tries, in order: the current path first, then the legacy ones.
BADGE_LOOKUP_ORDER: tuple[str, ...] = (BADGE_PATH, *LEGACY_BADGE_PATHS)


def find_badge(root: str | Path) -> Path | None:
    """The badge file under ``root``, or ``None`` if there is none.

    Tries :data:`BADGE_LOOKUP_ORDER`: ``.sm/conformance.json`` first, then the
    deprecated ``.nanda/conformance.json``. Only a regular file counts; a
    directory or a missing path at one location moves on to the next. When both
    exist the current path wins, whatever the legacy file holds.
    """
    base = Path(root)
    for relative in BADGE_LOOKUP_ORDER:
        candidate = base / relative
        if candidate.is_file():
            return candidate
    return None


def is_legacy_badge_path(path: str | Path, root: str | Path) -> bool:
    """True when ``path`` is one of the deprecated locations under ``root``."""
    base = Path(root)
    return any(Path(path) == base / relative for relative in LEGACY_BADGE_PATHS)
