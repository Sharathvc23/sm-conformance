"""Where a runtime keeps its badge on disk (SPEC.md §3.2).

The badge path has a new name, ``.sm/conformance.json`` (:data:`BADGE_PATH`),
relative to the root of a runtime's repository or artifact. Until 0.5.x it was
``.nanda/conformance.json``, which is now deprecated (:data:`LEGACY_BADGE_PATHS`).

A reader looks for the badge at :data:`BADGE_PATH` first and then at each legacy
path, in order (:func:`find_badge`). Reading the old path is never removed: a
badge is a signed record and may be read long after it was written. A runtime that
ships the old file ships the new one next to it, with identical bytes, through the
0.7.x release line (SPEC.md §3.2, deprecation policy).

A candidate counts when it is a regular file, or a symbolic link (at the file or at
a directory above it) that resolves to a regular file inside the root. A link that
resolves outside the root is refused with :class:`BadgeLocationError`; it does not
fall through to the next path. The badge bytes do not depend on where the file
lives, so a badge moved from the old path to the new one verifies unchanged.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

#: The path a runtime ships its badge at, relative to its root.
BADGE_PATH = ".sm/conformance.json"

#: Deprecated paths a reader still accepts, after :data:`BADGE_PATH`, in this order.
LEGACY_BADGE_PATHS: tuple[str, ...] = (".nanda/conformance.json",)

#: Every path a reader tries, in order: the current path first, then the legacy ones.
BADGE_LOOKUP_ORDER: tuple[str, ...] = (BADGE_PATH, *LEGACY_BADGE_PATHS)


class BadgeLocationError(ValueError):
    """A badge path under the root is a link that resolves outside the root."""


@dataclass(frozen=True)
class BadgeLookup:
    """The outcome of looking a badge up under a root.

    ``path`` is the file that is read (``None`` when there is none). ``legacy`` says
    whether it is a deprecated path. ``others`` lists the other paths that also hold
    a badge file, and ``differs`` whether any of them has different bytes from
    ``path``: the file read wins, and a reader on another path would see another
    badge.
    """

    path: Path | None
    legacy: bool
    others: tuple[Path, ...]
    differs: bool


def _candidate(base: Path, relative: str) -> Path | None:
    """``base / relative`` if it is a badge file inside ``base``, else ``None``.

    Raises :class:`BadgeLocationError` for a link that leads outside ``base``.
    """
    candidate = base / relative
    if not (candidate.exists() or candidate.is_symlink()):
        return None
    resolved = candidate.resolve()
    if not resolved.is_relative_to(base.resolve()):
        raise BadgeLocationError(
            f"{candidate} resolves to {resolved}, outside {base}; a badge path must not "
            "be a link that leads out of the runtime's root"
        )
    return candidate if resolved.is_file() else None


def lookup_badge(root: str | Path) -> BadgeLookup:
    """Look the badge up under ``root`` (:data:`BADGE_LOOKUP_ORDER`, new path first).

    Every path is examined, so that a link out of the root at any of them is
    refused (:class:`BadgeLocationError`) and a second badge with other bytes is
    reported (``differs``).
    """
    base = Path(root)
    found = [(rel, p) for rel in BADGE_LOOKUP_ORDER if (p := _candidate(base, rel)) is not None]
    if not found:
        return BadgeLookup(None, False, (), False)
    (first_rel, first), rest = found[0], found[1:]
    data = first.read_bytes()
    others = tuple(p for _, p in rest)
    return BadgeLookup(
        path=first,
        legacy=first_rel in LEGACY_BADGE_PATHS,
        others=others,
        differs=any(p.read_bytes() != data for p in others),
    )


def find_badge(root: str | Path) -> Path | None:
    """The badge file under ``root``, or ``None`` if there is none.

    Tries :data:`BADGE_LOOKUP_ORDER`: ``.sm/conformance.json`` first, then the
    deprecated ``.nanda/conformance.json``. A directory or a missing path at one
    location moves on to the next. When both exist the current path wins, whatever
    the legacy file holds (use :func:`lookup_badge` to learn whether they differ).
    Raises :class:`BadgeLocationError` when a path is a link that resolves outside
    ``root``.
    """
    return lookup_badge(root).path


def is_legacy_badge_path(path: str | Path, root: str | Path) -> bool:
    """True when ``path`` is one of the deprecated locations under ``root``."""
    base = Path(root)
    return any(Path(path) == base / relative for relative in LEGACY_BADGE_PATHS)
