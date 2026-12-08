"""Where a runtime keeps its badge on disk (SPEC.md §3.2).

The badge path has a new name, ``.sm/conformance.json`` (:data:`BADGE_PATH`),
relative to the root of a runtime's repository or artifact. Until 0.5.x it was
``.nanda/conformance.json``, which is now deprecated (:data:`LEGACY_BADGE_PATHS`).

A reader looks for the badge at :data:`BADGE_PATH` first and then at each legacy
path, in order (:func:`lookup_badge`). Reading the old path is never removed: a
badge is a signed record and may be read long after it was written.

A candidate counts when it is a regular file, or a symbolic link (at the file or at
a directory above it) that resolves to a regular file inside the root. A link that
resolves outside the root, a link loop, a file larger than
:data:`MAX_BADGE_FILE_BYTES` and any other error while looking are refused with
:class:`BadgeLocationError`; they do not fall through to the next path.

The badge is read ONCE. :func:`lookup_badge` resolves the candidate, checks that it
is inside the root, opens the resolved path without following a final link,
re-resolves the candidate and checks that it still names the file that was opened
(same device and inode, still inside the root), and reads at most
:data:`MAX_BADGE_FILE_BYTES` + 1 bytes from that open file. The bytes are returned in
:attr:`BadgeLookup.data`; a caller verifies exactly those bytes and never reopens
the path, so swapping a link after the lookup changes nothing.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

#: The path a runtime ships its badge at, relative to its root.
BADGE_PATH = ".sm/conformance.json"

#: Deprecated paths a reader still accepts, after :data:`BADGE_PATH`, in this order.
LEGACY_BADGE_PATHS: tuple[str, ...] = (".nanda/conformance.json",)

#: Every path a reader tries, in order: the current path first, then the legacy ones.
BADGE_LOOKUP_ORDER: tuple[str, ...] = (BADGE_PATH, *LEGACY_BADGE_PATHS)

#: Largest badge file read, in bytes (4 MiB). A larger file at any path is refused.
MAX_BADGE_FILE_BYTES = 4 * 1024 * 1024

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_BINARY = getattr(os, "O_BINARY", 0)


class BadgeLocationError(ValueError):
    """A badge path under the root cannot be used: a link that resolves outside the
    root, a link loop, a file larger than :data:`MAX_BADGE_FILE_BYTES`, or another
    error while looking it up."""


@dataclass(frozen=True)
class BadgeLookup:
    """The outcome of looking a badge up under a root.

    ``path`` is the real file that was read: the candidate resolved, checked to be
    inside the root, with no link left in it (``None`` when there is no badge).
    ``candidate`` is the path as found under the root, for messages. ``data`` holds
    the bytes read from ``path``, once: verify these. Never reopen ``candidate``,
    which may be a link that has changed since.
    ``legacy`` says whether it is a deprecated path. ``others`` lists the other paths
    that also hold a badge file, and ``differs`` whether any of them has different
    bytes from ``data``.
    """

    path: Path | None
    candidate: Path | None
    data: bytes | None
    legacy: bool
    others: tuple[Path, ...]
    differs: bool


def _inside(resolved: Path, base_real: Path, candidate: Path, base: Path) -> None:
    if not resolved.is_relative_to(base_real):
        raise BadgeLocationError(
            f"{candidate} resolves to {resolved}, outside {base}; a badge path must not "
            "be a link that leads out of the runtime's root"
        )


def _read_candidate(base: Path, base_real: Path, relative: str) -> tuple[Path, Path, bytes] | None:
    """``(candidate, resolved, bytes)`` for a badge file at ``base / relative``, or
    ``None`` when there is none. Raises :class:`BadgeLocationError` otherwise."""
    candidate = base / relative
    try:
        if not (candidate.is_symlink() or candidate.exists()):
            return None
        resolved = candidate.resolve(strict=False)
        _inside(resolved, base_real, candidate, base)
        if not resolved.is_file():
            return None  # a directory, or a dangling link inside the root
        fd = os.open(resolved, os.O_RDONLY | _O_NOFOLLOW | _O_BINARY)
    except BadgeLocationError:
        raise
    except (OSError, RuntimeError) as exc:  # a link loop (ELOOP), permissions, ...
        raise BadgeLocationError(f"cannot look up {candidate}: {exc}") from exc
    try:
        opened = os.fstat(fd)
        # The path may have changed between the check and the open. Resolve it
        # again: it must still lead inside the root, to the very file now open.
        again = candidate.resolve(strict=True)
        _inside(again, base_real, candidate, base)
        now = os.stat(again)
        if (now.st_dev, now.st_ino) != (opened.st_dev, opened.st_ino):
            raise BadgeLocationError(f"{candidate} changed while it was being read")
        if opened.st_size > MAX_BADGE_FILE_BYTES:
            raise BadgeLocationError(f"{candidate} is larger than {MAX_BADGE_FILE_BYTES} bytes")
        chunks: list[bytes] = []
        remaining = MAX_BADGE_FILE_BYTES + 1
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 1 << 16))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if len(data) > MAX_BADGE_FILE_BYTES:
            raise BadgeLocationError(f"{candidate} is larger than {MAX_BADGE_FILE_BYTES} bytes")
        return candidate, again, data
    except BadgeLocationError:
        raise
    except (OSError, RuntimeError) as exc:
        raise BadgeLocationError(f"cannot read {candidate}: {exc}") from exc
    finally:
        os.close(fd)


def lookup_badge(root: str | Path) -> BadgeLookup:
    """Look the badge up under ``root`` (:data:`BADGE_LOOKUP_ORDER`, new path first)
    and read it once.

    Every path is examined, so that a link out of the root, a loop or an oversized
    file at any of them is refused (:class:`BadgeLocationError`) and a second badge
    with other bytes is reported (``differs``).
    """
    base = Path(root)
    if not base.exists() and not base.is_symlink():
        return BadgeLookup(None, None, None, False, (), False)  # no root, no badge
    try:
        base_real = base.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise BadgeLocationError(f"cannot look up badges under {base}: {exc}") from exc
    found: list[tuple[str, Path, Path, bytes]] = []
    for relative in BADGE_LOOKUP_ORDER:
        hit = _read_candidate(base, base_real, relative)
        if hit is not None:
            found.append((relative, *hit))
    if not found:
        return BadgeLookup(None, None, None, False, (), False)
    (first_rel, first, first_real, data), rest = found[0], found[1:]
    return BadgeLookup(
        path=first_real,
        candidate=first,
        data=data,
        legacy=first_rel in LEGACY_BADGE_PATHS,
        others=tuple(p for _, p, _, _ in rest),
        differs=any(other != data for _, _, _, other in rest),
    )


def find_badge(root: str | Path) -> Path | None:
    """The real badge file under ``root`` (resolved, inside the root), or ``None``.

    Tries :data:`BADGE_LOOKUP_ORDER`: ``.sm/conformance.json`` first, then the
    deprecated ``.nanda/conformance.json``. Raises :class:`BadgeLocationError` as
    :func:`lookup_badge` does. To verify a badge, prefer :func:`lookup_badge` and its
    ``data``, the bytes that were checked.
    """
    return lookup_badge(root).path


def is_legacy_badge_path(path: str | Path, root: str | Path) -> bool:
    """True when ``path`` is one of the deprecated locations under ``root``."""
    base = Path(root)
    return any(Path(path) == base / relative for relative in LEGACY_BADGE_PATHS)
