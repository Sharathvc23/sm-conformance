"""Where the badge lives on disk (SPEC.md §3.2): ``.sm/conformance.json``, with
the deprecated ``.nanda/conformance.json`` still accepted on input.

Assumptions under test: a reader tries the current path first and the legacy
path second; only a regular file counts; the badge bytes do not depend on where
the file lives. Ways to get a wrong answer without an exception: preferring the
legacy file when both exist, accepting a directory named ``conformance.json``,
or reporting a directory with no badge as a verified badge.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sm_conformance import (
    BADGE_LOOKUP_ORDER,
    BADGE_PATH,
    LEGACY_BADGE_PATHS,
    BadgeLocationError,
    find_badge,
    lookup_badge,
)
from sm_conformance.cli import main as verify_badge_main

FIXTURES = Path(__file__).parent / "fixtures"
LEGACY = ".nanda/conformance.json"


def _envelope_bytes(vector: str) -> bytes:
    """The badge file a runtime would ship: the vector's envelope, as JSON."""
    doc = json.loads((FIXTURES / f"{vector}.json").read_text(encoding="utf-8"))
    return json.dumps(doc["envelope"], indent=2).encode("utf-8")


VALID = _envelope_bytes("valid-signed-badge")
FAILING = _envelope_bytes("failing-run")


def _place(root: Path, relative: str, content: bytes) -> Path:
    target = root / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content)
    return target


# ── the names ──────────────────────────────────────────────────────────


def test_paths_and_order() -> None:
    assert BADGE_PATH == ".sm/conformance.json"
    assert LEGACY_BADGE_PATHS == (LEGACY,)
    assert BADGE_LOOKUP_ORDER == (BADGE_PATH, LEGACY)


# ── find_badge: boundary and sad paths first ───────────────────────────


def test_empty_root_has_no_badge(tmp_path: Path) -> None:
    assert find_badge(tmp_path) is None


def test_missing_root_has_no_badge(tmp_path: Path) -> None:
    assert find_badge(tmp_path / "does-not-exist") is None


def test_directory_at_the_badge_path_is_not_a_badge(tmp_path: Path) -> None:
    (tmp_path / BADGE_PATH).mkdir(parents=True)
    assert find_badge(tmp_path) is None


def test_directory_at_the_new_path_falls_through_to_the_legacy_file(tmp_path: Path) -> None:
    (tmp_path / BADGE_PATH).mkdir(parents=True)
    legacy = _place(tmp_path, LEGACY, VALID)
    assert find_badge(tmp_path) == legacy


def test_new_path_wins_over_legacy_path(tmp_path: Path) -> None:
    new = _place(tmp_path, BADGE_PATH, VALID)
    _place(tmp_path, LEGACY, FAILING)
    assert find_badge(tmp_path) == new


def test_legacy_path_alone_is_found(tmp_path: Path) -> None:
    legacy = _place(tmp_path, LEGACY, VALID)
    assert find_badge(tmp_path) == legacy


def test_new_path_alone_is_found(tmp_path: Path) -> None:
    new = _place(tmp_path, BADGE_PATH, VALID)
    assert find_badge(str(tmp_path)) == new


# ── the CLI given a runtime root ───────────────────────────────────────


def test_cli_directory_without_badge_is_a_read_failure(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert verify_badge_main([str(tmp_path)]) == 2
    err = capsys.readouterr().err
    assert err.startswith("FAIL: cannot read")
    assert BADGE_PATH in err and LEGACY in err


def test_cli_prefers_new_path_even_when_legacy_file_would_fail(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _place(tmp_path, BADGE_PATH, VALID)
    _place(tmp_path, LEGACY, FAILING)
    assert verify_badge_main([str(tmp_path)]) == 0
    captured = capsys.readouterr()
    assert captured.out.startswith("OK")
    assert "deprecated" not in captured.err
    # Which badge was read, and that the other one differs, is reported.
    assert f"badge read from {tmp_path / BADGE_PATH}" in captured.err
    assert "warning:" in captured.err and "different bytes" in captured.err


def test_cli_reads_legacy_path_and_says_it_is_deprecated(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _place(tmp_path, LEGACY, VALID)
    assert verify_badge_main([str(tmp_path)]) == 0
    captured = capsys.readouterr()
    assert captured.out.startswith("OK")
    assert "deprecated path" in captured.err and BADGE_PATH in captured.err


def test_cli_legacy_failing_badge_still_fails(tmp_path: Path) -> None:
    _place(tmp_path, LEGACY, FAILING)
    assert verify_badge_main([str(tmp_path)]) == 1


def test_same_badge_bytes_verify_at_either_path(tmp_path: Path) -> None:
    """Moving the file does not change the badge: the same bytes verify at both
    locations, and as a plain file argument."""
    new_root, old_root = tmp_path / "new", tmp_path / "old"
    new = _place(new_root, BADGE_PATH, VALID)
    old = _place(old_root, LEGACY, VALID)
    assert new.read_bytes() == old.read_bytes() == VALID
    assert verify_badge_main([str(new_root)]) == 0
    assert verify_badge_main([str(old_root)]) == 0
    assert verify_badge_main([str(new)]) == 0
    assert verify_badge_main([str(old)]) == 0


# ── which badge, and links out of the root ─────────────────────────────


def test_lookup_reports_identical_and_differing_badges(tmp_path: Path) -> None:
    new = _place(tmp_path, BADGE_PATH, VALID)
    old = _place(tmp_path, LEGACY, VALID)
    found = lookup_badge(tmp_path)
    assert (found.path, found.legacy, found.others, found.differs) == (new, False, (old,), False)
    old.write_bytes(FAILING)
    assert lookup_badge(tmp_path).differs is True
    new.unlink()
    found = lookup_badge(tmp_path)
    assert (found.path, found.legacy, found.others, found.differs) == (old, True, (), False)


def test_cli_identical_badges_give_no_warning(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _place(tmp_path, BADGE_PATH, VALID)
    _place(tmp_path, LEGACY, VALID)
    assert verify_badge_main([str(tmp_path)]) == 0
    err = capsys.readouterr().err
    assert f"badge read from {tmp_path / BADGE_PATH}" in err
    assert "warning:" not in err


@pytest.mark.parametrize("relative", [BADGE_PATH, LEGACY])
def test_file_link_out_of_the_root_is_refused(tmp_path: Path, relative: str) -> None:
    outside = tmp_path / "outside.json"
    outside.write_bytes(VALID)
    root = tmp_path / "root"
    link = root / relative
    link.parent.mkdir(parents=True)
    link.symlink_to(outside)
    with pytest.raises(BadgeLocationError, match="outside"):
        find_badge(root)


def test_directory_link_out_of_the_root_is_refused(tmp_path: Path) -> None:
    outside = tmp_path / "elsewhere"
    _place(outside, "conformance.json", VALID)
    root = tmp_path / "root"
    root.mkdir()
    (root / ".sm").symlink_to(outside, target_is_directory=True)
    with pytest.raises(BadgeLocationError):
        find_badge(root)


def test_link_out_at_the_legacy_path_is_refused_even_when_the_new_path_is_fine(
    tmp_path: Path,
) -> None:
    outside = tmp_path / "outside.json"
    outside.write_bytes(VALID)
    root = tmp_path / "root"
    _place(root, BADGE_PATH, VALID)
    (root / ".nanda").mkdir()
    (root / LEGACY).symlink_to(outside)
    with pytest.raises(BadgeLocationError):
        lookup_badge(root)


def test_dangling_link_out_of_the_root_is_refused(tmp_path: Path) -> None:
    root = tmp_path / "root"
    (root / ".sm").mkdir(parents=True)
    (root / BADGE_PATH).symlink_to(tmp_path / "missing.json")
    with pytest.raises(BadgeLocationError):
        find_badge(root)


def test_link_inside_the_root_is_followed(tmp_path: Path) -> None:
    target = _place(tmp_path, "artifacts/badge.json", VALID)
    (tmp_path / ".sm").mkdir()
    (tmp_path / BADGE_PATH).symlink_to(target)
    assert find_badge(tmp_path) == target.resolve()
    assert lookup_badge(tmp_path).candidate == tmp_path / BADGE_PATH


def test_cli_link_out_of_the_root_exits_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    outside = tmp_path / "outside.json"
    outside.write_bytes(VALID)
    root = tmp_path / "root"
    (root / ".sm").mkdir(parents=True)
    (root / BADGE_PATH).symlink_to(outside)
    assert verify_badge_main([str(root)]) == 2
    err = capsys.readouterr().err
    assert err.startswith("FAIL: cannot read") and "outside" in err


# ── read once, bounded, no traceback ───────────────────────────────────


def test_lookup_returns_the_bytes_it_read(tmp_path: Path) -> None:
    new = _place(tmp_path, BADGE_PATH, VALID)
    found = lookup_badge(tmp_path)
    assert found.data == VALID
    assert found.path == new.resolve()
    assert found.candidate == new


def test_link_swapped_after_lookup_changes_nothing(tmp_path: Path) -> None:
    """The bytes are read during the lookup; a link swapped afterwards is never
    followed by anything that verifies the badge."""
    root, outside = tmp_path / "root", tmp_path / "outside.json"
    outside.write_bytes(FAILING)
    _place(root, LEGACY, VALID)
    (root / ".sm").mkdir()
    (root / BADGE_PATH).symlink_to(Path("..") / LEGACY)
    found = lookup_badge(root)
    (root / BADGE_PATH).unlink()
    (root / BADGE_PATH).symlink_to(outside)
    assert found.data == VALID


@pytest.mark.parametrize("swap", ["file-link", "parent-dir"])
def test_swap_between_check_and_open_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, swap: str
) -> None:
    """A swap in the window between the inside-root check and the open is caught:
    after the open, the path is resolved again and must name the opened file."""
    import os

    from sm_conformance import location

    root, elsewhere = tmp_path / "root", tmp_path / "elsewhere"
    _place(elsewhere, "conformance.json", FAILING)
    _place(root, LEGACY, VALID)
    (root / ".sm").mkdir()
    if swap == "file-link":
        (root / BADGE_PATH).symlink_to(Path("..") / LEGACY)
    else:
        (root / BADGE_PATH).write_bytes(VALID)
    real_open = os.open
    done = []

    def racing_open(path: object, flags: int, *args: object) -> int:
        if not done:
            done.append(1)
            if swap == "file-link":
                (root / BADGE_PATH).unlink()
                (root / BADGE_PATH).symlink_to(elsewhere / "conformance.json")
            else:
                (root / BADGE_PATH).unlink()
                (root / ".sm").rmdir()
                (root / ".sm").symlink_to(elsewhere, target_is_directory=True)
        return real_open(path, flags, *args)  # type: ignore[arg-type]

    monkeypatch.setattr(location.os, "open", racing_open)
    with pytest.raises(BadgeLocationError):
        lookup_badge(root)


def test_link_loop_is_refused(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _place(tmp_path, LEGACY, VALID)
    (tmp_path / ".sm").mkdir()
    (tmp_path / BADGE_PATH).symlink_to("conformance.json")  # points at itself
    with pytest.raises(BadgeLocationError):
        lookup_badge(tmp_path)
    assert verify_badge_main([str(tmp_path)]) == 2
    err = capsys.readouterr().err
    assert err.startswith("FAIL: cannot read") and "Traceback" not in err


def test_unreadable_badge_is_exit_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    import os

    path = _place(tmp_path, BADGE_PATH, VALID)
    path.chmod(0)
    try:
        if os.access(path, os.R_OK):  # running as root: permissions do not apply
            pytest.skip("file permissions are not enforced for this user")
        assert verify_badge_main([str(tmp_path)]) == 2
        assert capsys.readouterr().err.startswith("FAIL: cannot read")
    finally:
        path.chmod(0o644)


@pytest.mark.parametrize("relative", [BADGE_PATH, LEGACY])
def test_oversized_badge_is_refused_at_either_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    relative: str,
) -> None:
    from sm_conformance import location

    assert location.MAX_BADGE_FILE_BYTES == 4 * 1024 * 1024
    monkeypatch.setattr(location, "MAX_BADGE_FILE_BYTES", len(VALID))
    other = LEGACY if relative == BADGE_PATH else BADGE_PATH
    _place(tmp_path, other, VALID)  # exactly at the limit: fine
    _place(tmp_path, relative, VALID + b" ")  # one byte over
    with pytest.raises(BadgeLocationError, match="larger than"):
        lookup_badge(tmp_path)
    assert verify_badge_main([str(tmp_path)]) == 2
    assert "larger than" in capsys.readouterr().err


def test_badge_at_the_limit_is_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from sm_conformance import location

    monkeypatch.setattr(location, "MAX_BADGE_FILE_BYTES", len(VALID))
    _place(tmp_path, BADGE_PATH, VALID)
    assert lookup_badge(tmp_path).data == VALID
