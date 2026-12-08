"""CLI verifier for signed conformance badges.

A thin argument parser over :func:`sm_conformance.verify.verify_badge` — every
gate lives there, so a library caller and this CLI cannot disagree.

Usage::

    sm-verify-badge <path-to-badge.json>
    sm-verify-badge <runtime-root-directory>   # finds .sm/conformance.json (SPEC.md §3.2)
    sm-verify-badge <path> --expected-suite-digest sha256:<hex>
    sm-verify-badge <path> --pq-policy pq-required --pq-trusted-key-file trusted-keys.json
    python -m sm_conformance <path>        # same thing without the console script

Post-quantum signatures (SPEC.md §16). ``--pq-trusted-key-file`` names a JSON
file that maps each signer to the ML-DSA public keys trusted **for that signer**::

    {"did:key:z6Mk...": ["z<multibase ML-DSA public key>", ...]}

A key is used only for a badge signed by the ``did:key`` it is listed under.
``--pq-pinned-key-file`` names a JSON file of pins, one key per signer::

    {"did:key:z6Mk...": {"alg": "ml-dsa-65", "kid": "sha256:<64 hex>", "pub": "z..."}}

The pins are read, never written: this command does not pin.

Every run prints the post-quantum status of the badge. A badge whose
post-quantum signature is present but was not checked is never reported with a
bare ``OK``: the first line says ``post-quantum signature present, NOT checked``
and why.

(Until 0.4.0 this module was ``sm_conformance.verify_badge``; it moved so the
module name no longer shadows the :func:`sm_conformance.verify_badge` function.)

Exit status:
    0 — badge verifies, and (if asserted) suite_digest matches
    1 — verification failed
    2 — the badge file cannot be read as JSON (not found, a directory that holds
        no badge, larger than MAX_BADGE_FILE_BYTES, not UTF-8, not JSON, nested
        too deeply), or a --pq-trusted-key-file / --pq-pinned-key-file that
        cannot be used

A directory is read as a runtime's root: the badge is looked up at
``.sm/conformance.json`` and then at the deprecated ``.nanda/conformance.json``
(:func:`sm_conformance.location.lookup_badge`). A note on stderr names the file
that was read; a warning follows when the other path holds different bytes. A
path that is a link leading outside the directory, a link loop, or a file larger
than MAX_BADGE_FILE_BYTES (4 MiB) is refused (exit 2). The badge is read once and
the bytes read are the bytes verified.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from sm_conformance.badge import VerificationError
from sm_conformance.countersign import CountersignError
from sm_conformance.location import (
    BADGE_LOOKUP_ORDER,
    BADGE_PATH,
    BadgeLocationError,
    lookup_badge,
)
from sm_conformance.location import MAX_BADGE_FILE_BYTES as _LOOKUP_MAX_BADGE_FILE_BYTES
from sm_conformance.pq import (
    MAX_PUB_CHARS,
    PQ_KEY_INLINE,
    PQ_POLICIES,
    PQ_VERIFIED,
    PQKeyResolver,
    PQUnavailableError,
    is_canonical_did_key,
    pq_issuer_key_resolver,
)
from sm_conformance.verify import DEFAULT_MAX_FUTURE_SKEW_S, BadgeVerdict, verify_badge

if TYPE_CHECKING:
    from sm_signing import BindingStore

#: Largest key file this command reads, in bytes.
MAX_KEY_FILE_BYTES = 4 * 1024 * 1024

#: Largest badge file this command reads, in bytes (4 MiB; the same limit as
#: :data:`sm_conformance.location.MAX_BADGE_FILE_BYTES`, which bounds a badge read
#: from a runtime's root directory).
MAX_BADGE_FILE_BYTES = _LOOKUP_MAX_BADGE_FILE_BYTES

_PIN_ALGS = ("ml-dsa-44", "ml-dsa-65", "ml-dsa-87")
_KID_RE = re.compile(r"sha256:[0-9a-f]{64}")


class _KeyFileError(Exception):
    """A ``--pq-trusted-key-file`` or ``--pq-pinned-key-file`` could not be used."""


class _BadgeFileError(Exception):
    """The badge file could not be read as JSON."""


def _load_badge_file(path: str) -> Any:
    """The JSON value in the badge file ``path``.

    The file is the sender's: it is bounded in size before it is parsed, and
    every way of failing to read it ends in :class:`_BadgeFileError`.
    """
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_BADGE_FILE_BYTES + 1)
    except FileNotFoundError as exc:
        raise _BadgeFileError(f"file not found: {path}") from exc
    except OSError as exc:
        raise _BadgeFileError(f"cannot read {path}: {exc.strerror or exc}") from exc
    if len(data) > MAX_BADGE_FILE_BYTES:
        raise _BadgeFileError(f"{path} is larger than {MAX_BADGE_FILE_BYTES} bytes")
    return _parse_badge_bytes(data, path)


def _parse_badge_bytes(data: bytes, path: str) -> Any:
    """The JSON value in ``data``, the bytes of the badge file ``path``."""
    try:
        return json.loads(data.decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise _BadgeFileError(f"{path} is not UTF-8 text: {exc.reason}") from exc
    except json.JSONDecodeError as exc:
        raise _BadgeFileError(f"invalid JSON: {exc}") from exc
    except RecursionError as exc:
        raise _BadgeFileError(f"invalid JSON: {path} is nested too deeply") from exc


def _load_badge(path: str) -> Any:
    """The JSON value of the badge named by the ``path`` argument.

    A file is read as given. A directory is a runtime's root: the badge is looked
    up there, ``.sm/conformance.json`` first and then the deprecated
    ``.nanda/conformance.json``, and read once by :func:`lookup_badge`. The bytes it
    returns are the ones parsed and verified; the path is never opened again, so a
    link swapped after the lookup cannot change what is verified. Which file was
    read is reported on stderr, with a warning when the other path holds a badge
    with different bytes.
    """
    if not Path(path).is_dir():
        return _load_badge_file(path)
    try:
        found = lookup_badge(path)
    except BadgeLocationError as exc:
        raise _BadgeFileError(f"cannot read {path}: {exc}") from exc
    if found.path is None or found.candidate is None or found.data is None:
        tried = " or ".join(BADGE_LOOKUP_ORDER)
        raise _BadgeFileError(f"cannot read {path}: it is a directory with no badge at {tried}")
    if found.legacy:
        print(
            f"note: badge read from the deprecated path {found.candidate}; "
            f"ship it at {BADGE_PATH} too",
            file=sys.stderr,
        )
    else:
        print(f"note: badge read from {found.candidate}", file=sys.stderr)
    if found.differs:
        others = ", ".join(str(p) for p in found.others)
        print(
            f"warning: {others} also holds a badge, with different bytes; {found.candidate} was "
            "verified. A reader that looks only at the other path sees a different badge.",
            file=sys.stderr,
        )
    return _parse_badge_bytes(found.data, str(found.candidate))


def _load_key_file(path: str, option: str) -> dict[str, Any]:
    """The JSON object in ``path``: issuer ``did:key`` -> what is held for it."""
    try:
        if Path(path).stat().st_size > MAX_KEY_FILE_BYTES:
            raise _KeyFileError(f"{path} is larger than {MAX_KEY_FILE_BYTES} bytes")
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise _KeyFileError(f"file not found: {path}") from exc
    except (OSError, ValueError, RecursionError) as exc:
        raise _KeyFileError(f"{path} is not a JSON file ({option}): {exc}") from exc
    if not isinstance(doc, dict):
        raise _KeyFileError(
            f"{path} must hold a JSON object that maps each signer's did:key to its keys "
            f"({option}); a key without a signer is trusted for nobody"
        )
    for issuer in doc:
        if not is_canonical_did_key(issuer):
            raise _KeyFileError(f"{path}: {issuer[:80]!r} is not a canonical Ed25519 did:key")
    return cast("dict[str, Any]", doc)


def _trusted_key_resolver(paths: list[str]) -> PQKeyResolver:
    """The key resolver of this invocation: for each signer, the ML-DSA public
    keys the given files list under that signer's ``did:key``.

    A key is returned only for the signer it is listed under. These are the keys
    this invocation trusts; a badge's own ``pub`` is not one.
    """
    trusted: dict[str, list[str]] = {}
    for path in paths:
        for issuer, keys in _load_key_file(path, "--pq-trusted-key-file").items():
            if not isinstance(keys, list):
                raise _KeyFileError(
                    f"{path}: the keys of {issuer} must be a list of multibase public keys"
                )
            trusted.setdefault(issuer, []).extend(keys)
    try:
        return pq_issuer_key_resolver(trusted)
    except PQUnavailableError as exc:
        raise _KeyFileError(
            "--pq-trusted-key-file needs the 'pq' extra: pip install 'sm-conformance[pq]'"
        ) from exc
    except (ValueError, TypeError) as exc:
        raise _KeyFileError(f"--pq-trusted-key-file: {exc}") from exc


@dataclass(frozen=True)
class _Pin:
    subject: str
    alg: Any
    kid: str
    first_seen: float
    pub: str | None


class _PinFileStore:
    """The pins of ``--pq-pinned-key-file``: a binding store that is only read."""

    def __init__(self, pins: dict[str, _Pin]) -> None:
        self._pins = pins

    def get(self, subject: str) -> _Pin | None:
        return self._pins.get(subject)

    def pin(self, subject: str, alg: Any, kid: str, *, pub: str | None = None) -> _Pin:
        raise RuntimeError("sm-verify-badge does not pin keys")


def _pinned_key_store(paths: list[str]) -> BindingStore:
    """The binding store of this invocation: one pinned ML-DSA key per signer.

    A pin is honoured without the ``pq`` extra too: the badge of a pinned signer
    is then rejected, because the pinned signature cannot be checked.
    """
    alg_of: Any = str
    try:
        from sm_signing import SigAlg

        alg_of = SigAlg
    except ImportError:
        pass
    pins: dict[str, _Pin] = {}
    for path in paths:
        for issuer, pin in _load_key_file(path, "--pq-pinned-key-file").items():
            if not isinstance(pin, dict) or set(pin) - {"alg", "kid", "pub"}:
                raise _KeyFileError(f'{path}: the pin of {issuer} must be {{"alg", "kid", "pub"?}}')
            alg, kid, pub = pin.get("alg"), pin.get("kid"), pin.get("pub")
            if alg not in _PIN_ALGS:
                raise _KeyFileError(f"{path}: the pin of {issuer} has no ML-DSA 'alg'")
            if not isinstance(kid, str) or _KID_RE.fullmatch(kid) is None:
                raise _KeyFileError(f"{path}: the pin of {issuer} has no 'kid' (sha256:<64 hex>)")
            if pub is not None and (not isinstance(pub, str) or len(pub) > MAX_PUB_CHARS):
                raise _KeyFileError(f"{path}: the pin of {issuer} has a 'pub' that is not a key")
            new = _Pin(issuer, alg_of(alg), kid, 0.0, pub)
            old = pins.setdefault(issuer, new)
            if (old.alg, old.kid) != (new.alg, new.kid):
                raise _KeyFileError(f"{issuer} is pinned to two different keys")
    return cast("BindingStore", _PinFileStore(pins))


def _pq_summary(verdict: BadgeVerdict, policy: str) -> tuple[str, str]:
    """``(qualifier, status line)`` for a verdict.

    ``qualifier`` goes into the first line of the output and is empty only when
    there is nothing to qualify: the badge has no post-quantum signature, or it
    has one that verified under a key this verifier trusts for the signer. A
    signature that is present and was not checked is never reported with a bare
    ``OK``.
    """
    reason = f"status={verdict.pq_status} reason={verdict.pq_reason} policy={policy}"
    if not verdict.pq_present:
        return "", f"post-quantum signature: none ({reason})"
    if verdict.pq_status != PQ_VERIFIED:
        why = f"{verdict.pq_reason} under policy {policy}"
        return (
            f" (Ed25519 signature only; post-quantum signature present, NOT checked: {why})",
            f"post-quantum signature: present, NOT checked ({reason})",
        )
    source = verdict.pq_key_source
    if source == PQ_KEY_INLINE:
        return (
            " (post-quantum signature verified only under the key the badge itself "
            "carries, NOT under a key this verifier trusts)",
            f"post-quantum signature: VERIFIED, key NOT trusted ({reason} key_source=inline)",
        )
    return "", f"post-quantum signature: VERIFIED ({reason} key_source={source})"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify a signed conformance badge",
    )
    parser.add_argument(
        "path",
        help=(
            "Path to the badge file, or to a runtime's root directory: the badge is then "
            f"read from {BADGE_PATH} (or, deprecated, from "
            f"{BADGE_LOOKUP_ORDER[1]})."
        ),
    )
    parser.add_argument(
        "--expected-suite-digest",
        default=None,
        help="Optional: assert the badge pins to this suite_digest (format: sha256:<hex>).",
    )
    parser.add_argument(
        "--expected-total-vectors",
        type=int,
        default=None,
        metavar="N",
        help=(
            "Optional: assert the badge's total_vectors equals N — the count a relying "
            "party knows for this suite_digest. This is the real under-execution check; "
            "the in-band total_vectors is self-attested and only catches honest partial runs."
        ),
    )
    parser.add_argument(
        "--require-total-vectors",
        action="store_true",
        default=False,
        help="Fail unless the badge declares total_vectors.",
    )
    parser.add_argument(
        "--max-skipped",
        type=int,
        default=None,
        metavar="N",
        help=(
            "Fail if the run skipped more than N vectors. Skips are the residual "
            "hole the count gate leaves — a runtime can skip the adversarial "
            "vectors and still sum to total_vectors."
        ),
    )
    parser.add_argument(
        "--forbid-skip",
        action="append",
        default=None,
        metavar="VECTOR_ID",
        help="Fail if this vector ID appears in skipped_vectors (repeatable).",
    )
    parser.add_argument(
        "--require-skip-ids",
        action="store_true",
        default=False,
        help=(
            "Fail unless skipped_vectors names every skipped vector "
            "(one ID per skip, as many IDs as the skipped count)."
        ),
    )
    parser.add_argument(
        "--expected-build",
        default=None,
        metavar="BUILD",
        help="Assert the badge's conformance.run.build extension equals this (which build passed).",
    )
    parser.add_argument(
        "--expected-code-digest",
        default=None,
        metavar="DIGEST",
        help=(
            "Assert the badge's conformance.suite.code_digest extension equals this. "
            "For a behavioral (non-vector) suite, suite_digest does not pin the test "
            "code — this pins it (format: sha256:<hex>)."
        ),
    )
    parser.add_argument(
        "--max-age-days",
        type=float,
        default=None,
        metavar="DAYS",
        help="Fail if completed_at is older than DAYS (freshness gate; stale = weak evidence).",
    )
    parser.add_argument(
        "--max-future-skew-s",
        type=float,
        default=DEFAULT_MAX_FUTURE_SKEW_S,
        metavar="SECONDS",
        help=(
            "Fail if completed_at, signed_at or countersigned_at is more than SECONDS ahead "
            "of this machine's clock (default %(default)s). A forward-dated badge would "
            "otherwise satisfy any --max-age-days bound; this is the clock-skew guard "
            "THREATMODEL.md T5 relies on. Always on."
        ),
    )
    parser.add_argument(
        "--allow-failures",
        action="store_true",
        default=False,
        help=(
            "By default the verifier fails if the badge records failed, errored or xfailed "
            "> 0, or a non-zero exit_status. Pass --allow-failures to verify signature only."
        ),
    )
    parser.add_argument(
        "--require-countersigned",
        action="store_true",
        default=False,
        help="Fail unless the badge is counter-signed (trust-ladder rung 2).",
    )
    parser.add_argument(
        "--require-method",
        choices=("verified", "lab-rerun"),
        default=None,
        help="Require at least this counter-sign method (lab-rerun > verified).",
    )
    parser.add_argument(
        "--trusted-signer",
        action="append",
        default=None,
        metavar="DID",
        help="Require the counter-signer's did:key to be one of these (repeatable).",
    )
    parser.add_argument(
        "--pq-policy",
        choices=PQ_POLICIES,
        default="auto",
        help=(
            "What to require of the badge's optional post-quantum (ML-DSA) signatures "
            "(SPEC.md §16). auto (default): if they are present and can be checked they "
            "must verify; if they cannot be checked the badge is accepted on its Ed25519 "
            "signature and reported as NOT checked. pq-required: one must verify under a "
            "key trusted for the badge's signer (--pq-trusted-key-file, or a pin from "
            "--pq-pinned-key-file); anything else fails. classical: ignore them."
        ),
    )
    parser.add_argument(
        "--pq-trusted-key-file",
        action="append",
        default=None,
        metavar="PATH",
        help=(
            "A JSON file of the ML-DSA public keys this verifier trusts, per signer: "
            '{"<signer did:key>": ["<multibase public key>", ...]} (repeatable). A key is '
            "used only for a badge signed by the did:key it is listed under. Needs the "
            "'pq' extra."
        ),
    )
    parser.add_argument(
        "--pq-pinned-key-file",
        action="append",
        default=None,
        metavar="PATH",
        help=(
            "A JSON file of pinned ML-DSA keys, one per signer: "
            '{"<signer did:key>": {"alg": ..., "kid": ..., "pub": ...}} (repeatable). For a '
            "pinned signer a signature from the pinned key must verify, under auto as well "
            "as pq-required. Read only: this command never pins a key."
        ),
    )
    parser.add_argument(
        "--pq-trust-inline-pub",
        action="store_true",
        default=False,
        help=(
            "Let a key that only the badge's own 'pub' vouches for satisfy "
            "--pq-policy pq-required. Trust on first use: it shows that some ML-DSA key "
            "signed the badge, not that the key belongs to the signer. It applies only to "
            "a signer that has no key in --pq-trusted-key-file and no pin in "
            "--pq-pinned-key-file; for a signer that has one, a key carried in the badge "
            "is never trusted in its place."
        ),
    )
    args = parser.parse_args(argv)

    try:
        envelope = _load_badge(args.path)
    except _BadgeFileError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 2

    pq_key_resolver: PQKeyResolver | None = None
    pq_binding_store: BindingStore | None = None
    try:
        if args.pq_trusted_key_file:
            pq_key_resolver = _trusted_key_resolver(args.pq_trusted_key_file)
        if args.pq_pinned_key_file:
            pq_binding_store = _pinned_key_store(args.pq_pinned_key_file)
    except _KeyFileError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 2

    try:
        verdict = verify_badge(
            envelope,
            allow_failures=args.allow_failures,
            expected_suite_digest=args.expected_suite_digest,
            expected_total_vectors=args.expected_total_vectors,
            require_total_vectors=args.require_total_vectors,
            max_skipped=args.max_skipped,
            forbid_skip=args.forbid_skip,
            require_skip_ids=args.require_skip_ids,
            expected_build=args.expected_build,
            expected_code_digest=args.expected_code_digest,
            max_age_days=args.max_age_days,
            max_future_skew_s=args.max_future_skew_s,
            require_countersigned=args.require_countersigned,
            require_method=args.require_method,
            trusted_signers=args.trusted_signer,
            pq_policy=args.pq_policy,
            pq_key_resolver=pq_key_resolver,
            pq_binding_store=pq_binding_store,
            pq_trust_inline_pub=args.pq_trust_inline_pub,
            # This command reads pins and never writes one.
            pq_pin_new=False,
        )
    except (VerificationError, CountersignError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    payload = verdict.payload
    # The first line carries the qualifier, so that it cannot be read as a plain
    # success when the post-quantum signature was present and not checked.
    qualifier, pq_line = _pq_summary(verdict, args.pq_policy)
    if verdict.countersigned:
        print(
            f"OK{qualifier}: counter-signed by {verdict.countersigned_by} (method={verdict.method})"
        )
        print(f"    inner badge signed by {verdict.signed_by}")
    else:
        print(f"OK{qualifier}: signed by {verdict.signed_by}")
    print(
        f"    runtime={payload.get('runtime')} "
        f"versions={payload.get('protocol_versions')} "
        f"passed={payload.get('passed')} failed={payload.get('failed')}"
    )
    print(f"    suite_digest={payload.get('suite_digest')}")
    print(f"    gates={','.join(verdict.gates)}")
    # Always printed, with or without a container: the status is part of the verdict.
    print(f"    {pq_line}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
