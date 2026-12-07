"""Signed conformance badge — generation, canonical encoding, and verification.

A conformance badge is the wrapped envelope a runtime ships at
``conformance.json`` to prove it passed a suite. ``suite_digest`` pins the
*vector corpus* that was run (not the runtime's own build) — the runtime's
build, when known, is recorded separately in the ``conformance.run.build``
extension (see ``run_extensions``). The badge is signed by the runtime's
Ed25519 key; the verifier canonically re-encodes the payload and confirms
the signature against the ``signed_by`` did:key.

Envelope shape::

    {
      "payload": {
        "schema_version": 1,
        "runtime": "spec-reference",
        "protocol_versions": ["0.2", "0.3"],
        "suite_digest": "sha256:<hex>",
        "completed_at": "<iso8601>",
        "exit_status": 0,
        "passed": 47, "failed": 0, "skipped": 1,
        "xfailed": 0, "xpassed": 0
      },
      "signed_by": "did:key:z6Mk...",
      "signed_at": "<iso8601>",
      "signature": "<base64>"
    }

The signature is over the UTF-8 bytes of ``canonical_json(payload)``.
For payloads containing only ASCII strings, ints, bools, null, and
nested dicts/lists with the same constraint, the encoding is byte-
identical to RFC 8785 JCS. Non-ASCII or floating-point payloads will
require proper JCS — flagged as future work for a future SPEC.md version.

A badge MAY also carry post-quantum (ML-DSA) signatures inside
``payload.extensions`` (SPEC.md §16). They are optional on both sides:
``sign_envelope(..., pq_signer=...)`` / ``build_badge(..., pq_signer=...)`` add
them, and the ``pq_policy`` argument of the verify functions decides what a
verifier requires of them. See ``sm_conformance.pq``.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.resources
import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

import base58
import jcs
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError
from referencing import Registry
from referencing.jsonschema import DRAFT202012

from sm_conformance import pq as _pq
from sm_conformance.pq import PQ_EXTENSION_KEY, PQ_SIGNER_KEY, PQKeyResolver

if TYPE_CHECKING:
    from sm_signing import BindingStore, Signer

ED25519_MULTICODEC_PREFIX = b"\xed\x01"

#: Longest text accepted as an Ed25519 ``did:key`` (``signed_by``,
#: ``countersigned_by``) before it is decoded. The one valid spelling is 56
#: characters, so nothing that verified before is affected.
MAX_DID_KEY_CHARS = _pq.MAX_DID_KEY_CHARS

#: Longest text accepted as a base64 Ed25519 signature (``signature``,
#: ``countersignature``) before it is decoded: 64 bytes are 88 characters.
MAX_SIGNATURE_CHARS = 88

# RFC 8785 §3.1 serializes numbers as IEEE 754 doubles, so an integer is only
# canonical when it is exactly representable as one: |n| <= 2^53 - 1 (ECMAScript's
# Number.MAX_SAFE_INTEGER). Beyond that, two conformant JCS implementations may
# emit different digit strings for the same Python int, so such a value is outside
# the signed value space — rejected up front, like a float.
MAX_SAFE_INTEGER = 2**53 - 1

_ED25519_P = 2**255 - 19

#: The seven y-coordinate encodings (sign bit cleared) of the eight edwards25519
#: points of order 1, 2, 4 or 8, including the non-canonical spellings ``p`` and
#: ``p + 1``. With the sign bit set or clear they are the 14 encodings of a
#: small-order point. No private key exists for such a point, and one signature
#: made without any secret verifies every message under it.
_ED25519_SMALL_ORDER_Y: frozenset[bytes] = frozenset(
    bytes.fromhex(encoded)
    for encoded in (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    )
)


def ed25519_key_problem(public_key: bytes) -> str | None:
    """Why ``public_key`` cannot name a signer, or ``None`` when it can.

    ``"length"`` for anything but 32 bytes, ``"small-order"`` for one of the 14
    encodings of a point of order 1, 2, 4 or 8, and ``"non-canonical"`` for a
    y-coordinate that is not reduced modulo p (y >= p). A verifier refuses such a
    key before it checks any signature (SPEC.md §9 step 2): under a small-order
    key a constant signature verifies every payload, and a non-canonical key is a
    second spelling of another key. Pure standard library; never raises.
    """
    if not isinstance(public_key, bytes | bytearray) or len(public_key) != 32:
        return "length"
    masked = bytes(public_key[:31]) + bytes([public_key[31] & 0x7F])
    if masked in _ED25519_SMALL_ORDER_Y:
        return "small-order"
    if int.from_bytes(masked, "little") >= _ED25519_P:
        return "non-canonical"
    return None


def _verifying_key(public_key: bytes) -> Ed25519PublicKey:
    """The Ed25519 key to verify with, or ``ValueError`` for a key that names nobody."""
    problem = ed25519_key_problem(public_key)
    if problem is not None:
        raise ValueError(f"Ed25519 public key refused: {problem}")
    return Ed25519PublicKey.from_public_bytes(public_key)


class CanonicalizationError(Exception):
    """A value cannot be safely canonicalized for signing (see SPEC.md §6)."""


def _reject_uncanonicalizable(value: Any, path: str = "$") -> None:
    """Reject anything outside the badge's signed value space.

    Signed payloads are restricted to ASCII strings, integers, booleans, null,
    and containers thereof. Floats (ambiguous encoding), bytes, and non-ASCII
    strings are rejected *on both the sign and verify paths* — so a value that
    two implementations might canonicalize differently can never be signed or
    accepted in the first place. This is the belt to JCS's suspenders.
    """
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise CanonicalizationError(
                f"integer {value} at {path} exceeds 2^53-1: not exactly representable as an "
                f"IEEE 754 double, so RFC 8785 cannot canonicalize it unambiguously"
            )
        return
    if isinstance(value, str):
        if not value.isascii():
            raise CanonicalizationError(f"non-ASCII string at {path}: signed values must be ASCII")
        return
    if isinstance(value, list):
        for i, item in enumerate(value):
            _reject_uncanonicalizable(item, f"{path}[{i}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalizationError(f"non-string object key at {path}")
            if not key.isascii():
                raise CanonicalizationError(f"non-ASCII object key at {path}: {key!r}")
            _reject_uncanonicalizable(item, f"{path}.{key}")
        return
    raise CanonicalizationError(
        f"uncanonicalizable {type(value).__name__} at {path}: badge-signed values must be "
        f"ASCII strings, integers, booleans, null, or containers thereof"
    )


def canonical_json(payload: dict[str, Any]) -> bytes:
    """RFC 8785 (JCS) canonical bytes for signing, after a strict value-space check.

    The reject-guard constrains the input to a value space where JCS is
    unambiguous and matches any other conformant JCS implementation byte-for-byte
    (the ``arp`` receipt suite uses the same library). The two together are what
    make a signature portable across implementations.
    """
    _reject_uncanonicalizable(payload)
    try:
        canonical: bytes = jcs.canonicalize(payload)
    except (ValueError, TypeError) as exc:
        # The guard above is meant to be exhaustive; if the JCS library still
        # refuses a value, surface it as the package's own error rather than a
        # raw traceback from a dependency (a verifier must fail closed, cleanly).
        raise CanonicalizationError(f"JCS canonicalization refused the payload: {exc}") from exc
    return canonical


def _load_schema(filename: str) -> dict[str, Any]:
    text = (importlib.resources.files("sm_conformance") / "schema" / filename).read_text(
        encoding="utf-8"
    )
    schema: dict[str, Any] = json.loads(text)
    return schema


def _build_registry() -> Registry:
    resources = []
    for filename in ("common.schema.json", "conformance-envelope.schema.json"):
        schema = _load_schema(filename)
        resource = DRAFT202012.create_resource(schema)
        resources.append((filename, resource))
        resources.append((schema["$id"], resource))
    return Registry().with_resources(resources)


_REGISTRY = _build_registry()


def make_validator(filename: str) -> Draft202012Validator:
    """Draft 2020-12 validator for a packaged schema, with cross-file $ref resolution."""
    return Draft202012Validator(_load_schema(filename), registry=_REGISTRY)


_ENVELOPE_VALIDATOR = make_validator("conformance-envelope.schema.json")


def derive_did_key(pubkey32: bytes) -> str:
    if len(pubkey32) != 32:
        raise ValueError(f"Ed25519 public key must be 32 bytes, got {len(pubkey32)}")
    prefixed = ED25519_MULTICODEC_PREFIX + pubkey32
    encoded = base58.b58encode(prefixed).decode()
    return f"did:key:z{encoded}"


def parse_did_key(did_key: str) -> bytes:
    """Inverse of derive_did_key — returns the 32-byte public key.

    Raises ``ValueError`` for anything else, a value that is not a string
    included. The length is checked before the text is decoded
    (:data:`MAX_DID_KEY_CHARS`).
    """
    if not isinstance(did_key, str):
        raise ValueError(f"not a did:key: expected a string, got {type(did_key).__name__}")
    if len(did_key) > MAX_DID_KEY_CHARS:
        raise ValueError(
            f"not an Ed25519 did:key: {len(did_key)} characters, the limit is {MAX_DID_KEY_CHARS}"
        )
    if not did_key.startswith("did:key:z"):
        raise ValueError(f"not a did:key: {did_key!r}")
    multibase = did_key[len("did:key:z") :]
    decoded = base58.b58decode(multibase)
    if not decoded.startswith(ED25519_MULTICODEC_PREFIX):
        raise ValueError(f"did:key does not encode an Ed25519 key: {did_key!r}")
    pubkey = decoded[len(ED25519_MULTICODEC_PREFIX) :]
    if len(pubkey) != 32:
        raise ValueError(f"decoded key has wrong length: {len(pubkey)}")
    return pubkey


def compute_suite_digest(vectors_root: Path) -> str:
    """sha256 over every JSON vector file under ``vectors_root``.

    Pins a badge to a specific vector corpus. Any change to any vector file
    changes the digest, invalidating prior badges.

    ``vectors_root`` is required and MUST exist and contain at least one
    ``*.json`` file. Digesting a missing or empty corpus would return a
    valid-looking hash that pins to nothing — the exact footgun a suite digest
    exists to prevent — so both cases raise instead.
    """
    vectors_root = Path(vectors_root)
    if not vectors_root.exists():
        raise FileNotFoundError(f"vectors_root does not exist: {vectors_root}")
    hasher = hashlib.sha256()
    # Sort on the POSIX relative-path string, not on Path objects: Path ordering
    # is platform-dependent, so a string sort is what makes the digest identical
    # across OSes. (Pair this with a `.gitattributes` that forces LF on the
    # vectors, or a CRLF checkout on Windows changes the bytes and the digest.)
    rels = sorted(p.relative_to(vectors_root).as_posix() for p in vectors_root.rglob("*.json"))
    if not rels:
        raise ValueError(f"no *.json vectors found under {vectors_root}")
    for rel in rels:
        path = vectors_root / rel
        hasher.update(rel.encode("utf-8"))
        hasher.update(b"\x00")
        hasher.update(path.read_bytes())
        hasher.update(b"\x00")
    return f"sha256:{hasher.hexdigest()}"


def compute_code_digest(root: Path, pattern: str = "*.py") -> str:
    """sha256 over the code files (default ``*.py``) under ``root``.

    ``compute_suite_digest`` pins the *vector corpus*; for a suite whose pass/fail
    lives in **test modules**, not vectors (e.g. an HTTP server suite), the corpus
    digest does not pin the deciding code. Emit this as the signed
    ``conformance.suite.code_digest`` extension so a relying party can pin the code
    too (and assert it with ``--expected-code-digest``). Same byte-stable scheme as
    the suite digest: POSIX-relative-path-string sort, raw bytes, NUL-delimited —
    pair with a ``.gitattributes`` pinning LF.
    """
    root = Path(root)
    if not root.exists():
        raise FileNotFoundError(f"code-digest root does not exist: {root}")
    hasher = hashlib.sha256()
    rels = sorted(p.relative_to(root).as_posix() for p in root.rglob(pattern))
    if not rels:
        raise ValueError(f"no {pattern} files found under {root}")
    for rel in rels:
        hasher.update(rel.encode("utf-8"))
        hasher.update(b"\x00")
        hasher.update((root / rel).read_bytes())
        hasher.update(b"\x00")
    return f"sha256:{hasher.hexdigest()}"


SUITE_CODE_DIGEST_KEY = "conformance.suite.code_digest"


# Informational provenance keys recording *what* a run attested. Two runs of the
# same runtime against different surfaces (e.g. an offline client suite vs a live
# server suite) produce payloads that differ only in their counts; these
# namespaced keys let a reader tell them apart. Forward-compatible additions per
# SPEC.md §5.2 (the ``conformance.*`` namespace marks them informational, not
# protocol wire): a verifier MUST preserve and MUST NOT fail on them, but is not
# required to interpret them. They satisfy the extensionsObject contract in
# sm_conformance/schema/common.schema.json (namespace-prefixed, >=3 dotted segments).
RUN_SURFACE_KEY = "conformance.run.surface"
RUN_TARGET_KEY = "conformance.run.target"
RUN_BUILD_KEY = "conformance.run.build"


def run_extensions(surface: str, target: str, build: str | None = None) -> dict[str, str]:
    """Provenance for a run: ``surface``, the ``target`` it ran against, and the
    runtime ``build`` it tested.

    Example: ``run_extensions("server", "https://api.example.test", build="a16905c")``.
    ``build`` answers an auditor's "which build passed?" — ``suite_digest`` pins the
    *suite corpus*, not the runtime — so record the runtime's commit/version/artifact
    hash here when it is known. Informational only — see SPEC.md §5.2.
    """
    ext = {
        RUN_SURFACE_KEY: surface,
        RUN_TARGET_KEY: target.rstrip("/"),
    }
    if build is not None:
        ext[RUN_BUILD_KEY] = build
    return ext


def load_signing_key(path: Path) -> bytes:
    """Read an Ed25519 private key — 64 hex characters (preferred) or 32 raw bytes.

    Hex is the canonical format. Raw is best-effort: a legitimate 32-byte raw
    key that happens to end in 0x0a or 0x20 cannot be distinguished from a
    33-byte hex file with trailing whitespace, so this routine never strips
    raw bytes — the file must be exactly 32 bytes long for the raw path.
    """
    raw = path.read_bytes()
    # Hex path: file is a printable ASCII hex string, possibly with trailing
    # whitespace from an editor. Strip and require exactly 64 hex chars.
    try:
        stripped = raw.decode("ascii").strip()
    except UnicodeDecodeError:
        stripped = None
    if (
        stripped is not None
        and len(stripped) == 64
        and all(c in "0123456789abcdefABCDEF" for c in stripped)
    ):
        return bytes.fromhex(stripped)
    # Raw path: file must be exactly 32 bytes, no stripping.
    if len(raw) == 32:
        return raw
    raise ValueError(
        f"signing key file {path} must be 64 hex characters (preferred) "
        f"or exactly 32 raw bytes, got {len(raw)} bytes"
    )


def _with_container(payload: dict[str, Any], container: Any) -> dict[str, Any]:
    """A shallow copy of ``payload`` whose hybrid container is ``container``."""
    body = dict(payload)
    body["extensions"] = {**payload["extensions"], PQ_EXTENSION_KEY: container}
    return body


def _canonical_for(payload: dict[str, Any]) -> Callable[[dict[str, Any]], bytes]:
    """``container -> bytes``: the §6 canonical bytes of ``payload`` with
    ``container`` in place of the one it carries. This is the ``C`` of the
    post-quantum signing input (SPEC.md §16.3)."""

    def canonical_for(container: dict[str, Any]) -> bytes:
        return canonical_json(_with_container(payload, container))

    return canonical_for


def _hybrid_payload(
    payload: dict[str, Any],
    did_key: str,
    pq_signer: Signer | Sequence[Signer],
    include_pq_pub: bool,
) -> dict[str, Any]:
    """A copy of ``payload`` that carries the signed hybrid container.

    Nested signing (SPEC.md §16.3): the ML-DSA signature is made here, over the
    payload with the signer's ``did:key`` and the container embedded but no entry
    signed yet; the caller's Ed25519 signature then covers the finished container.
    ``payload`` itself is not modified.
    """
    extensions = payload.get("extensions", {})
    if not isinstance(extensions, dict):
        raise ValueError("payload extensions must be an object")
    for key in (PQ_EXTENSION_KEY, PQ_SIGNER_KEY):
        if key in extensions:
            raise ValueError(f"extensions already has {key!r}; pass pq_signer or it, not both")
    body = dict(payload)
    body["extensions"] = {**extensions, PQ_SIGNER_KEY: did_key, PQ_EXTENSION_KEY: None}
    container = _pq.sign_container(pq_signer, _canonical_for(body), include_pub=include_pq_pub)
    return _with_container(body, container)


def pq_signing_input(envelope: dict[str, Any]) -> bytes:
    """The exact bytes an ML-DSA key signs for a hybrid badge (SPEC.md §16.3):
    the profile identifier, one zero byte, then the §6 canonical bytes of
    ``envelope["payload"]`` computed with every container entry's ``sig`` absent.

    Raises ``ValueError`` if the badge carries no well-formed container, and
    :class:`sm_conformance.PQUnavailableError` without the ``pq`` extra.
    """
    payload = envelope.get("payload") if isinstance(envelope, dict) else None
    present, container = _pq.find_container(payload)
    if not present or not isinstance(payload, dict):
        raise ValueError(f"badge has no {PQ_EXTENSION_KEY!r} extension")
    return _pq.signing_input(container, _canonical_for(payload))


def sign_envelope(
    payload: dict[str, Any],
    private_key32: bytes,
    signed_at: str,
    *,
    pq_signer: Signer | Sequence[Signer] | None = None,
    include_pq_pub: bool = True,
) -> dict[str, Any]:
    """Wrap payload in a signed envelope ready for JSON serialization.

    ``pq_signer`` makes the badge a **hybrid** badge (SPEC.md §16): an ML-DSA
    signer (or several) from the ``pq`` extra signs the payload as well. The
    signatures are stored in ``extensions["stellarminds.ai.hybrid_signatures"]``
    of a *copy* of ``payload``, next to ``extensions["stellarminds.ai.hybrid_signer"]``,
    which repeats the signing ``did:key`` inside the signed payload. The Ed25519
    signature is then computed exactly as for any badge, over a payload that
    includes both, so every verifier of this format still accepts the badge.
    ``include_pq_pub=False`` leaves the ML-DSA public key out of the container (it
    is 1,952 bytes for ML-DSA-65); a verifier then needs a key resolver or a pin.

    Without ``pq_signer`` the envelope is byte-for-byte what it always was.
    """
    if len(private_key32) != 32:
        raise ValueError(f"Ed25519 seed must be 32 bytes, got {len(private_key32)}")
    priv = Ed25519PrivateKey.from_private_bytes(private_key32)
    pub_bytes = priv.public_key().public_bytes_raw()
    did_key = derive_did_key(pub_bytes)
    if pq_signer is not None:
        payload = _hybrid_payload(payload, did_key, pq_signer, include_pq_pub)
    canonical = canonical_json(payload)
    signature = priv.sign(canonical)
    return {
        "payload": payload,
        "signed_by": did_key,
        "signed_at": signed_at,
        "signature": base64.b64encode(signature).decode("ascii"),
    }


def derive_exit_status(*, failed: int, errored: int = 0, xfailed: int = 0) -> int:
    """Process-style exit status for a run: 0 iff it is a passing run.

    A run is passing only when nothing failed, nothing errored (a test that could
    not even run did not exercise its part of the corpus), and nothing xfailed
    (an expected failure is a failure laundered into drift). This is exactly the
    set the verifier's pass gate rejects (SPEC.md §9 step 11), so the producer and
    the verifier agree on what "exit 0" means. Until 0.4.0 this looked at
    ``failed`` alone, so ``errored=2`` produced a badge claiming ``exit_status=0``.
    """
    return 0 if failed == 0 and errored == 0 and xfailed == 0 else 1


def build_badge(
    runtime: str,
    *,
    signing_key32: bytes,
    suite_digest: str,
    protocol_versions: list[str],
    completed_at: str,
    passed: int,
    failed: int,
    skipped: int = 0,
    xfailed: int = 0,
    xpassed: int = 0,
    errored: int = 0,
    total_vectors: int | None = None,
    skipped_vectors: list[str] | None = None,
    extensions: dict[str, str] | None = None,
    signed_at: str | None = None,
    pq_signer: Signer | Sequence[Signer] | None = None,
    include_pq_pub: bool = True,
) -> dict[str, Any]:
    """Assemble and sign a conformance badge from a test run's results.

    The turnkey generator: given the counts — and, when known, the *identities*
    of the skipped vectors (``skipped_vectors``) and run provenance
    (``extensions``, e.g. from :func:`run_extensions`) — produce the signed
    envelope a runtime ships. ``exit_status`` is derived by :func:`derive_exit_status`
    (0 iff ``failed == errored == xfailed == 0`` — the same rule the verifier's
    pass gate applies, so a generated badge can never claim exit 0 for a run the
    verifier would refuse); ``signed_at`` defaults to ``completed_at``. Recording
    *which* vectors were skipped is what lets a relying party tell a fully-run
    badge from one that skipped the adversarial cases (SPEC.md §5.2, §9).

    ``pq_signer`` / ``include_pq_pub`` add post-quantum (ML-DSA) signatures next
    to the Ed25519 one — see :func:`sign_envelope` and SPEC.md §16. They need the
    ``pq`` extra; without ``pq_signer`` the badge is what it always was.
    """
    payload: dict[str, Any] = {
        "schema_version": 1,
        "runtime": runtime,
        "protocol_versions": list(protocol_versions),
        "suite_digest": suite_digest,
        "completed_at": completed_at,
        "exit_status": derive_exit_status(failed=failed, errored=errored, xfailed=xfailed),
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "xfailed": xfailed,
        "xpassed": xpassed,
        "errored": errored,
    }
    if total_vectors is not None:
        payload["total_vectors"] = total_vectors
    if skipped_vectors is not None:
        payload["skipped_vectors"] = sorted(skipped_vectors)
    if extensions:
        payload["extensions"] = dict(extensions)
    return sign_envelope(
        payload,
        signing_key32,
        signed_at or completed_at,
        pq_signer=pq_signer,
        include_pq_pub=include_pq_pub,
    )


class VerificationError(Exception):
    pass


class PQVerificationError(VerificationError):
    """The badge's Ed25519 signature and shape are valid, but its post-quantum
    signatures do not satisfy the verifier's ``pq_policy`` (SPEC.md §16.4).

    A :class:`VerificationError`, so code that already rejects on that keeps
    rejecting. ``stage`` is always ``"pq_signature"``; the other attributes are
    the report a successful verification would have returned.
    """

    stage = "pq_signature"

    def __init__(
        self,
        detail: str,
        *,
        pq_present: bool,
        pq_status: str,
        pq_reason: str,
        pq_key_source: str | None = None,
        pq_pin_required: bool = False,
    ) -> None:
        super().__init__(f"pq_signature: {detail}")
        #: The Ed25519 signature verified; this error is about what came after it.
        self.classical_ok = True
        self.pq_present = pq_present
        self.pq_status = pq_status
        self.pq_reason = pq_reason
        self.pq_detail = detail
        self.pq_key_source = pq_key_source
        self.pq_pin_required = pq_pin_required


@dataclass(frozen=True)
class SignatureReport:
    """What verifying a badge's signatures established, each signature on its own.

    Returned only for an accepted badge, so ``classical_ok`` is always true; the
    post-quantum fields never change that on their own. ``pq_status ==
    "not-checked"`` means the badge rests on its Ed25519 signature only.
    """

    #: The signed run result (``envelope["payload"]``).
    payload: dict[str, Any]
    #: The Ed25519 ``did:key`` whose key verified the signature.
    signed_by: str
    #: The Ed25519 signature verified.
    classical_ok: bool = True
    #: The payload carries the post-quantum container.
    pq_present: bool = False
    #: ``"verified"`` / ``"failed"`` / ``"not-checked"``. Not-checked is not verified.
    pq_status: str = _pq.PQ_NOT_CHECKED
    #: Why ``pq_status`` is what it is (SPEC.md §16.6).
    pq_reason: str = _pq.PQ_NOT_EVALUATED
    #: One sentence about the post-quantum outcome, for a human.
    pq_detail: str = ""
    #: ``"resolver"`` / ``"pinned"`` / ``"inline"``: where the ML-DSA key behind
    #: ``pq_status`` came from. ``"inline"`` means nobody but the badge vouched for it.
    pq_key_source: str | None = None
    #: The binding store held a pin for ``signed_by``, so a verified signature
    #: from the pinned key was required, under ``auto`` as well as ``pq-required``.
    pq_pin_required: bool = False

    @property
    def pq_verified(self) -> bool | None:
        """``True`` verified under a key the verifier vouches for (``pq_key_source``
        ``resolver`` or ``pinned``), ``False`` failed, ``None`` otherwise: not
        checked, or verified only under the badge's own ``pub``, which anyone who
        can forge the Ed25519 signature can produce."""
        if _pq.is_trusted_verified(self.pq_status, self.pq_key_source):
            return True
        if self.pq_status == _pq.PQ_FAILED:
            return False
        return None


def _decode_signature(value: object, field: str) -> bytes:
    """The bytes of a base64 Ed25519 signature member, or :class:`VerificationError`.

    The value comes from the badge: its type and its length
    (:data:`MAX_SIGNATURE_CHARS`) are checked before anything is decoded.
    """
    if not isinstance(value, str):
        raise VerificationError(f"{field} is not valid base64: expected a string")
    if len(value) > MAX_SIGNATURE_CHARS:
        raise VerificationError(
            f"{field} is not valid base64: {len(value)} characters, "
            f"the limit is {MAX_SIGNATURE_CHARS}"
        )
    try:
        return base64.b64decode(value, validate=True)
    except ValueError as exc:
        raise VerificationError(f"{field} is not valid base64: {exc}") from exc


def _verify_classical(envelope: dict[str, Any]) -> dict[str, Any]:
    """SPEC.md §9 steps (1)–(5): Ed25519 signature, then schema. Returns the payload.

    Everything in ``envelope`` is the sender's. Whatever its shape, types, sizes
    or depth, the outcome is the payload or a :class:`VerificationError`.
    """
    if not isinstance(envelope, dict):
        raise VerificationError("envelope must be an object")
    for field in ("payload", "signed_by", "signed_at", "signature"):
        if field not in envelope:
            raise VerificationError(f"envelope missing required field: {field}")
    payload = envelope["payload"]
    if not isinstance(payload, dict):
        raise VerificationError("payload must be an object")
    try:
        pubkey = parse_did_key(envelope["signed_by"])
    except ValueError as exc:
        raise VerificationError(f"invalid signed_by: {exc}") from exc
    sig = _decode_signature(envelope["signature"], "signature")
    try:
        canonical = canonical_json(payload)
    except CanonicalizationError as exc:
        raise VerificationError(f"payload is not canonicalizable: {exc}") from exc
    except RecursionError as exc:
        # A payload nested beyond what the interpreter can walk is hostile input;
        # it is a rejection, not a crash of the verifier.
        raise VerificationError("payload is not canonicalizable: nested too deeply") from exc
    try:
        verifying_key = _verifying_key(pubkey)
    except ValueError as exc:
        raise VerificationError(f"invalid signed_by: {exc}") from exc
    try:
        verifying_key.verify(sig, canonical)
    except (InvalidSignature, ValueError) as exc:
        raise VerificationError("signature verification failed") from exc
    # Authenticate the bytes first (above), then enforce that the signed structure
    # is well-formed — schema constraints are load-bearing on the verify path, not
    # merely a test-time check (SPEC.md §9).
    try:
        _ENVELOPE_VALIDATOR.validate(envelope)
    except ValidationError as exc:
        raise VerificationError(f"envelope failed schema validation: {exc.message}") from exc
    except RecursionError as exc:
        raise VerificationError("envelope failed schema validation: nested too deeply") from exc
    return payload


def _check_pq(
    envelope: dict[str, Any],
    payload: dict[str, Any],
    *,
    pq_policy: str,
    pq_key_resolver: PQKeyResolver | None,
    pq_binding_store: BindingStore | None,
    pq_trust_inline_pub: bool,
    pq_pin_new: bool,
) -> SignatureReport:
    """SPEC.md §16.4, for a badge that has passed :func:`_verify_classical`.

    Returns the report of an accepted badge; raises :class:`PQVerificationError`
    when ``pq_policy`` rejects it.
    """
    signed_by: str = envelope["signed_by"]
    present, container = _pq.find_container(payload)
    checked = _pq.check(
        present,
        container,
        _canonical_for(payload),
        policy=pq_policy,
        resolver=pq_key_resolver,
        binding_store=pq_binding_store,
        # The Ed25519 signature just verified under the key this did:key names.
        subject=signed_by,
        subject_is_canonical=_pq.is_canonical_did_key(signed_by),
        signer=_pq.find_signer(payload),
        trust_inline_pub=pq_trust_inline_pub,
        pin_new=pq_pin_new,
    )
    if not checked.accepted:
        raise PQVerificationError(
            checked.detail,
            pq_present=checked.present,
            pq_status=checked.status,
            pq_reason=checked.reason,
            pq_key_source=checked.key_source,
            pq_pin_required=checked.pin_required,
        )
    return SignatureReport(
        payload=payload,
        signed_by=signed_by,
        classical_ok=True,
        pq_present=checked.present,
        pq_status=checked.status,
        pq_reason=checked.reason,
        pq_detail=checked.detail,
        pq_key_source=checked.key_source,
        pq_pin_required=checked.pin_required,
    )


def verify_signatures(
    envelope: dict[str, Any],
    *,
    pq_policy: str = "auto",
    pq_key_resolver: PQKeyResolver | None = None,
    pq_binding_store: BindingStore | None = None,
    pq_trust_inline_pub: bool = False,
    pq_pin_new: bool = False,
) -> SignatureReport:
    """Verify a badge's signatures and shape, and report each signature separately.

    The Ed25519 signature and the schema are checked first, exactly as
    :func:`verify_envelope` always did (SPEC.md §9 steps 1–5), and must hold
    under every policy. What the optional post-quantum container adds is decided
    by ``pq_policy`` (SPEC.md §16.4):

    * ``"classical"``: the container is ignored, and so are the resolver and the
      binding store.
    * ``"auto"`` (default): a container that can be checked (the ``pq`` extra is
      installed and a key is available) must verify. A wrong signature, a ``kid``
      that does not match the key, a malformed container, an unknown ``alg`` or a
      container made for another signer rejects the badge. A container that
      cannot be checked leaves the badge accepted on its Ed25519 signature, with
      ``pq_status == "not-checked"``. A key that comes from the badge's own
      ``pub`` counts here and is reported as ``pq_key_source == "inline"``.
    * ``"pq-required"``: a container must be present, no entry may fail, and at
      least one entry must verify **under a key the verifier trusts for this
      signer**: one that ``pq_key_resolver`` returned for ``signed_by``, or the
      one pinned for ``signed_by`` in ``pq_binding_store``. A signature that
      verifies only under the badge's own ``pub`` does not count (``not-checked``
      / ``key-untrusted``): whoever can forge the Ed25519 signature can put any
      key in ``pub``. A missing container, a missing key and a missing ``pq``
      extra all reject. With neither a resolver nor a pin, every badge is
      rejected.

    **Keys.** ``pq_key_resolver(issuer, alg, kid)`` is asked for every entry,
    with or without ``pub``. ``issuer`` is this badge's ``signed_by``: a key is
    trusted only for the signer it was registered for, and one registered for
    another signer is never used here. A key the resolver returns is the one that
    is used; an entry whose ``pub`` is a different key fails (``key-conflict``).
    A resolver that knows the key but holds it for another signer raises
    :class:`sm_conformance.PQKeyIssuerError`, and the badge is rejected under
    ``"auto"`` and ``"pq-required"`` (``key-issuer-mismatch``). One that returns
    ``None`` instead leaves the entry ``not-checked`` / ``key-untrusted``: rejected
    under ``"pq-required"``, accepted on Ed25519 under ``"auto"``. A resolver that
    holds keys for this signer, but not the one named, raises
    :class:`sm_conformance.PQKeyNotEnrolledError` (see ``pq_trust_inline_pub``
    below). :func:`sm_conformance.pq_issuer_key_resolver` builds a resolver that
    does both from a map of signers to keys. Otherwise the key is the entry's
    ``pub``, or the key recorded in the signer's pin.

    **Binding store.** ``pq_binding_store`` is read, never written, unless
    ``pq_pin_new`` is set. It is looked up under the badge's ``signed_by``. If
    that signer has a pin, the pin is a commitment under ``"auto"`` as well as
    ``"pq-required"``: a signature from the pinned key must verify, so a badge
    with no container, or one that cannot be checked, is rejected, and a verified
    signature from any other key is rejected with ``binding-mismatch``. A store
    without a pin for the signer changes nothing.

    ``pq_trust_inline_pub=True`` lets a key from ``pub`` alone satisfy
    ``"pq-required"``. That is trust on first use: it shows that *some* ML-DSA key
    signed the badge, not that the key is the signer's. It applies only to a
    signer the verifier has no record of: for a signer the resolver holds keys for
    (it raised ``PQKeyNotEnrolledError``) or one with a pin, a different in-badge
    key is treated as without the switch, never satisfies ``"pq-required"`` and is
    never pinned. Even when it is trusted, ``pq_verified`` stays ``None`` and no
    ``pq_signature`` gate is claimed for it. ``pq_pin_new=True`` pins
    the signer's key when it has no pin yet, the badge is accepted and every
    entry verified; it needs ``pq_binding_store``. The pin is the last thing this
    function does: a badge it rejects leaves no pin. This function does not look
    at the run result, so prefer :func:`sm_conformance.verify_badge`, which pins
    only after its admission gates have passed as well.

    Returns a :class:`SignatureReport`. Raises :class:`VerificationError` for an
    Ed25519 or schema failure and :class:`PQVerificationError` (a subclass, stage
    ``pq_signature``) when the policy rejects the badge. An unknown ``pq_policy``,
    a non-``bool`` switch and ``pq_pin_new`` without a store raise ``ValueError``
    / ``TypeError``; an exception raised by the binding store itself propagates.
    """
    _pq.check_args(pq_policy, pq_key_resolver, pq_binding_store, pq_trust_inline_pub, pq_pin_new)
    # The post-quantum check is not run on a badge whose Ed25519 signature or
    # shape failed: it is rejected either way, and nothing may be pinned from it.
    payload = _verify_classical(envelope)
    return _check_pq(
        envelope,
        payload,
        pq_policy=pq_policy,
        pq_key_resolver=pq_key_resolver,
        pq_binding_store=pq_binding_store,
        pq_trust_inline_pub=pq_trust_inline_pub,
        pq_pin_new=pq_pin_new,
    )


def verify_envelope(
    envelope: dict[str, Any],
    *,
    pq_policy: str = "auto",
    pq_key_resolver: PQKeyResolver | None = None,
    pq_binding_store: BindingStore | None = None,
    pq_trust_inline_pub: bool = False,
    pq_pin_new: bool = False,
) -> dict[str, Any]:
    """Verify a signed envelope's signature and shape. Returns the payload; raises otherwise.

    **This is the low-level primitive, not a pass gate.** It proves the payload was
    signed by ``signed_by`` and is schema-valid — nothing about the run result. A
    badge recording ``failed: 99`` verifies here (THREATMODEL.md T2). To admit a
    badge as *conformant*, call :func:`sm_conformance.verify.verify_badge`, which
    applies the SPEC.md §9 gates (pass gate, freshness, corpus pin, skip policy, ...)
    on top of this check.

    A badge that carries post-quantum signatures (SPEC.md §16) is also checked
    under ``pq_policy``; the ``pq_*`` arguments are those of
    :func:`verify_signatures`, which this function calls. It returns only the
    payload, so it cannot tell a verified post-quantum signature from one that
    was not checked: use :func:`verify_signatures` or
    :func:`sm_conformance.verify.verify_badge` to read that.
    """
    return verify_signatures(
        envelope,
        pq_policy=pq_policy,
        pq_key_resolver=pq_key_resolver,
        pq_binding_store=pq_binding_store,
        pq_trust_inline_pub=pq_trust_inline_pub,
        pq_pin_new=pq_pin_new,
    ).payload
