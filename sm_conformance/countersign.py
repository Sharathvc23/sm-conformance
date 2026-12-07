"""Trust-ladder rung 2: lab counter-signature over a runtime's badge.

A self-signed badge (rung 1) is a *claim* by the holder of the signing key. A
**counter-signed** badge adds a neutral lab's attestation that it verified — or
re-ran — the runtime's badge. Both signatures are present and independently
verifiable, so a relying party trusts the lab rather than the runtime's
self-assertion. This is the rung registry admission requires in untrusted
settings (see SPEC.md §5, §11).

The counter-signed envelope mirrors the badge envelope shape::

    {
      "payload": {
        "schema_version": 1,
        "badge": { ... },          # the runtime's full signed badge, verbatim
        "method": "lab-rerun"      # how the lab attests (see below)
      },
      "countersigned_by": "did:key:z...",   # the lab's did:key
      "countersigned_at": "<rfc3339>",
      "countersignature": "<base64 Ed25519 over canonical_json(payload)>"
    }

``method`` is signed, so it cannot be altered:

- ``lab-rerun`` — the lab re-ran the conformance suite against the runtime's
  deployed surface and obtained this badge. The strongest attestation.
- ``verified`` — the lab confirmed the badge's signature and counts only,
  without re-running. Weaker; useful when re-running is impractical.

The inner badge MAY carry post-quantum signatures (SPEC.md §16); the lab's
counter-signature then covers them, and the ``pq_*`` arguments of the verify
functions decide what is required of them. The counter-signature itself is
Ed25519 only: the counter-signed payload has no extension point (SPEC.md §16.8).
"""

from __future__ import annotations

import base64
from typing import TYPE_CHECKING, Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jsonschema.exceptions import ValidationError

from sm_conformance import pq as _pq
from sm_conformance.badge import (
    CanonicalizationError,
    PQVerificationError,
    SignatureReport,
    VerificationError,
    _check_pq,
    _decode_signature,
    _verify_classical,
    _verifying_key,
    canonical_json,
    derive_did_key,
    make_validator,
    parse_did_key,
)
from sm_conformance.pq import PQKeyResolver

if TYPE_CHECKING:
    from sm_signing import BindingStore

COUNTERSIGN_SCHEMA_VERSION = 1
_METHODS = ("lab-rerun", "verified")
_COUNTERSIGN_VALIDATOR = make_validator("counter-signed-envelope.schema.json")


class CountersignError(Exception):
    pass


class CountersignPQError(CountersignError, PQVerificationError):
    """Both signatures of a counter-signed envelope verified, but the inner
    badge's post-quantum signatures do not satisfy ``pq_policy`` (SPEC.md §16.4).

    A :class:`CountersignError`, so a caller of :func:`verify_countersigned` that
    rejects on that keeps rejecting, and a
    :class:`sm_conformance.PQVerificationError`, so the post-quantum report
    (``stage``, ``pq_status``, ``pq_reason``, ...) is there to read.
    """


def counter_sign(
    badge: dict[str, Any],
    lab_private_key32: bytes,
    countersigned_at: str,
    method: str = "lab-rerun",
) -> dict[str, Any]:
    """Wrap a runtime's signed ``badge`` in a lab counter-signature.

    The lab signs ``canonical_json({schema_version, badge, method})`` with its own
    Ed25519 key, committing to the exact runtime badge (signature and all) and the
    attestation method. Returns the counter-signed envelope.
    """
    if len(lab_private_key32) != 32:
        raise ValueError(f"lab key must be 32 bytes, got {len(lab_private_key32)}")
    if method not in _METHODS:
        raise ValueError(f"method must be one of {_METHODS}, got {method!r}")
    payload = {
        "schema_version": COUNTERSIGN_SCHEMA_VERSION,
        "badge": badge,
        "method": method,
    }
    priv = Ed25519PrivateKey.from_private_bytes(lab_private_key32)
    pub_bytes = priv.public_key().public_bytes_raw()
    signature = priv.sign(canonical_json(payload))
    return {
        "payload": payload,
        "countersigned_by": derive_did_key(pub_bytes),
        "countersigned_at": countersigned_at,
        "countersignature": base64.b64encode(signature).decode("ascii"),
    }


def _verify_classical_countersigned(envelope: dict[str, Any]) -> dict[str, Any]:
    """SPEC.md §12.1: both Ed25519 signatures and both schemas. Returns the inner payload.

    Everything in ``envelope`` is the sender's. Whatever its shape, types, sizes
    or depth, the outcome is the inner payload or a :class:`CountersignError`.
    """
    if not isinstance(envelope, dict):
        raise CountersignError("counter-signed envelope must be an object")
    for field in ("payload", "countersigned_by", "countersigned_at", "countersignature"):
        if field not in envelope:
            raise CountersignError(f"counter-signed envelope missing required field: {field}")
    payload = envelope["payload"]
    if not isinstance(payload, dict) or not isinstance(payload.get("badge"), dict):
        raise CountersignError("payload must be an object containing a 'badge' object")

    # 1 — the inner runtime badge must verify on its own.
    try:
        inner_payload = _verify_classical(payload["badge"])
    except VerificationError as exc:
        raise CountersignError(f"inner badge failed verification: {exc}") from exc

    # 2 — the lab's counter-signature over canonical_json(payload).
    try:
        lab_pubkey = parse_did_key(envelope["countersigned_by"])
    except ValueError as exc:
        raise CountersignError(f"invalid countersigned_by: {exc}") from exc
    try:
        sig = _decode_signature(envelope["countersignature"], "countersignature")
    except VerificationError as exc:
        raise CountersignError(str(exc)) from exc
    try:
        canonical = canonical_json(payload)
    except CanonicalizationError as exc:
        raise CountersignError(f"counter-signed payload is not canonicalizable: {exc}") from exc
    except RecursionError as exc:
        raise CountersignError(
            "counter-signed payload is not canonicalizable: nested too deeply"
        ) from exc
    try:
        lab_key = _verifying_key(lab_pubkey)
    except ValueError as exc:
        raise CountersignError(f"invalid countersigned_by: {exc}") from exc
    try:
        lab_key.verify(sig, canonical)
    except (InvalidSignature, ValueError) as exc:
        raise CountersignError("counter-signature verification failed") from exc

    # Both signatures authentic — now enforce the wrapping envelope is well-formed
    # (rung-2 gets the same load-bearing schema check as rung-1; SPEC.md §12.1).
    try:
        _COUNTERSIGN_VALIDATOR.validate(envelope)
    except ValidationError as exc:
        raise CountersignError(
            f"counter-signed envelope failed schema validation: {exc.message}"
        ) from exc
    except RecursionError as exc:
        raise CountersignError(
            "counter-signed envelope failed schema validation: nested too deeply"
        ) from exc

    return inner_payload


def verify_countersigned_signatures(
    envelope: dict[str, Any],
    *,
    pq_policy: str = "auto",
    pq_key_resolver: PQKeyResolver | None = None,
    pq_binding_store: BindingStore | None = None,
    pq_trust_inline_pub: bool = False,
    pq_pin_new: bool = False,
) -> SignatureReport:
    """Verify a counter-signed badge and report the inner badge's signatures.

    Both Ed25519 signatures and both schemas are checked first, exactly as
    :func:`verify_countersigned` always did. Then the **inner badge's**
    post-quantum container, if any, is checked under ``pq_policy`` with the
    ``pq_*`` arguments of :func:`sm_conformance.verify_signatures`, all of them:
    the same policy, resolver, store and switches as for a bare badge. The signer
    the resolver is asked about, and a pin is looked up under, is the inner
    badge's ``signed_by``, never the lab. The lab's counter-signature is Ed25519
    only under every policy (SPEC.md §16.8). With ``pq_pin_new`` the pin is the
    last thing this function does; a rejected envelope leaves none.

    Returns the inner badge's :class:`sm_conformance.SignatureReport`. Raises
    :class:`CountersignError`; a post-quantum rejection is a
    :class:`CountersignPQError`.
    """
    _pq.check_args(pq_policy, pq_key_resolver, pq_binding_store, pq_trust_inline_pub, pq_pin_new)
    # Nothing post-quantum is looked at, and nothing can be pinned, until the
    # whole counter-signed envelope has verified classically.
    inner_payload = _verify_classical_countersigned(envelope)
    try:
        return _check_pq(
            envelope["payload"]["badge"],
            inner_payload,
            pq_policy=pq_policy,
            pq_key_resolver=pq_key_resolver,
            pq_binding_store=pq_binding_store,
            pq_trust_inline_pub=pq_trust_inline_pub,
            pq_pin_new=pq_pin_new,
        )
    except PQVerificationError as exc:
        raise CountersignPQError(
            f"inner badge: {exc.pq_detail}",
            pq_present=exc.pq_present,
            pq_status=exc.pq_status,
            pq_reason=exc.pq_reason,
            pq_key_source=exc.pq_key_source,
            pq_pin_required=exc.pq_pin_required,
        ) from exc


def verify_countersigned(
    envelope: dict[str, Any],
    *,
    pq_policy: str = "auto",
    pq_key_resolver: PQKeyResolver | None = None,
    pq_binding_store: BindingStore | None = None,
    pq_trust_inline_pub: bool = False,
    pq_pin_new: bool = False,
) -> dict[str, Any]:
    """Verify a counter-signed badge — *both* signatures.

    Confirms (1) the inner runtime badge's own signature, and (2) the lab's
    counter-signature over the wrapping payload. Returns the inner badge's
    run-result payload on success; raises ``CountersignError`` otherwise.

    Like ``verify_envelope``, this checks signatures and shape only — it is
    **not a pass gate**. The admission gates (pass gate, freshness, corpus pin,
    rung-2 method/signer policy) are applied by
    :func:`sm_conformance.verify.verify_badge`, which calls this and gates the
    returned inner payload; the CLI is a front-end to that function.

    An inner badge that carries post-quantum signatures (SPEC.md §16) is also
    checked under ``pq_policy``; see :func:`verify_countersigned_signatures`,
    which this function calls and which returns the post-quantum report too.
    """
    return verify_countersigned_signatures(
        envelope,
        pq_policy=pq_policy,
        pq_key_resolver=pq_key_resolver,
        pq_binding_store=pq_binding_store,
        pq_trust_inline_pub=pq_trust_inline_pub,
        pq_pin_new=pq_pin_new,
    ).payload


def is_countersigned(envelope: dict[str, Any]) -> bool:
    """True if ``envelope`` is a counter-signed badge (vs a bare badge)."""
    return (
        isinstance(envelope, dict)
        and "countersignature" in envelope
        and isinstance(envelope.get("payload"), dict)
        and ("badge" in envelope["payload"])
    )
