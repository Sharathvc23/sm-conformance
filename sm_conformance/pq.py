"""Optional post-quantum signatures on badges — ``SPEC.md`` §16.

A badge keeps its Ed25519 ``signature`` and MAY carry one or more ML-DSA
(FIPS 204) signatures next to it. They live in the badge's sanctioned extension
point, ``payload.extensions`` (SPEC.md §5.2), under two keys::

    "extensions": {
      "stellarminds.ai.hybrid_signer": "did:key:z6Mk...",
      "stellarminds.ai.hybrid_signatures": {
        "v": 1,
        "signatures": [
          {"alg": "ml-dsa-65", "kid": "sha256:<64 hex>", "sig": "<base64>", "pub": "<multibase>"}
        ]
      }
    }

``extensions`` is inside the signed payload, so the Ed25519 signature covers the
whole container, and a verifier that has never heard of it sees two more
extension keys it must preserve and must not fail on. ``hybrid_signer`` repeats
the envelope's ``signed_by`` *inside* the signed payload: ``signed_by`` itself is
outside it, and without the repeat a post-quantum signature would not say whose
badge it signs.

This module is the only place ``sm_conformance`` touches the hybrid profile. The
profile itself (container layout, signing input, policies, key binding) is
implemented by the ``sm-signing`` package, installed by the ``pq`` extra
(``pip install 'sm-conformance[pq]'``). It is imported lazily, inside the
functions that need it: importing ``sm_conformance``, and issuing or verifying a
badge that has no container, never imports it (unless a binding store is given,
whose pins also govern a badge without a container). Without it a container
cannot be checked, which is reported as ``not-checked`` / ``backend-unavailable``,
never as verified.

Where the ML-DSA key comes from decides what a verified signature is worth. The
verifier's key resolver is always asked and its answer wins; otherwise the key is
the entry's own ``pub``, or the key recorded in the signer's pin. ``pq-required``
counts only a key the verifier trusts (resolver or pin): a signature that
verifies under nothing but the badge's own ``pub`` is ``not-checked`` /
``key-untrusted`` there, because whoever can forge the Ed25519 signature can put
a key of their own in ``pub``.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, cast

if TYPE_CHECKING:
    from sm_signing import BindingStore, Signer

#: The ``extensions`` key that holds the hybrid container.
PQ_EXTENSION_KEY = "stellarminds.ai.hybrid_signatures"

#: The ``extensions`` key that names, inside the signed payload, the Ed25519
#: ``did:key`` that signs the badge. In a hybrid badge it MUST equal the
#: envelope's ``signed_by``.
PQ_SIGNER_KEY = "stellarminds.ai.hybrid_signer"

#: Identifier of the hybrid profile the container follows. The post-quantum
#: signing input is this identifier, one zero byte, then the canonical bytes of
#: the payload (see :func:`sm_conformance.pq_signing_input`).
PQ_PROFILE = "sm-signing/hybrid/v1"

#: Verification policies. ``auto`` is the default.
PQ_POLICIES = ("classical", "auto", "pq-required")

#: ``pq_status`` values. ``not-checked`` is never ``verified``.
PQ_VERIFIED = "verified"
PQ_FAILED = "failed"
PQ_NOT_CHECKED = "not-checked"
PQ_STATUSES = (PQ_VERIFIED, PQ_FAILED, PQ_NOT_CHECKED)

#: ``pq_reason`` when the post-quantum check did not run at all.
PQ_NOT_EVALUATED = "not-evaluated"

#: ``pq_reason`` when a badge carries a container but its signed payload does not
#: name the envelope's ``signed_by`` under :data:`PQ_SIGNER_KEY`. Specific to
#: badges; every other reason is the hybrid profile's own.
PQ_SIGNER_MISMATCH = "signer-mismatch"

#: ``pq_key_source`` values: where the ML-DSA key behind ``pq_status`` came from.
#: ``resolver``: the verifier's key resolver returned it. ``pinned``: it is the
#: key pinned for the signer in the binding store. ``inline``: only the badge's
#: own ``pub`` vouches for it.
PQ_KEY_RESOLVER = "resolver"
PQ_KEY_PINNED = "pinned"
PQ_KEY_INLINE = "inline"
PQ_KEY_SOURCES = (PQ_KEY_RESOLVER, PQ_KEY_PINNED, PQ_KEY_INLINE)

#: Looks up a raw ML-DSA public key by ``(alg, kid)`` among the keys the verifier
#: trusts. It is asked for every container entry, with or without ``pub``, and a
#: key it returns is the key that is used: it is checked against ``kid``, and an
#: entry whose ``pub`` is a different key fails (``key-conflict``). Returns
#: ``None`` when it has no key for that ``kid``. If it raises, or returns
#: anything else, the badge is rejected (``resolver-error``).
PQKeyResolver = Callable[[str, str], bytes | None]

_INSTALL_HINT = "install the 'pq' extra: pip install 'sm-conformance[pq]'"

_MISSING: Any = object()


class PQUnavailableError(RuntimeError):
    """A post-quantum operation was requested but the ``pq`` extra is not installed."""


@dataclass(frozen=True)
class PQCheck:
    """What the container establishes for a badge whose Ed25519 signature verified."""

    #: The decision under the policy (the Ed25519 signature is already known good).
    accepted: bool
    #: The badge carries the container.
    present: bool
    #: ``verified`` / ``failed`` / ``not-checked``.
    status: str
    #: Why ``status`` is what it is.
    reason: str
    #: One sentence for a human.
    detail: str
    #: ``resolver`` / ``pinned`` / ``inline``: where the key behind ``status`` came
    #: from. ``None`` when no key was used.
    key_source: str | None = None
    #: The binding store held a pin for the signer, so a verified signature from
    #: the pinned key was required, under ``auto`` as well.
    pin_required: bool = False


def check_policy(policy: str) -> str:
    """Return ``policy`` if it names a policy; raise ``ValueError`` otherwise.

    A policy is the verifier's choice, never the badge's, and an unknown name is
    a programming error: it must not silently select a weaker policy.
    """
    if not isinstance(policy, str) or policy not in PQ_POLICIES:
        raise ValueError(f"unknown pq_policy {policy!r}; expected one of {PQ_POLICIES}")
    return policy


def check_args(
    pq_policy: str,
    pq_key_resolver: PQKeyResolver | None,
    pq_binding_store: BindingStore | None,
    pq_trust_inline_pub: bool = False,
    pq_pin_new: bool = False,
) -> None:
    """Reject post-quantum arguments that are programming errors.

    They raise instead of producing a verdict: an unknown policy must not
    silently select a weaker one, and a switch that widens what is trusted or
    writes a pin must be an actual ``bool``, not something truthy.
    """
    check_policy(pq_policy)
    for name, value in (("pq_trust_inline_pub", pq_trust_inline_pub), ("pq_pin_new", pq_pin_new)):
        if not isinstance(value, bool):
            raise TypeError(f"{name} must be a bool, got {type(value).__name__}")
    if pq_pin_new and pq_binding_store is None:
        # It would otherwise look like enrolment that never happens.
        raise ValueError("pq_pin_new needs pq_binding_store: there is nowhere to pin a key")
    if pq_key_resolver is not None and not callable(pq_key_resolver):
        raise TypeError("pq_key_resolver must be callable: (alg, kid) -> public key bytes or None")
    if pq_binding_store is not None and not (
        callable(getattr(pq_binding_store, "get", None))
        and callable(getattr(pq_binding_store, "pin", None))
    ):
        raise TypeError(
            "pq_binding_store must provide get(subject) and pin(subject, alg, kid, *, pub=None)"
        )


def pq_available() -> bool:
    """Whether the hybrid profile implementation (the ``pq`` extra) can be imported.

    ``True`` does not promise that ML-DSA itself is usable: that also needs a
    ``cryptography`` build with ML-DSA support, which the extra requires. A
    container whose signature cannot be computed for that reason is reported as
    ``not-checked`` / ``backend-unavailable``.

    An installed ``sm-signing`` older than the version the extra requires does not
    count: it does not apply the key-trust rules this module relies on.
    """
    return _load_verify_hybrid() is not None


def _load_verify_hybrid() -> Callable[..., Any] | None:
    """``sm_signing.verify_hybrid``, or ``None`` when the ``pq`` extra is missing.

    ``KeySource`` is imported with it on purpose. It exists only in the releases
    that apply the trusted-key rule of ``pq-required``, never pin implicitly and
    bound their input; an older install is treated as absent instead of being
    asked to enforce rules it does not have.
    """
    try:
        from sm_signing import KeySource, verify_hybrid  # noqa: F401
    except ImportError:
        return None
    return cast(Callable[..., Any], verify_hybrid)


def find_container(payload: object) -> tuple[bool, Any]:
    """``(present, value)`` for the hybrid container of a badge ``payload``.

    ``present`` is true when ``extensions`` is an object that has the
    :data:`PQ_EXTENSION_KEY` member, whatever its value. Never raises.
    """
    if not isinstance(payload, dict):
        return False, None
    extensions = payload.get("extensions")
    if not isinstance(extensions, dict) or PQ_EXTENSION_KEY not in extensions:
        return False, None
    return True, extensions[PQ_EXTENSION_KEY]


def find_signer(payload: object) -> Any:
    """The value of :data:`PQ_SIGNER_KEY` in a badge ``payload``; a private
    sentinel that equals nothing when the member is absent. Never raises."""
    if not isinstance(payload, dict):
        return _MISSING
    extensions = payload.get("extensions")
    if not isinstance(extensions, dict):
        return _MISSING
    return extensions.get(PQ_SIGNER_KEY, _MISSING)


def sign_container(
    signers: Signer | Sequence[Signer],
    canonical_for: Callable[[dict[str, Any]], bytes],
    *,
    include_pub: bool,
) -> dict[str, Any]:
    """Build the signed container for a badge payload.

    ``canonical_for(container)`` returns the payload's canonical bytes with
    ``container`` embedded. It is called once, with the container whose entries
    have no ``sig`` yet.
    """
    try:
        from sm_signing import complete_container, prepare_container
    except ImportError as exc:
        raise PQUnavailableError(
            f"issuing a hybrid badge needs the hybrid profile implementation; {_INSTALL_HINT}"
        ) from exc
    prepared: dict[str, Any] = prepare_container(signers, include_pub=include_pub)
    completed: dict[str, Any] = complete_container(prepared, signers, canonical_for(prepared))
    return completed


def signing_input(container: Any, canonical_for: Callable[[dict[str, Any]], bytes]) -> bytes:
    """The exact bytes an ML-DSA key signs for a payload that carries ``container``."""
    try:
        from sm_signing import hybrid_signing_input, strip_signatures
    except ImportError as exc:
        raise PQUnavailableError(
            f"computing the post-quantum signing input needs the hybrid profile "
            f"implementation; {_INSTALL_HINT}"
        ) from exc
    message: bytes = hybrid_signing_input(canonical_for(strip_signatures(container)))
    return message


def _check_without_implementation(
    present: bool,
    *,
    required: bool,
    binding_store: BindingStore | None,
    subject: str,
    subject_is_canonical: bool,
) -> PQCheck:
    """The verdict of a verifier that has no profile implementation (SPEC.md
    §16.5). Nothing in the container is examined.

    A binding store is still honoured as far as it can be: a pin is a commitment
    that a signature from the pinned key verifies, and that cannot be established
    here, so a badge from a pinned signer is rejected under ``auto`` too. The
    alternative, accepting it as "not checked", would let a missing dependency
    silently undo the pin.
    """
    status, reason = PQ_NOT_CHECKED, "backend-unavailable" if present else "no-container"
    detail = (
        f"the post-quantum container was not checked; {_INSTALL_HINT}"
        if present
        else "the badge carries no post-quantum container"
    )
    if binding_store is None:
        return PQCheck(not required, present, status, reason, detail)
    if not subject_is_canonical:
        return PQCheck(
            False,
            present,
            PQ_FAILED,
            "invalid-subject",
            "a binding store needs signed_by to be a canonical Ed25519 did:key",
        )
    pinned = binding_store.get(subject) is not None
    if pinned:
        detail = (
            f"{subject} has a pinned post-quantum key, so a verified signature from "
            f"that key is required; {detail}"
        )
    return PQCheck(
        not required and not pinned, present, status, reason, detail, pin_required=pinned
    )


def check(
    present: bool,
    container: Any,
    canonical_for: Callable[[dict[str, Any]], bytes],
    *,
    policy: str,
    resolver: PQKeyResolver | None,
    binding_store: BindingStore | None,
    subject: str,
    subject_is_canonical: bool,
    signer: Any,
    trust_inline_pub: bool = False,
    pin_new: bool = False,
) -> PQCheck:
    """Decide what the container adds, under ``policy``, for a badge whose
    Ed25519 signature has already verified.

    ``subject`` is the envelope's ``signed_by``: the Ed25519 identity whose key
    verified the signature. It is what a pin in ``binding_store`` is looked up
    (and, with ``pin_new``, recorded) under, so with a store it must be the
    canonical spelling of that ``did:key`` (``subject_is_canonical``); any other
    spelling is rejected (``invalid-subject``) instead of being treated as a
    second, unpinned name.

    ``signer`` is what :func:`find_signer` returned for the payload. A badge that
    carries a container must name ``subject`` there; otherwise the container was
    made for another signer's badge, or for nobody's, and the badge is rejected
    (``signer-mismatch``) before any key is looked at and before anything could
    be pinned.

    ``trust_inline_pub`` lets a key that only the badge's own ``pub`` vouches for
    satisfy ``pq-required``. ``pin_new`` lets an accepted badge whose every entry
    verified pin its key for a signer that has no pin yet; verification never
    writes to the store otherwise.

    Never raises for a bad badge, nor for a resolver that raises. An exception
    raised by ``binding_store`` itself propagates: it says the store is
    unavailable, which is not a property of the badge. With the ``pq`` extra
    missing, a container is not examined at all: ``auto`` accepts on the Ed25519
    signature and says so (``not-checked`` / ``backend-unavailable``) unless the
    signer is pinned; ``pq-required`` rejects.
    """
    if policy == "classical":
        return PQCheck(
            True,
            present,
            PQ_NOT_CHECKED,
            "policy-classical",
            "policy 'classical' ignores the post-quantum container",
        )
    required = policy == "pq-required"
    if not present and binding_store is None:
        # Nothing to check and no pin to consult: the profile implementation is
        # not needed, and not imported.
        return PQCheck(
            not required,
            False,
            PQ_NOT_CHECKED,
            "no-container",
            "the badge carries no post-quantum container",
        )
    verify_hybrid = _load_verify_hybrid()
    if verify_hybrid is None:
        return _check_without_implementation(
            present,
            required=required,
            binding_store=binding_store,
            subject=subject,
            subject_is_canonical=subject_is_canonical,
        )
    if present and container is None:
        return PQCheck(
            False, True, PQ_FAILED, "malformed-container", "container must be a JSON object"
        )
    if present and not (isinstance(signer, str) and signer == subject):
        return PQCheck(
            False,
            True,
            PQ_FAILED,
            PQ_SIGNER_MISMATCH,
            f"a badge that carries post-quantum signatures must name its signer in "
            f"extensions[{PQ_SIGNER_KEY!r}], and that must equal signed_by ({subject})",
        )
    try:
        result = verify_hybrid(
            container if present else None,
            canonical_for,
            classical_ok=True,
            policy=policy,
            resolver=resolver,
            binding_store=binding_store,
            subject=subject if binding_store is not None else None,
            trust_inline_pub=trust_inline_pub,
            pin_new=pin_new,
        )
    except RecursionError:
        return PQCheck(
            False,
            present,
            PQ_FAILED,
            "malformed-container",
            "container is nested too deeply to process",
        )
    return PQCheck(
        bool(result.accepted),
        present,
        str(result.pq_status),
        str(result.reason),
        str(result.detail),
        key_source=None if result.key_source is None else str(result.key_source),
        pin_required=bool(result.pin_required),
    )
