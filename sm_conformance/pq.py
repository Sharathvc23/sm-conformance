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

A trusted key is trusted **for one signer**. The resolver is asked
``(issuer, alg, kid)``, where ``issuer`` is the Ed25519 ``did:key`` that signed
the badge being verified, and a key it holds for another signer is not a key for
this one (:func:`pq_issuer_key_resolver`, :class:`PQKeyIssuerError`).
"""

from __future__ import annotations

import hashlib
import inspect
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any, cast

import base58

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

#: ``pq_reason`` when the key an entry names is one the verifier holds for
#: **another** signer (the resolver raised :class:`PQKeyIssuerError`). A failure
#: under ``auto`` as well as ``pq-required``: the verifier knows whose key it is,
#: and it is not this signer's. Specific to this package, like ``signer-mismatch``.
PQ_KEY_ISSUER_MISMATCH = "key-issuer-mismatch"

#: ``pq_key_source`` values: where the ML-DSA key behind ``pq_status`` came from.
#: ``resolver``: the verifier's key resolver returned it. ``pinned``: it is the
#: key pinned for the signer in the binding store. ``inline``: only the badge's
#: own ``pub`` vouches for it.
PQ_KEY_RESOLVER = "resolver"
PQ_KEY_PINNED = "pinned"
PQ_KEY_INLINE = "inline"
PQ_KEY_SOURCES = (PQ_KEY_RESOLVER, PQ_KEY_PINNED, PQ_KEY_INLINE)

#: ``resolver(issuer, alg, kid)``: the raw ML-DSA public key the verifier trusts
#: **for that issuer**, or ``None``. ``issuer`` is the Ed25519 ``did:key`` that
#: signed the badge being verified (its ``signed_by``, in canonical form); ``alg``
#: and ``kid`` are those of one container entry. A key is trusted only for the
#: issuer it was registered for: a resolver MUST NOT return a key merely because
#: it is one of the keys it holds. It is asked for every entry, with or without
#: ``pub``, and a key it returns is the key that is used: it is checked against
#: ``kid``, and an entry whose ``pub`` is a different key fails
#: (``key-conflict``). Returns ``None`` when it has no key for that issuer under
#: that ``kid``. Returning ``None`` never rejects a badge by itself: under
#: ``auto`` the entry is then ``not-checked`` / ``key-untrusted`` (the badge is
#: accepted on its Ed25519 signature), under ``pq-required`` the badge is
#: rejected. Two exceptions let a resolver say more than ``None``:
#:
#: * :class:`PQKeyIssuerError`: it knows the key, but holds it for a different
#:   issuer. The badge is rejected under ``auto`` as well (``key-issuer-mismatch``).
#:   A resolver MUST raise it for the badge to be rejected under ``auto``.
#: * :class:`PQKeyNotEnrolledError`: it holds keys for this issuer, and the
#:   ``kid`` is not one of them. Treated as ``None``, except that trust on first
#:   use (``pq_trust_inline_pub``) is then refused for this issuer: an in-badge
#:   key never overrides a signer the resolver knows. A resolver that holds keys
#:   per issuer MUST raise it, or ``pq_trust_inline_pub`` cannot tell an enrolled
#:   signer from an unknown one. For that reason ``pq_trust_inline_pub=True``
#:   together with a resolver is honoured only when the resolver is marked
#:   issuer-aware (:data:`PQ_ISSUER_AWARE_MARKER`); otherwise it raises
#:   ``ValueError``.
#:
#: If it raises anything else, or returns anything else, the badge is rejected
#: (``resolver-error``). :func:`pq_issuer_key_resolver` builds a resolver that
#: follows this whole contract from a map of issuers to keys.
PQKeyResolver = Callable[[str, str, str], bytes | None]

#: Longest text accepted as an Ed25519 ``did:key`` before it is decoded. The one
#: valid spelling is 56 characters (``did:key:z6Mk`` and 44 more).
MAX_DID_KEY_CHARS = 64

#: Longest text accepted as a multibase ML-DSA public key before it is decoded
#: (ML-DSA-87: 3,544 characters).
MAX_PUB_CHARS = 4096

#: Most issuers, and most keys per issuer, :func:`pq_issuer_key_resolver` accepts.
MAX_TRUSTED_ISSUERS = 4096
MAX_KEYS_PER_ISSUER = 16

#: The attribute that marks a key resolver as issuer-aware: one that, for an
#: issuer it holds keys for, raises :class:`PQKeyNotEnrolledError` for any other
#: ``kid`` instead of returning ``None``. ``pq_trust_inline_pub=True`` together
#: with a resolver is honoured only when the resolver carries this attribute set
#: to ``True``; otherwise verification raises ``ValueError``. A resolver that
#: returns ``None`` there cannot be told apart from one that has never heard of
#: the signer, and trust on first use would then let the badge's own key stand in
#: for the enrolled one. :func:`pq_issuer_key_resolver` sets it; a caller-written
#: resolver that keeps the contract may set it itself
#: (``resolver.__sm_pq_issuer_aware__ = True``).
PQ_ISSUER_AWARE_MARKER = "__sm_pq_issuer_aware__"
#: Former name of :data:`PQ_ISSUER_AWARE_MARKER`, kept as an alias.
PQ_ISSUER_AWARE_ATTR = PQ_ISSUER_AWARE_MARKER

_ED25519_MULTICODEC = b"\xed\x01"

_INSTALL_HINT = "install the 'pq' extra: pip install 'sm-conformance[pq]'"

_MISSING: Any = object()


class PQUnavailableError(RuntimeError):
    """A post-quantum operation was requested but the ``pq`` extra is not installed."""


class PQKeyIssuerError(LookupError):
    """Raised by a key resolver: the key named by ``kid`` is one the verifier
    holds, but for another issuer than the one it was asked about.

    It is not "no key". An entry that names such a key rejects the badge under
    ``auto`` and ``pq-required`` with reason ``key-issuer-mismatch``: a key
    trusted for one signer is never accepted, as trusted or as merely "inline",
    under another signer's Ed25519 identity.
    """


class PQKeyNotEnrolledError(LookupError):
    """Raised by a key resolver: it holds ML-DSA keys for this issuer, and the
    key named by ``kid`` is not one of them.

    It is "no key" for this entry, as ``None`` is, with one difference: the
    issuer is enrolled, so a key that only the badge's own ``pub`` vouches for is
    never trusted for it, even with ``pq_trust_inline_pub=True``. Trust on first
    use applies only to a signer the verifier has no record of. Under ``auto``
    the entry is ``not-checked`` / ``key-untrusted``, under ``pq-required`` the
    badge is rejected, and with ``pq_pin_new`` the in-badge key is never pinned.
    """


def is_canonical_did_key(did_key: object) -> bool:
    """Whether ``did_key`` is an Ed25519 ``did:key`` in its one canonical spelling.

    The length is checked before anything is decoded. Never raises.
    """
    if not isinstance(did_key, str) or len(did_key) > MAX_DID_KEY_CHARS:
        return False
    if not did_key.startswith("did:key:z"):
        return False
    try:
        decoded = base58.b58decode(did_key[len("did:key:z") :])
    except ValueError:
        return False
    if len(decoded) != 34 or not decoded.startswith(_ED25519_MULTICODEC):
        return False
    return "did:key:z" + base58.b58encode(decoded).decode("ascii") == did_key


def pq_issuer_key_resolver(
    trusted: Mapping[str, Iterable[str]],
) -> PQKeyResolver:
    """A :data:`PQKeyResolver` over ``trusted``: for each issuer, the ML-DSA
    public keys the verifier trusts **for that issuer**.

    ``trusted`` maps an issuer (the Ed25519 ``did:key`` of a badge's
    ``signed_by``, canonical form) to its keys, each in the form of a container's
    ``pub`` member: multibase (base58btc, leading ``z``) of
    ``multicodec || raw public key``.

    The resolver returns a key only for the issuer it is listed under. Asked for
    a key that is listed, but only under other issuers, it raises
    :class:`PQKeyIssuerError`, so the badge is rejected (``key-issuer-mismatch``)
    under ``auto`` as well as ``pq-required``. Asked about an issuer it holds
    keys for, under a ``kid`` that is none of them, it raises
    :class:`PQKeyNotEnrolledError`, so ``pq_trust_inline_pub`` cannot put an
    in-badge key in place of the issuer's enrolled keys. Asked about an issuer it
    holds no key for, it returns ``None``. The resolver is marked issuer-aware
    (:data:`PQ_ISSUER_AWARE_MARKER`), so it may be combined with
    ``pq_trust_inline_pub=True``.

    Raises ``ValueError`` / ``TypeError`` for a map that is not of this shape (an
    issuer that is not a canonical Ed25519 ``did:key``, a key that is not a
    multibase ML-DSA public key, more than :data:`MAX_TRUSTED_ISSUERS` issuers or
    :data:`MAX_KEYS_PER_ISSUER` keys for one), and :class:`PQUnavailableError`
    without the ``pq`` extra.
    """
    try:
        from sm_signing import SigningError, multikey_decode
    except ImportError as exc:
        raise PQUnavailableError(
            f"a resolver over ML-DSA public keys needs the hybrid profile "
            f"implementation; {_INSTALL_HINT}"
        ) from exc
    if not isinstance(trusted, Mapping):
        raise TypeError("trusted keys must be a mapping: issuer did:key -> list of public keys")
    if len(trusted) > MAX_TRUSTED_ISSUERS:
        raise ValueError(f"more than {MAX_TRUSTED_ISSUERS} issuers")
    by_issuer: dict[tuple[str, str, str], bytes] = {}
    known: set[tuple[str, str]] = set()
    enrolled: set[str] = set()
    for issuer, keys in trusted.items():
        if not is_canonical_did_key(issuer):
            raise ValueError(f"issuer is not a canonical Ed25519 did:key: {_short(issuer)}")
        if isinstance(keys, str | bytes) or not isinstance(keys, Iterable):
            raise TypeError(f"the keys of {issuer} must be a list of multibase public keys")
        listed = list(keys)
        if len(listed) > MAX_KEYS_PER_ISSUER:
            raise ValueError(f"more than {MAX_KEYS_PER_ISSUER} keys for {issuer}")
        for encoded in listed:
            if not isinstance(encoded, str) or len(encoded) > MAX_PUB_CHARS:
                raise ValueError(f"a key of {issuer} is not a multibase ML-DSA public key")
            try:
                alg, raw = multikey_decode(encoded, max_len=MAX_PUB_CHARS)
            except (ValueError, SigningError) as exc:
                raise ValueError(
                    f"a key of {issuer} is not a multibase ML-DSA public key: {exc}"
                ) from exc
            if not alg.is_post_quantum:
                raise ValueError(f"a key of {issuer} is an {alg} key, not an ML-DSA public key")
            kid = "sha256:" + hashlib.sha256(raw).hexdigest()
            by_issuer[(issuer, str(alg), kid)] = raw
            known.add((str(alg), kid))
            enrolled.add(issuer)

    def resolve(issuer: str, alg: str, kid: str) -> bytes | None:
        found = by_issuer.get((issuer, str(alg), kid))
        if found is not None:
            return found
        if (str(alg), kid) in known:
            raise PQKeyIssuerError(
                f"key {kid} is trusted for another issuer, not for {_short(issuer)}"
            )
        if issuer in enrolled:
            raise PQKeyNotEnrolledError(
                f"key {kid} is not one of the keys trusted for {_short(issuer)}"
            )
        return None

    setattr(resolve, PQ_ISSUER_AWARE_MARKER, True)
    return resolve


def is_issuer_aware(resolver: object) -> bool:
    """Whether ``resolver`` is marked issuer-aware (:data:`PQ_ISSUER_AWARE_MARKER`)."""
    return getattr(resolver, PQ_ISSUER_AWARE_MARKER, False) is True


def require_issuer_aware(resolver: object, trust_inline_pub: bool) -> None:
    """Raise ``ValueError`` when ``trust_inline_pub`` is combined with a resolver
    that is not marked issuer-aware. Without a resolver, or without the switch,
    nothing is required."""
    if trust_inline_pub and resolver is not None and not is_issuer_aware(resolver):
        raise ValueError(
            "pq_trust_inline_pub=True with a key resolver needs an issuer-aware resolver: "
            "build it with sm_conformance.pq_issuer_key_resolver(...), or set "
            f"{PQ_ISSUER_AWARE_MARKER} = True on a resolver that raises "
            "PQKeyNotEnrolledError (never returns None) for an unknown kid of a signer "
            "it holds keys for"
        )


def _short(value: object) -> str:
    """A short repr for messages: hostile values are not echoed at full length."""
    text = value if isinstance(value, str) else repr(value)
    return text if len(text) <= 80 else text[:80] + "..."


class DeferredPins:
    """A binding store that reads ``store`` and holds back what would be pinned.

    A pin may be written only after **every** check of a verification has
    accepted the object, and a verification that has more checks to make after
    the post-quantum one (the admission gates of ``verify_badge``) cannot let the
    signature check write it. It gives the signature check this object instead:
    :meth:`get` reads the real store, :meth:`pin` only records the request, and
    :meth:`commit`, called once the object is accepted, writes it. An object that
    is rejected in between leaves the real store untouched.
    """

    def __init__(self, store: BindingStore) -> None:
        self._store = store
        self._pending: dict[str, Any] = {}

    def get(self, subject: str) -> Any:
        return self._store.get(subject)

    def pin(self, subject: str, alg: Any, kid: str, *, pub: str | None = None) -> Any:
        from sm_signing import BindingConflict, PinnedBinding

        held = self._pending.get(subject)
        if held is not None:
            if (held.alg, held.kid) == (alg, kid):
                return held
            raise BindingConflict(
                f"{subject} is already being pinned to {held.alg} {held.kid}; refusing {alg} {kid}"
            )
        binding = PinnedBinding(subject=subject, alg=alg, kid=kid, first_seen=time.time(), pub=pub)
        self._pending[subject] = binding
        return binding

    @property
    def pending(self) -> bool:
        """Whether a pin is waiting to be written."""
        return bool(self._pending)

    def unstage(self, subject: str) -> bool:
        """Drop the pin held for ``subject``, if any. Returns whether there was one."""
        return self._pending.pop(subject, None) is not None

    def discard(self) -> None:
        """Drop every held pin without writing it."""
        self._pending = {}

    def commit(self) -> str | None:
        """Write the held pins to the real store. Returns ``None``, or one
        sentence saying why a pin could not be written: the subject was pinned to
        another key in the meantime. The caller then rejects the object."""
        if not self._pending:
            # Nothing was held: also the only case without the ``pq`` extra.
            return None
        from sm_signing import BindingConflict

        pending, self._pending = self._pending, {}
        for subject, held in pending.items():
            try:
                written = self._store.pin(subject, held.alg, held.kid, pub=held.pub)
            except BindingConflict as exc:
                return str(exc)
            if (written.alg, written.kid) != (held.alg, held.kid):
                return (
                    f"{subject} is pinned to {written.alg} {written.kid}; "
                    f"no verified signature is from that key"
                )
        return None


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
    if pq_key_resolver is not None:
        shape = "pq_key_resolver must be callable: (issuer, alg, kid) -> public key bytes or None"
        if not callable(pq_key_resolver):
            raise TypeError(shape)
        try:
            inspect.signature(pq_key_resolver).bind("issuer", "alg", "kid")
        except TypeError as exc:
            # A resolver written for (alg, kid) cannot say whose key it returns.
            raise TypeError(f"{shape}; this one cannot be called that way: {exc}") from exc
        except ValueError:
            pass  # no introspectable signature (some builtins): it is called as documented
    # Trust on first use with a resolver needs one that can say "this signer is
    # enrolled" (SPEC.md §16); a bare one that answers None cannot.
    require_issuer_aware(pq_key_resolver, pq_trust_inline_pub)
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
    build of the cryptography library with ML-DSA support, which the extra requires. A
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
    verified the signature. It is the ``issuer`` ``resolver`` is asked about, and
    what a pin in ``binding_store`` is looked up (and, with ``pin_new``, recorded)
    under. So wherever a key is looked up by name (a store is given, or a
    resolver is given and there is a container to check) it must be the canonical
    spelling of that ``did:key`` (``subject_is_canonical``); any other spelling is
    rejected (``invalid-subject``) instead of being treated as a second name with
    no keys and no pin.

    ``resolver`` is the verifier's ``(issuer, alg, kid)`` resolver. It is never
    handed to the profile implementation as it is: a closure over ``subject`` is,
    so a key can only be found under the signer of this badge.

    ``signer`` is what :func:`find_signer` returned for the payload. A badge that
    carries a container must name ``subject`` there; otherwise the container was
    made for another signer's badge, or for nobody's, and the badge is rejected
    (``signer-mismatch``) before any key is looked at and before anything could
    be pinned.

    ``trust_inline_pub`` lets a key that only the badge's own ``pub`` vouches for
    be trusted: it satisfies ``pq-required``, it counts under ``auto`` when a
    resolver holds no key for the signer, and ``pin_new`` may pin it (trust on
    first use). It applies only to a signer the verifier has no record of. For a
    signer the resolver holds keys for (it raised :class:`PQKeyNotEnrolledError`)
    or one with a pin, an in-badge key that differs from the enrolled key is
    treated exactly as without the switch: never trusted, never pinned. Without
    it:

    * when a ``resolver`` is given and returns nothing for this signer's ``kid``,
      an entry that verifies only under its own ``pub`` is ``not-checked`` /
      ``key-untrusted``, under ``auto`` as under ``pq-required``: an unknown key
      is not an inline key;
    * ``pin_new`` pins only a key the verifier vouches for (``resolver`` or
      ``pinned``), never a key only the badge carries. Otherwise whoever holds the
      Ed25519 key could pin an ML-DSA key of their own and lock the real signer
      out.

    ``pin_new`` lets an accepted badge whose every entry verified pin its key for
    a signer that has no pin yet; verification never writes to the store
    otherwise. A caller that still has checks to make passes a
    :class:`DeferredPins` as ``binding_store`` and commits it after its last
    check; given a plain store, the pin is written before this returns.

    Never raises for a bad badge, nor for a resolver that raises. An exception
    raised by ``binding_store`` itself propagates: it says the store is
    unavailable, which is not a property of the badge. With the ``pq`` extra
    missing, a container is not examined at all: ``auto`` accepts on the Ed25519
    signature and says so (``not-checked`` / ``backend-unavailable``) unless the
    signer is pinned; ``pq-required`` rejects.

    ``trust_inline_pub`` together with a ``resolver`` that is not marked
    issuer-aware raises ``ValueError`` (:data:`PQ_ISSUER_AWARE_MARKER`).
    """
    require_issuer_aware(resolver, trust_inline_pub)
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
            f"extensions[{PQ_SIGNER_KEY!r}], and that must equal signed_by ({_short(subject)})",
        )
    if present and resolver is not None and not subject_is_canonical:
        # The resolver is asked by name; an alias of the name has no keys.
        return PQCheck(
            False,
            True,
            PQ_FAILED,
            "invalid-subject",
            "a key resolver needs signed_by to be a canonical Ed25519 did:key",
        )
    # Pins are always staged, so a pin resting on a key only the badge carries
    # can be withdrawn before it is written (rule: never pin an inline-only key).
    # A stage the caller passed in is committed by the caller, after its own
    # last check; a stage made here is committed below.
    own_stage: DeferredPins | None = None
    stage: DeferredPins | None = None
    if pin_new and binding_store is not None:
        if isinstance(binding_store, DeferredPins):
            stage = binding_store
        else:
            stage = own_stage = DeferredPins(binding_store)
    checked = _verify_container(
        verify_hybrid,
        present,
        container,
        canonical_for,
        policy=policy,
        resolver=resolver,
        store=stage if stage is not None else binding_store,
        subject=subject,
        trust_inline_pub=trust_inline_pub,
        pin_new=pin_new,
        stage=stage,
    )
    if own_stage is None:
        return checked
    if not checked.accepted:
        own_stage.discard()
        return checked
    conflict = own_stage.commit()
    if conflict is None:
        return checked
    return PQCheck(False, present, PQ_FAILED, "binding-mismatch", conflict, pin_required=True)


def _verify_container(
    verify_hybrid: Callable[..., Any],
    present: bool,
    container: Any,
    canonical_for: Callable[[dict[str, Any]], bytes],
    *,
    policy: str,
    resolver: PQKeyResolver | None,
    store: Any,
    subject: str,
    trust_inline_pub: bool,
    pin_new: bool,
    stage: DeferredPins | None,
) -> PQCheck:
    """Run the profile implementation for one badge and apply this package's
    rules on top of it (issuer mismatch, inline-only keys). Pins, if any, are
    only staged in ``stage``; nothing is written to the verifier's store here."""
    refused: dict[tuple[str, str], str] = {}
    enrolled: set[tuple[str, str]] = set()
    try:
        result = verify_hybrid(
            container if present else None,
            canonical_for,
            classical_ok=True,
            policy=policy,
            resolver=_for_issuer(resolver, subject, refused, enrolled),
            binding_store=store,
            subject=subject if store is not None else None,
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
    if refused and not result.accepted and str(result.reason) == "resolver-error":
        # Say what happened: the resolver did not fail, it refused the key.
        for entry in result.entries:
            why = refused.get((str(entry.alg), str(entry.kid)))
            if str(entry.status) == PQ_FAILED and why is not None:
                return PQCheck(
                    False,
                    present,
                    PQ_FAILED,
                    PQ_KEY_ISSUER_MISMATCH,
                    f"rejected under '{policy}': {why}",
                    pin_required=bool(result.pin_required),
                )
            if str(entry.status) == PQ_FAILED:
                break
    checked = PQCheck(
        bool(result.accepted),
        present,
        str(result.pq_status),
        str(result.reason),
        str(result.detail),
        key_source=None if result.key_source is None else str(result.key_source),
        pin_required=bool(result.pin_required),
    )
    # Trust on first use is for a signer the verifier has no record of. When the
    # resolver said it holds keys for this signer, an in-badge key is treated as
    # without the switch. (A pinned signer needs nothing here: the profile
    # implementation already refuses any key but the pinned one.)
    if trust_inline_pub and not enrolled:
        return checked
    return _distrust_inline(
        checked,
        result.entries,
        policy=policy,
        resolver=resolver,
        stage=stage,
        subject=subject,
        enrolled=bool(enrolled),
    )


def _distrust_inline(
    checked: PQCheck,
    entries: Sequence[Any],
    *,
    policy: str,
    resolver: PQKeyResolver | None,
    stage: DeferredPins | None,
    subject: str,
    enrolled: bool,
) -> PQCheck:
    """The rule for a key only the badge carries, when the verifier has not
    opted in to trusting such a key (``trust_inline_pub=False``), or has opted in
    but the resolver holds keys for this signer (``enrolled``).

    1. With a resolver, an entry that verified only under its own ``pub`` is not
       trusted: the resolver was asked and holds no key for this signer's
       ``kid``. Unless another entry verified under a trusted key, the result
       becomes ``not-checked`` / ``key-untrusted``: accepted on Ed25519 under
       ``auto``, rejected under ``pq-required``. (Without the switch the profile
       implementation already reports such an entry as ``key-untrusted`` under
       ``pq-required``, and for a pinned signer; with the switch it does not,
       which is why ``pq-required`` is handled here too.)
    2. A pin staged on the strength of such an entry is withdrawn: a pin is
       written only when every entry verified under a key the verifier vouches
       for.
    """
    inline_only = [
        e
        for e in entries
        if str(e.status) == PQ_VERIFIED
        and e.key_source is not None
        and str(e.key_source) == PQ_KEY_INLINE
    ]
    if not inline_only:
        return checked
    if resolver is not None and checked.accepted and checked.status == PQ_VERIFIED:
        trusted = [
            e
            for e in entries
            if str(e.status) == PQ_VERIFIED
            and e.key_source is not None
            and str(e.key_source) != PQ_KEY_INLINE
        ]
        if trusted:
            checked = replace(
                checked,
                key_source=str(trusted[0].key_source),
                detail=f"accepted under '{policy}': {trusted[0].detail}",
            )
        else:
            accepted = policy != "pq-required" and not checked.pin_required
            holds = (
                "holds other keys for this signer, so pq_trust_inline_pub does not apply"
                if enrolled
                else "holds no key for this signer and kid"
            )
            checked = replace(
                checked,
                accepted=accepted,
                status=PQ_NOT_CHECKED,
                reason="key-untrusted",
                detail=(
                    f"{'accepted' if accepted else 'rejected'} under '{policy}': the ML-DSA "
                    f"signature verifies only under the badge's own 'pub', and the key "
                    f"resolver {holds}; the post-quantum signature is not trusted"
                ),
                key_source=PQ_KEY_INLINE,
            )
    if stage is not None and stage.unstage(subject):
        why = (
            "the key resolver holds other keys for this signer"
            if enrolled
            else "pq_trust_inline_pub=True pins it on first use"
        )
        checked = replace(
            checked,
            detail=(
                f"{checked.detail}; no pin was written: only the badge's own 'pub' vouches "
                f"for its key ({why})"
            ),
        )
    return checked


def is_trusted_verified(status: str, key_source: str | None) -> bool:
    """Whether a post-quantum outcome is a verified signature under a key the
    verifier vouches for (its resolver, or the signer's pin).

    A signature that verified only under the badge's own ``pub`` is not: anyone
    who can forge the Ed25519 signature can produce one. It is what
    ``pq_verified`` and the ``pq_signature`` gate report.
    """
    return status == PQ_VERIFIED and key_source in (PQ_KEY_RESOLVER, PQ_KEY_PINNED)


def _for_issuer(
    resolver: PQKeyResolver | None,
    issuer: str,
    refused: dict[tuple[str, str], str],
    enrolled: set[tuple[str, str]],
) -> Callable[[Any, str], bytes | None] | None:
    """``resolver`` narrowed to one issuer: the ``(alg, kid)`` resolver the
    profile implementation is given for one badge.

    This closure is the whole of the issuer rule on the verify path. The profile
    implementation only ever sees keys the verifier's resolver returned for
    ``issuer``, so no key held for another signer can come out as trusted. A
    :class:`PQKeyIssuerError` is noted in ``refused`` and raised again: the
    implementation then fails the entry, and :func:`check` reports why. A
    :class:`PQKeyNotEnrolledError` is noted in ``enrolled`` and answered with
    ``None``: no key for this entry, and no trust on first use for this issuer.
    """
    if resolver is None:
        return None

    def resolve(alg: Any, kid: str) -> bytes | None:
        try:
            return resolver(issuer, str(alg), kid)
        except PQKeyNotEnrolledError:
            enrolled.add((str(alg), kid))
            return None
        except PQKeyIssuerError as exc:
            refused[(str(alg), kid)] = str(exc) or "the key is trusted for another issuer"
            raise

    return resolve
