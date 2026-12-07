"""Trust on first use with a key resolver needs an issuer-aware resolver.

SPEC.md §16.4. Needs the ``pq`` extra, except where a test says otherwise.

The attacker holds the runtime's Ed25519 key and an ML-DSA key of their own,
which they put in the badge's ``pub``. The verifier has opted in to trust on
first use (``pq_trust_inline_pub=True``) and passes a resolver of its own
writing that holds the runtime's real key but answers ``None`` for any other
``kid``. Such a resolver cannot be told apart from one that has never heard of
the runtime, so before this rule the attacker's key was accepted under
``pq-required`` and pinned.

WAYS TO GET A WRONG ANSWER WITHOUT AN EXCEPTION (each has a test)
  1. the attacker's key accepted, or pinned, through a bare resolver
                                    -> ``test_a_bare_resolver_with_trust_*``
  2. a truthy marker that is not ``True`` counted as the marker
                                    -> ``test_only_true_counts_as_the_marker``
  3. trust on first use without a resolver silently refused too
                                    -> ``test_trust_on_first_use_without_a_resolver_*``
  4. the default path (no trust on first use) changing its verdicts
                                    -> ``test_the_default_path_is_unchanged``
"""

from __future__ import annotations

import sys
from typing import Any

import pytest
from pq_support import (
    COMPLETED,
    LAB_SEED,
    NOW,
    OTHER_SEED,
    RUNTIME_SEED,
    badge,
    did_of,
    kid_of,
    new_store,
    pq_signer,
    require_pq,
    resolver_for,
    trusted_keys,
)

from sm_conformance import (
    PQ_ISSUER_AWARE_MARKER,
    PQKeyNotEnrolledError,
    PQUnavailableError,
    PQVerificationError,
    counter_sign,
    pq_issuer_key_resolver,
    verify_badge,
    verify_countersigned,
    verify_countersigned_signatures,
    verify_envelope,
    verify_signatures,
)
from sm_conformance import pq as pq_module

ENTRY_POINTS = (verify_signatures, verify_envelope)


def _keys() -> tuple[Any, Any]:
    return pq_signer(), pq_signer()


# --- 1. the attack: refused at call time ------------------------------------------


@pytest.mark.parametrize("policy", ["auto", "pq-required"])
def test_a_bare_resolver_with_trust_on_first_use_raises(policy: str) -> None:
    require_pq()
    real, attacker = _keys()
    forged = badge(pq_signer=attacker)
    store = new_store()
    kw: dict[str, Any] = {
        "pq_policy": policy,
        "pq_key_resolver": resolver_for(real),
        "pq_binding_store": store,
        "pq_trust_inline_pub": True,
        "pq_pin_new": True,
    }
    for function in ENTRY_POINTS:
        with pytest.raises(ValueError, match="pq_issuer_key_resolver") as err:
            function(forged, **kw)
        assert PQ_ISSUER_AWARE_MARKER in str(err.value)
    with pytest.raises(ValueError, match="issuer-aware"):
        verify_badge(forged, now=NOW, **kw)
    assert store.get(did_of(RUNTIME_SEED)) is None


def test_the_countersigned_paths_and_the_low_level_check_refuse_it() -> None:
    require_pq()
    real, attacker = _keys()
    wrapped = counter_sign(badge(pq_signer=attacker), LAB_SEED, COMPLETED)
    kw: dict[str, Any] = {"pq_key_resolver": resolver_for(real), "pq_trust_inline_pub": True}
    for function in (verify_countersigned, verify_countersigned_signatures):
        with pytest.raises(ValueError, match="issuer-aware"):
            function(wrapped, **kw)
    with pytest.raises(ValueError, match="issuer-aware"):
        pq_module.check(
            True,
            {},
            lambda _c: b"",
            policy="pq-required",
            resolver=resolver_for(real),
            binding_store=None,
            subject=did_of(RUNTIME_SEED),
            subject_is_canonical=True,
            signer=did_of(RUNTIME_SEED),
            trust_inline_pub=True,
        )


@pytest.mark.parametrize("switch", [True, 1, "yes"])
def test_the_low_level_check_refuses_any_truthy_switch(switch: Any) -> None:
    """``pq.check`` called directly, with a valid attacker container, a resolver
    that answers ``None`` and any truthy switch: refused, never ``verified``."""
    require_pq()
    from sm_conformance.badge import _canonical_for

    forged = badge(pq_signer=pq_signer())
    payload = forged["payload"]
    present, container = pq_module.find_container(payload)
    assert present

    def bare(issuer: str, alg: str, kid: str) -> bytes | None:
        return None

    with pytest.raises(ValueError, match="issuer-aware") as err:
        pq_module.check(
            present,
            container,
            _canonical_for(payload),
            policy="pq-required",
            resolver=bare,
            binding_store=None,
            subject=did_of(RUNTIME_SEED),
            subject_is_canonical=True,
            signer=pq_module.find_signer(payload),
            trust_inline_pub=switch,
        )
    assert PQ_ISSUER_AWARE_MARKER in str(err.value)


def test_the_marker_names_and_the_predicate_are_exported() -> None:
    import sm_conformance

    assert sm_conformance.PQ_ISSUER_AWARE_MARKER == "__sm_pq_issuer_aware__"
    assert sm_conformance.PQ_ISSUER_AWARE_ATTR is sm_conformance.PQ_ISSUER_AWARE_MARKER
    assert {"PQ_ISSUER_AWARE_MARKER", "PQ_ISSUER_AWARE_ATTR", "is_issuer_aware"} <= set(
        sm_conformance.__all__
    )

    def bare(issuer: str, alg: str, kid: str) -> bytes | None:
        return None

    assert sm_conformance.is_issuer_aware(bare) is False
    setattr(bare, PQ_ISSUER_AWARE_MARKER, True)
    assert sm_conformance.is_issuer_aware(bare) is True


def test_the_check_runs_without_the_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    """The refusal is a caller mistake, so it does not depend on the backend."""
    plain = badge()
    monkeypatch.setitem(sys.modules, "sm_signing", None)

    def bare(issuer: str, alg: str, kid: str) -> bytes | None:
        return None

    with pytest.raises(ValueError, match="issuer-aware"):
        verify_signatures(plain, pq_key_resolver=bare, pq_trust_inline_pub=True)
    with pytest.raises(PQUnavailableError):
        pq_issuer_key_resolver({})


@pytest.mark.parametrize("marker", [1, "yes", object()])
def test_only_true_counts_as_the_marker(marker: object) -> None:
    require_pq()
    real, _ = _keys()
    bare = resolver_for(real)
    setattr(bare, PQ_ISSUER_AWARE_MARKER, marker)
    with pytest.raises(ValueError, match="issuer-aware"):
        verify_signatures(badge(pq_signer=real), pq_key_resolver=bare, pq_trust_inline_pub=True)


# --- 2. a marked resolver behaves as before ---------------------------------------


def test_the_helper_is_marked_and_keeps_the_enrolled_signer() -> None:
    require_pq()
    real, attacker = _keys()
    resolver = pq_issuer_key_resolver(trusted_keys((RUNTIME_SEED, real)))
    assert getattr(resolver, PQ_ISSUER_AWARE_MARKER) is True
    forged = badge(pq_signer=attacker)
    for policy in ("auto", "pq-required"):
        store = new_store()
        kw: dict[str, Any] = {
            "pq_policy": policy,
            "pq_key_resolver": resolver,
            "pq_binding_store": store,
            "pq_trust_inline_pub": True,
            "pq_pin_new": True,
        }
        if policy == "auto":
            report = verify_signatures(forged, **kw)
            assert (report.pq_status, report.pq_reason, report.pq_key_source) == (
                "not-checked",
                "key-untrusted",
                "inline",
            )
            assert report.pq_verified is None
        else:
            with pytest.raises(PQVerificationError) as caught:
                verify_signatures(forged, **kw)
            assert caught.value.pq_reason == "key-untrusted"
        assert store.get(did_of(RUNTIME_SEED)) is None, policy

    store = new_store()
    genuine = verify_signatures(
        badge(pq_signer=real),
        pq_policy="pq-required",
        pq_key_resolver=resolver,
        pq_binding_store=store,
        pq_trust_inline_pub=True,
        pq_pin_new=True,
    )
    assert (genuine.pq_status, genuine.pq_key_source, genuine.pq_verified) == (
        "verified",
        "resolver",
        True,
    )
    pinned = store.get(did_of(RUNTIME_SEED))
    assert pinned is not None and pinned.kid == kid_of(real)


def test_the_helper_still_allows_trust_on_first_use_for_an_unknown_signer() -> None:
    require_pq()
    known, newcomer = _keys()
    resolver = pq_issuer_key_resolver(trusted_keys((OTHER_SEED, known)))
    store = new_store()
    report = verify_signatures(
        badge(pq_signer=newcomer),
        pq_policy="pq-required",
        pq_key_resolver=resolver,
        pq_binding_store=store,
        pq_trust_inline_pub=True,
        pq_pin_new=True,
    )
    assert (report.pq_status, report.pq_key_source, report.pq_verified) == (
        "verified",
        "inline",
        None,
    )
    pinned = store.get(did_of(RUNTIME_SEED))
    assert pinned is not None and pinned.kid == kid_of(newcomer)


def test_a_caller_marked_resolver_is_honoured() -> None:
    require_pq()
    real, attacker = _keys()
    runtime = did_of(RUNTIME_SEED)

    def resolve(issuer: str, alg: str, kid: str) -> bytes | None:
        if issuer != runtime:
            return None
        if kid == kid_of(real):
            return bytes(real.public_key_bytes())
        raise PQKeyNotEnrolledError(kid)

    setattr(resolve, PQ_ISSUER_AWARE_MARKER, True)
    with pytest.raises(PQVerificationError) as caught:
        verify_signatures(
            badge(pq_signer=attacker),
            pq_policy="pq-required",
            pq_key_resolver=resolve,
            pq_trust_inline_pub=True,
        )
    assert caught.value.pq_reason == "key-untrusted"


# --- 3. what does not change ------------------------------------------------------


def test_trust_on_first_use_without_a_resolver_is_unchanged() -> None:
    require_pq()
    key, other = _keys()
    store = new_store()
    report = verify_signatures(
        badge(pq_signer=key),
        pq_policy="pq-required",
        pq_binding_store=store,
        pq_trust_inline_pub=True,
        pq_pin_new=True,
    )
    assert (report.pq_status, report.pq_key_source, report.pq_verified) == (
        "verified",
        "inline",
        None,
    )
    pinned = store.get(did_of(RUNTIME_SEED))
    assert pinned is not None and pinned.kid == kid_of(key)
    # The pin then guards repeat use.
    with pytest.raises(PQVerificationError) as caught:
        verify_signatures(
            badge(pq_signer=other),
            pq_policy="pq-required",
            pq_binding_store=store,
            pq_trust_inline_pub=True,
        )
    assert caught.value.pq_reason == "binding-mismatch"


def test_the_default_path_is_unchanged() -> None:
    """A bare resolver without trust on first use: same verdicts as before."""
    require_pq()
    real, attacker = _keys()
    bare = resolver_for(real)
    forged = badge(pq_signer=attacker)
    auto = verify_signatures(forged, pq_key_resolver=bare)
    assert (auto.pq_status, auto.pq_reason) == ("not-checked", "key-untrusted")
    with pytest.raises(PQVerificationError) as caught:
        verify_signatures(forged, pq_policy="pq-required", pq_key_resolver=bare)
    assert caught.value.pq_reason == "key-untrusted"
    genuine = verify_signatures(
        badge(pq_signer=real), pq_policy="pq-required", pq_key_resolver=bare
    )
    assert genuine.pq_key_source == "resolver"
