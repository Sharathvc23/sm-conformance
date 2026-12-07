"""What a verified post-quantum signature is worth: key sources, ``pq-required``,
the binding store, and hostile input (SPEC.md §16.4–§16.7, §16.9).

Needs the ``pq`` extra (see ``pq_support``).

The attacker modelled throughout holds — or can forge with — the signer's
Ed25519 key and nothing else: ``forge`` changes a badge and recomputes the
Ed25519 signature, so the post-quantum check is all that stands in the way.

Assumptions the code under test makes, each checked below:
  * a key the badge carries in ``pub`` is the attacker's to choose, so only a key
    from the verifier's resolver or pin satisfies ``pq-required``;
  * the resolver is asked for every entry and its answer beats ``pub``;
  * the binding store is read under the envelope's ``signed_by`` and written
    only when the caller says ``pq_pin_new=True``;
  * everything in the container is the sender's, so sizes, counts and depth are
    bounded and nothing but a ``VerificationError`` leaves the verifier.

Ways to get a wrong answer WITHOUT an exception, and the test that excludes each:
  * ``pq-required`` satisfied by a key the attacker put in ``pub``
    (``test_attacker_supplied_pub_does_not_satisfy_pq_required``);
  * a pinned signer downgraded by stripping the container under ``auto``
    (``test_pinned_signer_with_stripped_container_is_rejected_under_auto``);
  * a pin written by a verification nobody asked to pin, or from a badge that
    was not fully verified (``test_verification_does_not_pin_unless_asked``,
    ``test_pin_new_pins_only_what_fully_verified``).
"""

from __future__ import annotations

import base64
import contextlib
import copy
from typing import Any

import pytest
from pq_support import (
    COMPLETED,
    LAB_SEED,
    NOW,
    OTHER_SEED,
    RUNTIME_SEED,
    RecordingStore,
    badge,
    container,
    did_of,
    entry,
    flip_pq_signature,
    forge,
    kid_of,
    new_store,
    pin,
    pq_signer,
    pub_of,
    require_pq,
    resolver_for,
)

from sm_conformance import (
    PQ_EXTENSION_KEY,
    CountersignError,
    PQVerificationError,
    VerificationError,
    counter_sign,
    pq_issuer_key_resolver,
    sign_envelope,
    verify_badge,
    verify_countersigned,
    verify_countersigned_signatures,
    verify_envelope,
    verify_signatures,
)
from sm_conformance import pq as pq_module


@pytest.fixture(autouse=True)
def _needs_pq() -> None:
    require_pq()


def _rejected(envelope: dict[str, Any], **kw: Any) -> PQVerificationError:
    with pytest.raises(PQVerificationError) as caught:
        verify_badge(envelope, now=NOW, **kw)
    assert caught.value.stage == "pq_signature" and caught.value.classical_ok is True
    return caught.value


def _forged_with_own_key(victim_seed: bytes = RUNTIME_SEED) -> tuple[dict[str, Any], Any]:
    """A complete, well-formed hybrid badge under the victim's Ed25519 identity,
    carrying the ATTACKER's ML-DSA key and a valid signature from it."""
    attacker = pq_signer()
    return badge(victim_seed, pq_signer=attacker), attacker


# --- boundaries: arguments that are programming errors ------------------------


def test_switches_must_be_real_bools() -> None:
    hybrid = badge(pq_signer=pq_signer())
    for name in ("pq_trust_inline_pub", "pq_pin_new"):
        for truthy in (1, "yes", [True]):
            with pytest.raises(TypeError, match=f"{name} must be a bool"):
                verify_badge(hybrid, now=NOW, pq_binding_store=new_store(), **{name: truthy})


def test_pin_new_needs_a_store() -> None:
    with pytest.raises(ValueError, match="pq_pin_new needs pq_binding_store"):
        verify_badge(badge(pq_signer=pq_signer()), now=NOW, pq_pin_new=True)


def test_resolver_and_store_must_have_the_right_shape() -> None:
    hybrid = badge(pq_signer=pq_signer())
    with pytest.raises(TypeError, match="pq_key_resolver must be callable"):
        verify_badge(hybrid, now=NOW, pq_key_resolver={"kid": b"key"})  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="pq_binding_store must provide"):
        verify_badge(hybrid, now=NOW, pq_binding_store=object())  # type: ignore[arg-type]
    # A resolver written for (alg, kid) cannot say whose key it returns. It is
    # refused up front, also for a badge on which it would never have been called.
    for envelope in (hybrid, badge()):
        with pytest.raises(TypeError, match=r"\(issuer, alg, kid\)"):
            verify_badge(envelope, now=NOW, pq_key_resolver=lambda alg, kid: None)  # type: ignore[arg-type,misc]
    # Checked before the badge is looked at: a bad call never yields a verdict.
    with pytest.raises(TypeError):
        verify_envelope({}, pq_trust_inline_pub="no")  # type: ignore[arg-type]


# --- pq-required needs a key the verifier trusts -------------------------------


def test_attacker_supplied_pub_does_not_satisfy_pq_required() -> None:
    legit = pq_signer()
    forged, attacker = _forged_with_own_key()

    # `auto` is the migration policy: it verifies, and says nobody vouches for the key.
    auto = verify_badge(forged, now=NOW)
    assert (auto.pq_status, auto.pq_key_source) == ("verified", "inline")

    # `pq-required`: the signature is fine and still does not count.
    for resolver in (None, resolver_for(legit)):
        err = _rejected(forged, pq_policy="pq-required", pq_key_resolver=resolver)
        assert (err.pq_status, err.pq_reason, err.pq_key_source) == (
            "not-checked",
            "key-untrusted",
            "inline",
        )
    # Only a verifier that trusts the attacker's key itself accepts it ...
    trusted = verify_badge(
        forged, now=NOW, pq_policy="pq-required", pq_key_resolver=resolver_for(attacker)
    )
    assert trusted.pq_key_source == "resolver"
    # ... or one that explicitly opted in to trust on first use, and is told so.
    tofu = verify_badge(forged, now=NOW, pq_policy="pq-required", pq_trust_inline_pub=True)
    assert (tofu.pq_status, tofu.pq_key_source) == ("verified", "inline")


def test_pq_required_without_resolver_or_pin_rejects_every_badge() -> None:
    signer = pq_signer()
    for envelope in (
        badge(),
        badge(pq_signer=signer),
        badge(pq_signer=signer, include_pq_pub=False),
    ):
        assert _rejected(envelope, pq_policy="pq-required").pq_status == "not-checked"
        assert _rejected(envelope, pq_policy="pq-required", pq_binding_store=new_store())


def test_pq_required_is_never_more_lenient_than_auto() -> None:
    """A wrong signature under an in-badge key still fails, it is not merely untrusted."""
    forged = forge(badge(pq_signer=pq_signer()), flip_pq_signature)
    for kw in ({}, {"pq_trust_inline_pub": True}):
        err = _rejected(forged, pq_policy="pq-required", **kw)
        assert (err.pq_status, err.pq_reason) == ("failed", "bad-signature")


# --- the resolver is always asked, and wins over pub ---------------------------


def test_resolver_is_consulted_even_when_pub_is_present() -> None:
    signer = pq_signer()
    hybrid = badge(pq_signer=signer)
    asked: list[tuple[str, str, str]] = []

    def resolver(issuer: str, alg: str, kid: str) -> bytes | None:
        asked.append((issuer, alg, kid))
        return signer.public_key_bytes()

    verdict = verify_badge(hybrid, now=NOW, pq_key_resolver=resolver)
    # Asked about this badge's signer, with plain strings.
    assert asked == [(did_of(RUNTIME_SEED), "ml-dsa-65", kid_of(signer))]
    assert all(type(part) is str for part in asked[0])
    assert verdict.pq_key_source == "resolver"
    # A resolver that knows nothing: an unknown key is not an inline key. `auto`
    # accepts on Ed25519 and says the post-quantum signature is not trusted.
    unknown = verify_badge(hybrid, now=NOW, pq_key_resolver=lambda i, a, k: None)
    assert (unknown.pq_status, unknown.pq_reason, unknown.pq_key_source) == (
        "not-checked",
        "key-untrusted",
        "inline",
    )
    assert "pq_signature" not in unknown.gates
    # Unless the caller explicitly trusts the in-badge key, with a resolver that
    # can say "enrolled" (here: one that holds no key at all).
    tofu = verify_badge(
        hybrid, now=NOW, pq_key_resolver=pq_issuer_key_resolver({}), pq_trust_inline_pub=True
    )
    assert (tofu.pq_status, tofu.pq_key_source) == ("verified", "inline")
    # A bare resolver cannot be combined with the switch.
    with pytest.raises(ValueError, match="pq_issuer_key_resolver"):
        verify_badge(
            hybrid, now=NOW, pq_key_resolver=lambda i, a, k: None, pq_trust_inline_pub=True
        )


def test_resolver_disagreeing_with_pub_is_a_conflict() -> None:
    """Entry names the runtime's kid, carries the attacker's key in ``pub`` and
    the attacker's valid signature. The resolver's key for that kid decides."""
    from sm_signing import hybrid_signing_input

    from sm_conformance import canonical_json

    legit, attacker = pq_signer(), pq_signer()
    payload = dict(badge()["payload"])
    box = {"alg": "ml-dsa-65", "kid": kid_of(legit), "pub": pub_of(attacker)}
    payload["extensions"] = {
        pq_module.PQ_SIGNER_KEY: did_of(RUNTIME_SEED),
        PQ_EXTENSION_KEY: {"v": 1, "signatures": [dict(box)]},
    }
    sig = attacker.sign(hybrid_signing_input(canonical_json(payload)))
    payload["extensions"][PQ_EXTENSION_KEY]["signatures"][0]["sig"] = base64.b64encode(sig).decode()
    forged = sign_envelope(payload, RUNTIME_SEED, COMPLETED)

    for policy in ("auto", "pq-required"):
        err = _rejected(forged, pq_policy=policy, pq_key_resolver=resolver_for(legit))
        assert (err.pq_status, err.pq_reason, err.pq_key_source) == (
            "failed",
            "key-conflict",
            "resolver",
        )
    # Without a resolver the same entry fails on its own: pub does not hash to kid.
    assert _rejected(forged).pq_reason == "kid-mismatch"


@pytest.mark.parametrize("answer", ["a string", 12, ["key"], {"key": 1}, True])
def test_resolver_returning_the_wrong_type_rejects(answer: Any) -> None:
    hybrid = badge(pq_signer=pq_signer())
    for policy in ("auto", "pq-required"):
        err = _rejected(hybrid, pq_policy=policy, pq_key_resolver=lambda i, a, k: answer)
        assert (err.pq_status, err.pq_reason) == ("failed", "resolver-error")


def test_resolver_that_raises_rejects_instead_of_raising() -> None:
    def resolver(issuer: str, alg: str, kid: str) -> bytes | None:
        raise RuntimeError("key service is down")

    for envelope in (
        badge(pq_signer=pq_signer()),
        badge(pq_signer=pq_signer(), include_pq_pub=False),
    ):
        for policy in ("auto", "pq-required"):
            err = _rejected(envelope, pq_policy=policy, pq_key_resolver=resolver)
            assert err.pq_reason == "resolver-error"  # a failed lookup is not "no key"


def test_a_key_trusted_for_one_signer_never_verifies_another_signers_badge(
    tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    """Issuer-aware resolver. Two signers A and B, each with an ML-DSA key the
    verifier trusts for that signer only. B's badge carries a valid ML-DSA
    signature made with A's key. It must never come out as verified.

    Under ``pq-required`` it is rejected whatever the resolver. Under ``auto`` it
    is rejected only when the resolver says the key is held for another signer
    (it raises ``PQKeyIssuerError``, as ``pq_issuer_key_resolver`` does). A plain
    resolver that returns ``None`` for B gives ``not-checked`` / ``key-untrusted``:
    accepted on Ed25519 and reported as not verified, the same outcome as if the
    container had been stripped, which ``auto`` cannot prevent either."""
    import json

    from pq_support import trusted_keys

    from sm_conformance import pq_issuer_key_resolver
    from sm_conformance.cli import main as cli_main

    key_a, key_b = pq_signer(), pq_signer()
    b_with_a_key = badge(OTHER_SEED, pq_signer=key_a)
    a_did, b_did = did_of(RUNTIME_SEED), did_of(OTHER_SEED)

    # The package's resolver knows whose key it is: rejected under both policies.
    by_map = pq_issuer_key_resolver(trusted_keys((RUNTIME_SEED, key_a), (OTHER_SEED, key_b)))
    for policy in ("auto", "pq-required"):
        err = _rejected(b_with_a_key, pq_policy=policy, pq_key_resolver=by_map)
        assert (err.pq_status, err.pq_reason) == ("failed", "key-issuer-mismatch")
        # The same through the counter-signed path: the policy reaches the inner badge.
        wrapped = counter_sign(b_with_a_key, LAB_SEED, COMPLETED)
        err = _rejected(wrapped, pq_policy=policy, pq_key_resolver=by_map)
        assert err.pq_reason == "key-issuer-mismatch"

    # A resolver that answers with the issuer's own key whatever the kid: the
    # entry names another key, so it fails under both policies.
    own = {a_did: key_a.public_key_bytes(), b_did: key_b.public_key_bytes()}
    for policy in ("auto", "pq-required"):
        err = _rejected(b_with_a_key, pq_policy=policy, pq_key_resolver=lambda i, a, k: own.get(i))
        assert (err.pq_status, err.pq_reason) == ("failed", "kid-mismatch")

    # An exact (issuer, alg, kid) resolver: A's key is unknown for B. Never
    # verified; pq-required rejects, auto accepts on Ed25519 and says so.
    exact = resolver_for(key_a, issuer=RUNTIME_SEED)
    assert _rejected(b_with_a_key, pq_policy="pq-required", pq_key_resolver=exact).pq_reason == (
        "key-untrusted"
    )
    store = RecordingStore()
    auto = verify_badge(
        b_with_a_key, now=NOW, pq_key_resolver=exact, pq_binding_store=store, pq_pin_new=True
    )
    assert (auto.pq_status, auto.pq_reason) == ("not-checked", "key-untrusted")
    assert auto.pq_verified is None
    assert "pq_signature" not in auto.gates and store.pins == []
    # Without pub there is no key at all for B: not checked, key unavailable.
    no_pub = badge(OTHER_SEED, pq_signer=key_a, include_pq_pub=False)
    unseen = verify_badge(no_pub, now=NOW, pq_key_resolver=exact)
    assert (unseen.pq_status, unseen.pq_reason, unseen.pq_verified) == (
        "not-checked",
        "key-unavailable",
        None,
    )
    # A's own badge, with A's key, is still accepted under the same resolver.
    good = verify_badge(
        badge(pq_signer=key_a), now=NOW, pq_policy="pq-required", pq_key_resolver=by_map
    )
    assert good.pq_key_source == "resolver"

    # The CLI gets the same rule from its key file.
    badge_path = tmp_path / "b.json"
    badge_path.write_text(json.dumps(b_with_a_key))
    keys_path = tmp_path / "keys.json"
    keys_path.write_text(json.dumps(trusted_keys((RUNTIME_SEED, key_a), (OTHER_SEED, key_b))))
    for policy in ("auto", "pq-required"):
        code = cli_main(
            [str(badge_path), "--pq-policy", policy, "--pq-trusted-key-file", str(keys_path)]
        )
        assert code == 1
        assert "trusted for another issuer" in capsys.readouterr().err


# --- binding store --------------------------------------------------------------


def test_pinned_signer_with_stripped_container_is_rejected_under_auto() -> None:
    signer = pq_signer()
    store = new_store()
    pin(store, RUNTIME_SEED, signer)

    def strip(e: dict[str, Any]) -> None:
        del e["payload"]["extensions"]

    stripped = forge(badge(pq_signer=signer), strip)
    # Without the pin this downgrade is invisible to `auto` ...
    assert verify_badge(stripped, now=NOW).pq_reason == "no-container"
    assert verify_badge(stripped, now=NOW, pq_binding_store=new_store()).pq_pin_required is False
    # ... with it, `auto` is as strict as `pq-required`.
    for policy in ("auto", "pq-required"):
        err = _rejected(stripped, pq_policy=policy, pq_binding_store=store)
        assert (err.pq_present, err.pq_status, err.pq_reason, err.pq_pin_required) == (
            False,
            "not-checked",
            "no-container",
            True,
        )
    # A badge that never had a container is the same thing, and is rejected too.
    assert _rejected(badge(), pq_binding_store=store).pq_pin_required is True
    # Policy `classical` does not consult the store.
    assert verify_badge(stripped, now=NOW, pq_policy="classical", pq_binding_store=store)


def test_pinned_signer_requires_the_pinned_key() -> None:
    signer = pq_signer()
    store = new_store()
    pin(store, RUNTIME_SEED, signer)

    good = verify_badge(badge(pq_signer=signer), now=NOW, pq_binding_store=store)
    assert (good.pq_status, good.pq_key_source, good.pq_pin_required) == (
        "verified",
        "pinned",
        True,
    )
    # The pin recorded the key, so it also serves an entry that carries no pub,
    # and satisfies pq-required without a resolver.
    no_pub = badge(pq_signer=signer, include_pq_pub=False)
    required = verify_badge(no_pub, now=NOW, pq_policy="pq-required", pq_binding_store=store)
    assert (required.pq_status, required.pq_key_source) == ("verified", "pinned")

    forged, attacker = _forged_with_own_key()
    for kw in (
        {},
        {"pq_policy": "pq-required"},
        {"pq_policy": "pq-required", "pq_trust_inline_pub": True},
        {"pq_key_resolver": resolver_for(attacker)},  # even a key the resolver vouches for
    ):
        err = _rejected(forged, pq_binding_store=store, **kw)
        assert (err.pq_status, err.pq_reason, err.pq_pin_required) == (
            "failed",
            "binding-mismatch",
            True,
        )
    # A pin for one signer says nothing about another.
    other = verify_badge(badge(OTHER_SEED, pq_signer=attacker), now=NOW, pq_binding_store=store)
    assert (other.pq_key_source, other.pq_pin_required) == ("inline", False)


def test_verification_does_not_pin_unless_asked() -> None:
    signer = pq_signer()
    hybrid = badge(pq_signer=signer)
    store = RecordingStore()
    for kw in (
        {},
        {"pq_policy": "pq-required", "pq_key_resolver": resolver_for(signer)},
        {"pq_policy": "pq-required", "pq_trust_inline_pub": True},
    ):
        assert verify_badge(hybrid, now=NOW, pq_binding_store=store, **kw).pq_status == "verified"
        assert verify_signatures(hybrid, pq_binding_store=store, **kw).pq_pin_required is False
    assert store.pins == []
    assert store.inner.get(did_of(RUNTIME_SEED)) is None
    assert set(store.gets) == {did_of(RUNTIME_SEED)}  # read, under signed_by, and only read

    # `classical` does not even read it.
    untouched = RecordingStore()
    verify_badge(hybrid, now=NOW, pq_policy="classical", pq_binding_store=untouched)
    assert (untouched.gets, untouched.pins) == ([], [])


def test_pin_new_pins_only_what_fully_verified() -> None:
    signer = pq_signer()
    subject = did_of(RUNTIME_SEED)

    def attempt(envelope: dict[str, Any], **kw: Any) -> Any:
        store = RecordingStore()
        # The store, not the verdict, is what is asserted here.
        with contextlib.suppress(VerificationError):
            verify_badge(envelope, now=NOW, pq_binding_store=store, pq_pin_new=True, **kw)
        return store.inner.get(subject)

    # Not pinned: no container, not checked, forged, made for another signer,
    # Ed25519 broken, and a pub-only key under pq-required.
    assert attempt(badge()) is None
    assert attempt(badge(pq_signer=signer, include_pq_pub=False)) is None
    assert attempt(forge(badge(pq_signer=signer), flip_pq_signature)) is None
    assert attempt(forge(badge(pq_signer=signer), lambda e: None, seed=OTHER_SEED)) is None
    broken = badge(pq_signer=signer)
    broken["payload"]["passed"] = 45
    assert attempt(broken) is None
    assert attempt(badge(pq_signer=signer), pq_policy="pq-required") is None
    # Accepted, every entry verified, but only the badge's own pub vouches for the key.
    assert attempt(badge(pq_signer=signer)) is None

    # Pinned: accepted, every entry verified, under a key the verifier vouches for ...
    for policy in ("auto", "pq-required"):
        vouched = attempt(
            badge(pq_signer=signer), pq_policy=policy, pq_key_resolver=resolver_for(signer)
        )
        assert (vouched.subject, vouched.kid) == (subject, kid_of(signer))
    # ... or under the in-badge key when the caller explicitly trusts it on first use.
    tofu = attempt(badge(pq_signer=signer), pq_trust_inline_pub=True)
    assert (tofu.subject, tofu.kid, tofu.pub) == (subject, kid_of(signer), pub_of(signer))


def test_pin_new_then_the_pin_binds() -> None:
    signer = pq_signer()
    store = new_store()
    first = verify_badge(
        badge(pq_signer=signer),
        now=NOW,
        pq_binding_store=store,
        pq_pin_new=True,
        pq_key_resolver=resolver_for(signer),
    )
    assert (first.pq_status, first.pq_key_source) == ("verified", "resolver")
    assert store.get(did_of(RUNTIME_SEED)).kid == kid_of(signer)
    # From now on: the same key verifies as pinned, another key or none is rejected.
    again = verify_badge(badge(pq_signer=signer), now=NOW, pq_binding_store=store, pq_pin_new=True)
    assert (again.pq_key_source, again.pq_pin_required) == ("pinned", True)
    forged, _ = _forged_with_own_key()
    assert _rejected(forged, pq_binding_store=store, pq_pin_new=True).pq_reason == (
        "binding-mismatch"
    )
    assert _rejected(badge(), pq_binding_store=store).pq_reason == "no-container"
    assert store.get(did_of(RUNTIME_SEED)).kid == kid_of(signer)


def test_an_inline_only_key_is_never_pinned_without_explicit_trust() -> None:
    """Never pin an inline-only key. The attacker holds the runtime's Ed25519 key
    and puts an ML-DSA key of their own in ``pub``. If ``pq_pin_new`` pinned it,
    the real signer would be locked out from then on."""
    legit = pq_signer()
    forged, attacker = _forged_with_own_key()
    subject = did_of(RUNTIME_SEED)
    store = RecordingStore()

    # 1. Forged badge + `auto` + pq_pin_new: accepted on Ed25519, nothing pinned,
    #    and the verdict says so. The same holds with a resolver that does not
    #    know the attacker's key: then the signature is not even trusted.
    forged_verdict = verify_badge(forged, now=NOW, pq_binding_store=store, pq_pin_new=True)
    assert (forged_verdict.pq_status, forged_verdict.pq_key_source) == ("verified", "inline")
    assert "no pin was written" in forged_verdict.pq_detail
    unknown = verify_badge(
        forged,
        now=NOW,
        pq_binding_store=store,
        pq_pin_new=True,
        pq_key_resolver=resolver_for(legit),
    )
    assert (unknown.pq_status, unknown.pq_reason) == ("not-checked", "key-untrusted")
    for function in (verify_signatures, verify_envelope):
        function(forged, pq_binding_store=store, pq_pin_new=True)
    assert verify_countersigned(
        counter_sign(forged, LAB_SEED, COMPLETED), pq_binding_store=store, pq_pin_new=True
    )
    assert store.pins == [] and store.inner.get(subject) is None

    # 2. The genuine badge is still accepted afterwards, and its key is pinned
    #    once a resolver vouches for it.
    genuine = badge(pq_signer=legit)
    verdict = verify_badge(
        genuine,
        now=NOW,
        pq_binding_store=store,
        pq_pin_new=True,
        pq_key_resolver=resolver_for(legit),
    )
    assert (verdict.pq_status, verdict.pq_key_source) == ("verified", "resolver")
    assert store.inner.get(subject).kid == kid_of(legit)
    # From then on the attacker's key is refused even under `auto`.
    assert _rejected(forged, pq_binding_store=store).pq_reason == "binding-mismatch"

    # 3. With pq_trust_inline_pub=True the in-badge key IS pinned: trust on first use.
    tofu_store = RecordingStore()
    tofu = verify_badge(
        forged, now=NOW, pq_binding_store=tofu_store, pq_pin_new=True, pq_trust_inline_pub=True
    )
    assert (tofu.pq_status, tofu.pq_key_source) == ("verified", "inline")
    assert tofu_store.inner.get(subject).kid == kid_of(attacker)

    # 4. A resolver that returns nothing is not "no resolver": no pin, and
    #    pq-required rejects, unless the caller opts in.
    none_store = RecordingStore()
    nothing = verify_badge(
        badge(pq_signer=legit),
        now=NOW,
        pq_binding_store=none_store,
        pq_pin_new=True,
        pq_key_resolver=lambda i, a, k: None,
    )
    assert (nothing.pq_status, nothing.pq_reason) == ("not-checked", "key-untrusted")
    assert none_store.pins == []
    err = _rejected(
        badge(pq_signer=legit), pq_policy="pq-required", pq_key_resolver=lambda i, a, k: None
    )
    assert err.pq_reason == "key-untrusted"


def _gate_rejections(signer: Any) -> list[tuple[str, dict[str, Any], dict[str, Any], str]]:
    """``(name, envelope, verify_badge options, message)``: a hybrid badge whose
    two signatures verify, refused by ONE gate that comes after the signature
    check. Every gate of ``verify_badge`` is here."""
    good = badge(pq_signer=signer)
    listed = badge(pq_signer=signer, skipped_vectors=["v-7"])
    lab = counter_sign(good, LAB_SEED, COMPLETED, method="verified")
    late = counter_sign(good, LAB_SEED, "2027-06-01T00:00:00+00:00")
    forward = forge(good, lambda e: e.update(signed_at="2027-06-01T00:00:00+00:00"))
    return [
        ("pass-gate", badge(pq_signer=signer, passed=43, failed=3), {}, "non-passing run"),
        ("suite-digest", good, {"expected_suite_digest": "sha256:" + "b" * 64}, "suite_digest"),
        (
            "require-total",
            badge(pq_signer=signer, total_vectors=None),
            {"require_total_vectors": True},
            "total_vectors",
        ),
        ("accounting", badge(pq_signer=signer, total_vectors=99), {}, "accounting mismatch"),
        ("expected-total", good, {"expected_total_vectors": 48}, "total_vectors mismatch"),
        ("require-skip-ids", good, {"require_skip_ids": True}, "enumerate skipped_vectors"),
        ("max-skipped", good, {"max_skipped": 0}, "too many skipped"),
        ("forbid-skip", listed, {"forbid_skip": ["v-7"]}, "required vectors were skipped"),
        ("build", good, {"expected_build": "b-1"}, "build mismatch"),
        ("code-digest", good, {"expected_code_digest": "sha256:" + "c" * 64}, "code_digest"),
        ("stale", good, {"max_age_days": 0.5}, "stale badge"),
        (
            "forward-dated",
            badge(pq_signer=signer, completed_at="2027-06-01T00:00:00+00:00"),
            {},
            "in the future",
        ),
        ("signed-at-forward-dated", forward, {}, "signed_at is"),
        ("countersigned-at-forward-dated", late, {}, "countersigned_at is"),
        ("require-countersigned", good, {"require_countersigned": True}, "counter-signed badge"),
        ("require-method", lab, {"require_method": "lab-rerun"}, "below the required"),
        ("trusted-signer", lab, {"trusted_signers": [did_of(OTHER_SEED)]}, "trusted-signer set"),
    ]


def test_a_badge_refused_by_any_gate_leaves_no_pin() -> None:
    """Pin last (SPEC.md §16.7). ``pq_pin_new`` writes only after every check of
    ``verify_badge`` has accepted the badge: here both signatures verify, every
    entry verified and the signer has no pin, so the signature check alone would
    pin. One later gate refuses the badge, and the store must stay untouched."""
    signer = pq_signer()
    cases = _gate_rejections(signer)
    assert len(cases) == 17
    for name, envelope, options, message in cases:
        store = RecordingStore()
        with pytest.raises(VerificationError, match=message) as caught:
            verify_badge(
                envelope,
                now=NOW,
                pq_binding_store=store,
                pq_pin_new=True,
                pq_key_resolver=resolver_for(signer),
                **options,
            )
        assert not isinstance(caught.value, PQVerificationError), name
        assert store.pins == [], name
        assert store.inner.get(did_of(RUNTIME_SEED)) is None, name
        # The same badge under options that accept it does pin: the case really
        # was one gate away from a pin.
        if not options:
            continue
        accepted = RecordingStore()
        verify_badge(
            envelope,
            now=NOW,
            pq_binding_store=accepted,
            pq_pin_new=True,
            pq_key_resolver=resolver_for(signer),
        )
        assert accepted.pins == [did_of(RUNTIME_SEED)], name


def test_the_pin_is_written_after_the_last_gate() -> None:
    """The order itself: the store's ``pin`` runs when nothing is left to check."""
    signer = pq_signer()
    events: list[str] = []

    class Ordered(RecordingStore):
        def pin(self, subject: str, alg: Any, kid: str, *, pub: str | None = None) -> Any:
            events.append("pin")
            return super().pin(subject, alg, kid, pub=pub)

    class Signers(list):  # type: ignore[type-arg]
        """``trusted_signers``, the last gate: reading it is recorded."""

        def __iter__(self) -> Any:
            events.append("last-gate")
            return super().__iter__()

    wrapped = counter_sign(badge(pq_signer=signer), LAB_SEED, COMPLETED)
    store = Ordered()
    verdict = verify_badge(
        wrapped,
        now=NOW,
        pq_binding_store=store,
        pq_pin_new=True,
        pq_key_resolver=resolver_for(signer),
        trusted_signers=Signers([did_of(LAB_SEED)]),
    )
    assert events == ["last-gate", "pin"]
    assert verdict.gates[-1] == "trusted_signer"
    assert store.inner.get(did_of(RUNTIME_SEED)).kid == kid_of(signer)


def test_a_pin_lost_to_a_concurrent_verification_rejects_the_badge() -> None:
    """Between the signature check and the end of the gates another verification
    pins a different key for the signer. The pin cannot be written, and a badge
    whose pin could not be written is not accepted."""
    signer, rival = pq_signer(), pq_signer()
    store = new_store()

    class Racing(list):  # type: ignore[type-arg]
        def __iter__(self) -> Any:
            pin(store, RUNTIME_SEED, rival)
            return super().__iter__()

    err = _rejected(
        badge(pq_signer=signer),
        pq_binding_store=store,
        pq_pin_new=True,
        pq_key_resolver=resolver_for(signer),
        forbid_skip=Racing(["x"]),
    )
    assert (err.pq_status, err.pq_reason, err.pq_pin_required) == (
        "failed",
        "binding-mismatch",
        True,
    )
    assert store.get(did_of(RUNTIME_SEED)).kid == kid_of(rival)


def test_signature_only_functions_pin_as_their_last_act() -> None:
    """``verify_signatures`` / ``verify_envelope`` / ``verify_countersigned`` do
    not gate the run result; the post-quantum check is their last check, and
    nothing they reject is pinned."""
    signer = pq_signer()
    good = badge(pq_signer=signer)
    wrapped = counter_sign(good, LAB_SEED, COMPLETED)
    bad_lab = copy.deepcopy(wrapped)
    bad_lab["countersigned_at"] = "not a timestamp"
    for function, envelope in (
        (verify_signatures, forge(good, flip_pq_signature)),
        (verify_envelope, forge(good, lambda e: e["payload"].update(runtime="Not Valid"))),
        (verify_countersigned, bad_lab),
        (
            verify_countersigned_signatures,
            counter_sign(forge(good, flip_pq_signature), LAB_SEED, COMPLETED),
        ),
    ):
        store = RecordingStore()
        with pytest.raises((VerificationError, CountersignError)):
            function(
                envelope,
                pq_binding_store=store,
                pq_pin_new=True,
                pq_key_resolver=resolver_for(signer),
            )
        assert store.pins == [], function.__name__
    for function, envelope in (
        (verify_signatures, good),
        (verify_envelope, good),
        (verify_countersigned, wrapped),
        (verify_countersigned_signatures, wrapped),
    ):
        store = RecordingStore()
        function(
            envelope,
            pq_binding_store=store,
            pq_pin_new=True,
            pq_key_resolver=resolver_for(signer),
        )
        assert store.pins == [did_of(RUNTIME_SEED)], function.__name__
        # Without a key the verifier vouches for, the same call pins nothing.
        inline_only = RecordingStore()
        function(envelope, pq_binding_store=inline_only, pq_pin_new=True)
        assert inline_only.pins == [], function.__name__


def test_countersigned_badge_is_pinned_under_the_inner_signer() -> None:
    signer = pq_signer()
    wrapped = counter_sign(badge(pq_signer=signer), LAB_SEED, COMPLETED)
    store = RecordingStore()
    verify_badge(
        wrapped,
        now=NOW,
        pq_binding_store=store,
        pq_pin_new=True,
        pq_key_resolver=resolver_for(signer),
    )
    assert store.pins == [did_of(RUNTIME_SEED)]
    assert store.inner.get(did_of(LAB_SEED)) is None
    # Nothing is read or pinned when the counter-signature is broken.
    broken = copy.deepcopy(wrapped)
    broken["countersigned_at"] = "not a timestamp"
    untouched = RecordingStore()
    with pytest.raises(CountersignError, match="schema validation"):
        verify_badge(broken, now=NOW, pq_binding_store=untouched, pq_pin_new=True)
    assert (untouched.gets, untouched.pins) == ([], [])


def test_store_failure_propagates() -> None:
    """A store that is down is not a property of the badge: no verdict is invented."""

    class Down:
        def get(self, subject: str) -> Any:
            raise ConnectionError("store unreachable")

        def pin(self, subject: str, alg: Any, kid: str, *, pub: str | None = None) -> Any:
            raise ConnectionError("store unreachable")

    with pytest.raises(ConnectionError):
        verify_badge(badge(pq_signer=pq_signer()), now=NOW, pq_binding_store=Down())


def test_subject_must_be_the_canonical_did_key() -> None:
    """With a store, any other spelling of the signer is refused instead of being
    treated as a second, unpinned name."""
    signer = pq_signer()
    hybrid = badge(pq_signer=signer)
    subject = hybrid["signed_by"]
    for alias in (subject + "#key-1", subject.upper(), "did:web:example.com", ""):
        checked = pq_module.check(
            True,
            container(hybrid),
            lambda c: b"",
            policy="auto",
            resolver=None,
            binding_store=new_store(),
            subject=alias,
            subject_is_canonical=False,
            signer=alias,
        )
        assert (checked.accepted, checked.status, checked.reason) == (
            False,
            "failed",
            "invalid-subject",
        )


# --- oversized and hostile input -----------------------------------------------


def _with_entry(change: dict[str, Any]) -> dict[str, Any]:
    return forge(badge(pq_signer=pq_signer()), lambda e: entry(e).update(change))


def _nested(depth: int) -> Any:
    value: Any = "x"
    for _ in range(depth):
        value = {"n": value}
    return value


@pytest.mark.parametrize(
    "envelope_factory",
    [
        pytest.param(lambda: _with_entry({"pub": "z" + "1" * 4096}), id="pub-4097-chars"),
        pytest.param(lambda: _with_entry({"sig": "A" * 8196}), id="sig-8196-chars"),
        pytest.param(lambda: _with_entry({"kid": "sha256:" + "a" * 65}), id="kid-72-chars"),
        pytest.param(lambda: _with_entry({"kid": "sha256:" + "A" * 64}), id="kid-uppercase"),
        pytest.param(lambda: _with_entry({"sig": "not base64!"}), id="sig-not-base64"),
        pytest.param(lambda: _with_entry({"sig": "AAAA"}), id="sig-too-short"),
        pytest.param(lambda: _with_entry({"pub": "zzzz"}), id="pub-garbage"),
        pytest.param(lambda: _with_entry({"x": _nested(32)}), id="nesting-33-levels"),
        pytest.param(
            lambda: forge(
                badge(pq_signer=pq_signer()),
                lambda e: container(e).update(signatures=[dict(entry(e)) for _ in range(9)]),
            ),
            id="nine-entries",
        ),
        pytest.param(
            lambda: forge(
                badge(pq_signer=pq_signer()),
                lambda e: container(e).update(x=[[] for _ in range(1025)]),
            ),
            id="1026-nodes",
        ),
        pytest.param(
            lambda: forge(
                badge(pq_signer=pq_signer()),
                lambda e: container(e)["signatures"].append(dict(entry(e))),
            ),
            id="same-key-twice",
        ),
    ],
)
def test_oversized_or_malformed_container_is_rejected(envelope_factory: Any) -> None:
    envelope = envelope_factory()
    # Still an ordinary badge to a verifier that ignores the container.
    assert verify_badge(envelope, now=NOW, pq_policy="classical").pq_present is True
    for policy in ("auto", "pq-required"):
        err = _rejected(envelope, pq_policy=policy, pq_key_resolver=lambda i, a, k: None)
        assert err.pq_status == "failed"
        assert err.pq_reason in ("malformed-container", "bad-signature", "kid-mismatch")


def test_limits_are_at_the_documented_values() -> None:
    """At the limit is accepted, one past it is not (entries: 8 / 9)."""
    signers = [pq_signer() for _ in range(8)]
    eight = badge(pq_signer=signers)
    assert verify_badge(eight, now=NOW).pq_status == "verified"
    assert len(container(eight)["signatures"]) == 8
    from sm_signing import SigningError

    with pytest.raises(SigningError):
        badge(pq_signer=[*signers, pq_signer()])
    # An unknown member 31 levels deep (the container is level 1) is carried, not refused.
    deep_ok = forge(badge(pq_signer=signers[0]), lambda e: container(e).update(x=_nested(31)))
    assert _rejected(deep_ok).pq_reason == "bad-signature"  # well-formed; just not what was signed
    too_deep = forge(badge(pq_signer=signers[0]), lambda e: container(e).update(x=_nested(32)))
    assert _rejected(too_deep).pq_reason == "malformed-container"


def test_unknown_members_are_carried_and_covered_by_both_signatures() -> None:
    """A member this version does not know is ignored, but it is part of what
    was signed: adding one after the fact breaks the ML-DSA signature."""
    added = forge(badge(pq_signer=pq_signer()), lambda e: entry(e).update(note="added later"))
    assert _rejected(added).pq_reason == "bad-signature"


def test_absurdly_deep_payload_is_a_rejection_not_a_crash() -> None:
    """Deeper than the interpreter can walk: a ``VerificationError`` under every
    policy, where 0.4.0 let ``RecursionError`` escape."""
    payload = dict(badge()["payload"], extensions={PQ_EXTENSION_KEY: _nested(5000)})
    envelope = {
        "payload": payload,
        "signed_by": did_of(RUNTIME_SEED),
        "signed_at": COMPLETED,
        "signature": "A" * 86 + "==",
    }
    for policy in ("classical", "auto", "pq-required"):
        with pytest.raises(VerificationError, match="nested too deeply"):
            verify_badge(envelope, now=NOW, pq_policy=policy)


@pytest.mark.parametrize(
    "junk",
    [
        {"v": 1, "signatures": [None]},
        {"v": 1, "signatures": ["entry"]},
        {"v": 1, "signatures": [[]]},
        {"v": 1, "signatures": [{}]},
        {"v": 1, "signatures": [{"alg": "ml-dsa-65"}]},
        {"v": 1, "signatures": [{"alg": "ml-dsa-65", "kid": 7, "sig": 7, "pub": 7}]},
        {"v": 1, "signatures": {"alg": "ml-dsa-65"}},
        {"v": True, "signatures": [{"alg": "ml-dsa-65"}]},
        {"v": "1", "signatures": [{"alg": "ml-dsa-65"}]},
        {"signatures": [{"alg": "ml-dsa-65"}]},
        [1, 2, 3],
        0,
        False,
    ],
    ids=repr,
)
def test_hostile_container_only_ever_yields_a_pq_rejection(junk: Any) -> None:
    def replace(e: dict[str, Any]) -> None:
        e["payload"]["extensions"][PQ_EXTENSION_KEY] = junk

    forged = forge(badge(pq_signer=pq_signer()), replace)
    store = new_store()
    for policy in ("auto", "pq-required"):
        for kw in ({}, {"pq_binding_store": store, "pq_pin_new": True}):
            err = _rejected(forged, pq_policy=policy, **kw)
            assert err.pq_status == "failed"
    assert store.get(did_of(RUNTIME_SEED)) is None
