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
    sign_envelope,
    verify_badge,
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
    asked: list[tuple[str, str]] = []

    def resolver(alg: str, kid: str) -> bytes | None:
        asked.append((str(alg), kid))
        return signer.public_key_bytes()

    verdict = verify_badge(hybrid, now=NOW, pq_key_resolver=resolver)
    assert asked == [("ml-dsa-65", kid_of(signer))]
    assert verdict.pq_key_source == "resolver"
    # A resolver that knows nothing leaves `auto` on the in-badge key, reported as such.
    assert verify_badge(hybrid, now=NOW, pq_key_resolver=lambda a, k: None).pq_key_source == (
        "inline"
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
        err = _rejected(hybrid, pq_policy=policy, pq_key_resolver=lambda a, k: answer)
        assert (err.pq_status, err.pq_reason) == ("failed", "resolver-error")


def test_resolver_that_raises_rejects_instead_of_raising() -> None:
    def resolver(alg: str, kid: str) -> bytes | None:
        raise RuntimeError("key service is down")

    for envelope in (
        badge(pq_signer=pq_signer()),
        badge(pq_signer=pq_signer(), include_pq_pub=False),
    ):
        for policy in ("auto", "pq-required"):
            err = _rejected(envelope, pq_policy=policy, pq_key_resolver=resolver)
            assert err.pq_reason == "resolver-error"  # a failed lookup is not "no key"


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

    # Pinned: accepted and every entry verified.
    pinned = attempt(badge(pq_signer=signer))
    assert (pinned.subject, pinned.kid, pinned.pub) == (subject, kid_of(signer), pub_of(signer))
    vouched = attempt(
        badge(pq_signer=signer), pq_policy="pq-required", pq_key_resolver=resolver_for(signer)
    )
    assert vouched.kid == kid_of(signer)


def test_pin_new_then_the_pin_binds() -> None:
    signer = pq_signer()
    store = new_store()
    first = verify_badge(badge(pq_signer=signer), now=NOW, pq_binding_store=store, pq_pin_new=True)
    assert first.pq_status == "verified"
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


def test_pin_records_the_key_binding_before_the_run_result_is_gated() -> None:
    """Documented order (SPEC.md §16.7): a pin is about whose key it is, and is
    written when the signatures verify. A later gate refusing the run does not
    undo it."""
    signer = pq_signer()
    store = new_store()
    failing = badge(pq_signer=signer, passed=43, failed=3)
    with pytest.raises(VerificationError, match="non-passing run"):
        verify_badge(failing, now=NOW, pq_binding_store=store, pq_pin_new=True)
    assert store.get(did_of(RUNTIME_SEED)).kid == kid_of(signer)


def test_countersigned_badge_is_pinned_under_the_inner_signer() -> None:
    signer = pq_signer()
    wrapped = counter_sign(badge(pq_signer=signer), LAB_SEED, COMPLETED)
    store = RecordingStore()
    verify_badge(wrapped, now=NOW, pq_binding_store=store, pq_pin_new=True)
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
        err = _rejected(envelope, pq_policy=policy, pq_key_resolver=lambda a, k: None)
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
