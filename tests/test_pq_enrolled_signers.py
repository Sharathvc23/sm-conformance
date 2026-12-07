"""Trust on first use never overrides an enrolled signer (SPEC.md §16.4, §16.7).

Needs the ``pq`` extra (see ``pq_support``).

The attacker holds the runtime's Ed25519 key (the threat ``pq-required`` exists
for) and signs with an ML-DSA key of their own, carried in ``pub``. The verifier
has opted in to in-badge keys (``pq_trust_inline_pub=True``) for signers it does
not know yet, and its resolver already holds the runtime's real ML-DSA key.

Assumptions the code under test makes, each checked below:
  * the resolver says "I hold keys for this signer, not this one" by raising
    ``PQKeyNotEnrolledError``; ``pq_issuer_key_resolver`` does, and the CLI uses it;
  * a pin is the other record of a signer, and the profile implementation already
    refuses any key but the pinned one, switch or no switch.

Ways to get a wrong answer WITHOUT an exception, and the test that excludes each:
  * the forged badge accepted under ``pq-required`` because the switch let its
    ``pub`` stand in for the resolver's key (``test_..._pq_required_rejects``);
  * the attacker's key pinned under ``auto`` + ``pq_pin_new``, locking the real
    signer out (``test_..._is_never_pinned``);
  * trust on first use switched off for a signer nobody knows, which would break
    the documented enrolment path (``test_trust_on_first_use_still_works_...``).
"""

from __future__ import annotations

import json
from pathlib import Path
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
    did_of,
    kid_of,
    new_store,
    pin,
    pq_signer,
    trusted_keys,
)

from sm_conformance import (
    PQ_ISSUER_AWARE_MARKER,
    CountersignError,
    PQKeyIssuerError,
    PQKeyNotEnrolledError,
    PQVerificationError,
    counter_sign,
    pq_issuer_key_resolver,
    verify_badge,
    verify_countersigned,
    verify_countersigned_signatures,
    verify_envelope,
    verify_signatures,
)
from sm_conformance.cli import main as cli_main


@pytest.fixture(autouse=True)
def _needs_pq() -> None:
    from pq_support import require_pq

    require_pq()


@pytest.fixture
def keys() -> dict[str, Any]:
    """The runtime's real ML-DSA key, the attacker's, and another signer's."""
    real, attacker, other = pq_signer(), pq_signer(), pq_signer()
    return {
        "real": real,
        "attacker": attacker,
        "other": other,
        # The verifier knows the runtime, and only the runtime.
        "resolver": pq_issuer_key_resolver(trusted_keys((RUNTIME_SEED, real))),
        "forged": badge(pq_signer=attacker),
        "genuine": badge(pq_signer=real),
    }


def _rejected(envelope: dict[str, Any], **kw: Any) -> PQVerificationError:
    with pytest.raises(PQVerificationError) as caught:
        verify_badge(envelope, now=NOW, **kw)
    assert caught.value.stage == "pq_signature" and caught.value.classical_ok is True
    return caught.value


# --- the resolver's signal --------------------------------------------------------


def test_the_issuer_resolver_tells_an_enrolled_signer_from_an_unknown_one(
    keys: dict[str, Any],
) -> None:
    real, attacker = keys["real"], keys["attacker"]
    resolve = keys["resolver"]
    runtime, other = did_of(RUNTIME_SEED), did_of(OTHER_SEED)

    assert resolve(runtime, "ml-dsa-65", kid_of(real)) == real.public_key_bytes()
    # Enrolled signer, key not one of its keys: not "no key".
    with pytest.raises(PQKeyNotEnrolledError):
        resolve(runtime, "ml-dsa-65", kid_of(attacker))
    # The runtime's key asked for under another signer: a key held for someone else.
    with pytest.raises(PQKeyIssuerError):
        resolve(other, "ml-dsa-65", kid_of(real))
    # A signer the resolver has no record of: nothing, so trust on first use may apply.
    assert resolve(other, "ml-dsa-65", kid_of(attacker)) is None
    # An issuer listed with no keys is not enrolled.
    empty = pq_issuer_key_resolver({runtime: []})
    assert empty(runtime, "ml-dsa-65", kid_of(attacker)) is None
    # The two signals are distinct: neither is a subclass of the other.
    assert not issubclass(PQKeyNotEnrolledError, PQKeyIssuerError)
    assert not issubclass(PQKeyIssuerError, PQKeyNotEnrolledError)


# --- library ----------------------------------------------------------------------


def test_inline_key_for_an_enrolled_signer_pq_required_rejects(keys: dict[str, Any]) -> None:
    resolver, forged = keys["resolver"], keys["forged"]
    err = _rejected(
        forged, pq_policy="pq-required", pq_key_resolver=resolver, pq_trust_inline_pub=True
    )
    assert (err.pq_status, err.pq_reason, err.pq_key_source) == (
        "not-checked",
        "key-untrusted",
        "inline",
    )
    assert "holds other keys for this signer" in str(err)

    # Every verify function gets the same rule.
    for function in (verify_signatures, verify_envelope):
        with pytest.raises(PQVerificationError):
            function(
                forged,
                pq_policy="pq-required",
                pq_key_resolver=resolver,
                pq_trust_inline_pub=True,
            )

    # Without pub the badge carries no key at all: nothing for the switch to trust.
    no_pub = badge(pq_signer=keys["attacker"], include_pq_pub=False)
    err = _rejected(
        no_pub, pq_policy="pq-required", pq_key_resolver=resolver, pq_trust_inline_pub=True
    )
    assert err.pq_reason == "key-unavailable"


def test_inline_key_for_an_enrolled_signer_is_never_pinned(keys: dict[str, Any]) -> None:
    """The three steps of the lock-out: forged + auto + pin_new pins nothing, and
    the genuine signer is still accepted (and pinned) afterwards."""
    resolver, forged, genuine = keys["resolver"], keys["forged"], keys["genuine"]
    subject = did_of(RUNTIME_SEED)
    store = RecordingStore()

    # 1. Accepted on Ed25519 as without the switch: not checked, key untrusted.
    verdict = verify_badge(
        forged,
        now=NOW,
        pq_key_resolver=resolver,
        pq_binding_store=store,
        pq_pin_new=True,
        pq_trust_inline_pub=True,
    )
    assert (verdict.pq_status, verdict.pq_reason, verdict.pq_key_source) == (
        "not-checked",
        "key-untrusted",
        "inline",
    )
    assert verdict.pq_verified is None and "pq_signature" not in verdict.gates
    assert "no pin was written" in verdict.pq_detail
    assert "the key resolver holds other keys for this signer" in verdict.pq_detail
    assert store.pins == [] and store.inner.get(subject) is None

    # The same through every other verify function.
    for function in (verify_signatures, verify_envelope):
        function(
            forged,
            pq_key_resolver=resolver,
            pq_binding_store=store,
            pq_pin_new=True,
            pq_trust_inline_pub=True,
        )
    assert store.pins == []

    # 2. The genuine badge is accepted under the same resolver and store...
    ok = verify_badge(genuine, now=NOW, pq_key_resolver=resolver, pq_binding_store=store)
    assert (ok.pq_status, ok.pq_key_source, ok.pq_verified) == ("verified", "resolver", True)
    # 3. ...and pinning it pins the real key, after which the forgery is refused.
    verify_badge(
        genuine,
        now=NOW,
        pq_key_resolver=resolver,
        pq_binding_store=store,
        pq_pin_new=True,
        pq_trust_inline_pub=True,
    )
    assert store.inner.get(subject).kid == kid_of(keys["real"])
    assert _rejected(forged, pq_binding_store=store).pq_reason == "binding-mismatch"


def test_inline_key_never_overrides_a_pin(keys: dict[str, Any]) -> None:
    store = new_store()
    pin(store, RUNTIME_SEED, keys["real"])
    for policy in ("auto", "pq-required"):
        err = _rejected(
            keys["forged"],
            pq_policy=policy,
            pq_binding_store=store,
            pq_pin_new=True,
            pq_trust_inline_pub=True,
        )
        assert (err.pq_status, err.pq_reason) == ("failed", "binding-mismatch")
    assert store.get(did_of(RUNTIME_SEED)).kid == kid_of(keys["real"])


def test_counter_signed_path_gets_the_same_rule(keys: dict[str, Any]) -> None:
    resolver = keys["resolver"]
    wrapped = counter_sign(keys["forged"], LAB_SEED, COMPLETED)
    err = _rejected(
        wrapped, pq_policy="pq-required", pq_key_resolver=resolver, pq_trust_inline_pub=True
    )
    assert err.pq_reason == "key-untrusted"
    for function in (verify_countersigned, verify_countersigned_signatures):
        with pytest.raises(CountersignError):
            function(
                wrapped,
                pq_policy="pq-required",
                pq_key_resolver=resolver,
                pq_trust_inline_pub=True,
            )
    store = RecordingStore()
    verdict = verify_badge(
        wrapped,
        now=NOW,
        pq_key_resolver=resolver,
        pq_binding_store=store,
        pq_pin_new=True,
        pq_trust_inline_pub=True,
    )
    assert (verdict.pq_status, verdict.pq_reason) == ("not-checked", "key-untrusted")
    assert store.pins == []


def test_trust_on_first_use_still_works_for_a_signer_nobody_knows(keys: dict[str, Any]) -> None:
    """The same resolver, a signer it has no record of: the switch applies."""
    newcomer_key = keys["other"]
    newcomer = badge(OTHER_SEED, pq_signer=newcomer_key)
    store = RecordingStore()
    verdict = verify_badge(
        newcomer,
        now=NOW,
        pq_policy="pq-required",
        pq_key_resolver=keys["resolver"],
        pq_binding_store=store,
        pq_pin_new=True,
        pq_trust_inline_pub=True,
    )
    # Accepted, pinned on first use, and still not reported as a trusted verification.
    assert (verdict.pq_status, verdict.pq_key_source) == ("verified", "inline")
    assert verdict.pq_verified is None and "pq_signature" not in verdict.gates
    assert store.inner.get(did_of(OTHER_SEED)).kid == kid_of(newcomer_key)
    # From then on the newcomer is verified under its pin.
    again = verify_badge(newcomer, now=NOW, pq_policy="pq-required", pq_binding_store=store)
    assert (again.pq_key_source, again.pq_verified) == ("pinned", True)
    assert "pq_signature" in again.gates


def test_a_custom_resolver_enrols_a_signer_by_raising(keys: dict[str, Any]) -> None:
    """The contract for resolvers written by hand: raise PQKeyNotEnrolledError
    for a signer you hold keys for, and say so with the issuer-aware marker. One
    that answers None cannot be told from a resolver that has never heard of the
    signer, so the switch is refused with it."""
    real, forged = keys["real"], keys["forged"]
    runtime = did_of(RUNTIME_SEED)

    def signalling(issuer: str, alg: str, kid: str) -> bytes | None:
        if issuer != runtime:
            return None
        if kid == kid_of(real):
            return real.public_key_bytes()
        raise PQKeyNotEnrolledError("not one of the runtime's keys")

    def silent(issuer: str, alg: str, kid: str) -> bytes | None:
        if issuer == runtime and kid == kid_of(real):
            return real.public_key_bytes()
        return None

    setattr(signalling, PQ_ISSUER_AWARE_MARKER, True)
    common: dict[str, Any] = {"pq_policy": "pq-required", "pq_trust_inline_pub": True}
    assert _rejected(forged, pq_key_resolver=signalling, **common).pq_reason == "key-untrusted"
    # A resolver that does not signal cannot be combined with the switch at all.
    with pytest.raises(ValueError, match=PQ_ISSUER_AWARE_MARKER):
        verify_badge(forged, now=NOW, pq_key_resolver=silent, **common)
    # Without the switch, signalling or not makes no difference.
    for resolver in (signalling, silent):
        auto = verify_badge(forged, now=NOW, pq_key_resolver=resolver)
        assert (auto.pq_status, auto.pq_reason) == ("not-checked", "key-untrusted")


def test_a_trusted_entry_next_to_an_inline_one(keys: dict[str, Any]) -> None:
    """Two entries, the runtime's real key and an extra in-badge key: accepted
    on the real key under pq-required; the extra key is never pinned."""
    both = badge(pq_signer=[keys["real"], keys["attacker"]])
    store = RecordingStore()
    verdict = verify_badge(
        both,
        now=NOW,
        pq_policy="pq-required",
        pq_key_resolver=keys["resolver"],
        pq_binding_store=store,
        pq_pin_new=True,
        pq_trust_inline_pub=True,
    )
    assert (verdict.pq_status, verdict.pq_key_source, verdict.pq_verified) == (
        "verified",
        "resolver",
        True,
    )
    assert store.pins == []


# --- CLI ----------------------------------------------------------------------------


def _write(tmp_path: Path, content: Any, name: str) -> str:
    path = tmp_path / name
    path.write_text(json.dumps(content), encoding="utf-8")
    return str(path)


def test_cli_trust_inline_pub_never_overrides_a_trusted_key_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], keys: dict[str, Any]
) -> None:
    key_file = _write(tmp_path, trusted_keys((RUNTIME_SEED, keys["real"])), "keys.json")
    forged = _write(tmp_path, keys["forged"], "forged.json")
    genuine = _write(tmp_path, keys["genuine"], "genuine.json")
    newcomer = _write(tmp_path, badge(OTHER_SEED, pq_signer=keys["other"]), "newcomer.json")
    trusting = ["--pq-trusted-key-file", key_file, "--pq-trust-inline-pub"]

    # The forged badge fails pq-required, as it would without --pq-trust-inline-pub.
    assert cli_main([forged, "--pq-policy", "pq-required", *trusting]) == 1
    err = capsys.readouterr().err
    assert err.startswith("FAIL: pq_signature:") and "holds other keys for this signer" in err

    # Under auto it is accepted on Ed25519 only, and the first line says so.
    assert cli_main([forged, *trusting]) == 0
    first = capsys.readouterr().out.splitlines()[0]
    assert first.startswith("OK (Ed25519 signature only; post-quantum signature present, NOT")
    assert "key-untrusted" in first

    # The genuine badge: the one unqualified OK, with the pq_signature gate.
    assert cli_main([genuine, "--pq-policy", "pq-required", *trusting]) == 0
    out = capsys.readouterr().out
    assert out.splitlines()[0] == f"OK: signed by {did_of(RUNTIME_SEED)}"
    assert "gates=signature,pq_signature," in out

    # A signer the key file does not list: trust on first use, said plainly.
    assert cli_main([newcomer, "--pq-policy", "pq-required", *trusting]) == 0
    out = capsys.readouterr().out
    assert "NOT under a key this verifier trusts" in out.splitlines()[0]
    assert "pq_signature" not in out.split("gates=")[1].splitlines()[0]

    # A pin from --pq-pinned-key-file is a record too.
    pins = {
        did_of(RUNTIME_SEED): {"alg": "ml-dsa-65", "kid": kid_of(keys["real"])},
    }
    pin_file = _write(tmp_path, pins, "pins.json")
    for policy in ("auto", "pq-required"):
        code = cli_main(
            [
                forged,
                "--pq-policy",
                policy,
                "--pq-pinned-key-file",
                pin_file,
                "--pq-trust-inline-pub",
            ]
        )
        assert code == 1
        assert "is pinned to ml-dsa-65 " + kid_of(keys["real"]) in capsys.readouterr().err
