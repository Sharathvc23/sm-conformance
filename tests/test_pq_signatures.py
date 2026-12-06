"""Hybrid badges: issuing, the three policies, forgeries, and reporting (SPEC.md §16).

Needs the ``pq`` extra (see ``pq_support``). The trust rules of ``pq-required``,
the binding store and hostile input are in ``test_pq_trust.py``; behaviour
without the extra is in ``test_pq_absent.py``.

Assumptions the code under test makes, each checked below:
  * issuing: ``payload`` is a dict whose ``extensions``, if any, is a dict that
    does not already hold the two hybrid keys; the ML-DSA signature is made
    BEFORE the Ed25519 one, over the payload without any ``sig``;
  * verifying: the Ed25519 signature and the schema are checked first and the
    container is only looked at afterwards; the policy comes from the caller.

What it does not handle on purpose: a badge whose container is present but whose
signed payload does not name ``signed_by`` is rejected, not repaired.

Ways to get a wrong answer WITHOUT an exception, and the test that excludes each:
  * a hybrid badge silently issued without the ML-DSA signature, or a plain
    badge that changed by one byte (``test_default_output_is_byte_identical``,
    ``test_issuing_does_not_modify_the_callers_payload``);
  * ``not-checked`` reported as verified, or ``pq_signature`` claimed in
    ``gates`` when nothing verified (``test_not_checked_is_never_verified``), or
    when the only verified key is the badge's own ``pub``
    (``test_hybrid_badge_under_each_policy``, ``test_report_properties``);
  * an unknown policy name quietly treated as a weaker one
    (``test_unknown_policy_is_an_error``).
"""

from __future__ import annotations

import base64
import copy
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
    badge,
    container,
    did_of,
    entry,
    flip_pq_signature,
    forge,
    kid_of,
    pq_signer,
    pub_of,
    require_pq,
    resolver_for,
    trusted_keys,
)

from sm_conformance import (
    PQ_EXTENSION_KEY,
    PQ_POLICIES,
    PQ_SIGNER_KEY,
    BadgeVerdict,
    CountersignError,
    CountersignPQError,
    PQVerificationError,
    SignatureReport,
    VerificationError,
    canonical_json,
    counter_sign,
    pq_available,
    pq_signing_input,
    sign_envelope,
    verify_badge,
    verify_countersigned,
    verify_countersigned_signatures,
    verify_envelope,
    verify_signatures,
)
from sm_conformance.cli import main as cli_main


@pytest.fixture(autouse=True)
def _needs_pq() -> None:
    require_pq()


def _rejected(envelope: dict[str, Any], **kw: Any) -> PQVerificationError:
    with pytest.raises(PQVerificationError) as caught:
        verify_badge(envelope, now=NOW, **kw)
    return caught.value


def _write(tmp_path: Path, doc: Any, name: str = "badge.json") -> str:
    p = tmp_path / name
    p.write_text(doc if isinstance(doc, str) else json.dumps(doc), encoding="utf-8")
    return str(p)


# --- boundaries: what issuing refuses -----------------------------------------


@pytest.mark.parametrize("key", [PQ_EXTENSION_KEY, PQ_SIGNER_KEY])
def test_issuing_refuses_a_payload_that_already_has_a_hybrid_member(key: str) -> None:
    with pytest.raises(ValueError, match="already has"):
        badge(pq_signer=pq_signer(), extensions={key: "x"})


def test_issuing_refuses_extensions_that_are_not_an_object() -> None:
    payload = dict(badge()["payload"], extensions=["not", "an", "object"])
    with pytest.raises(ValueError, match="extensions must be an object"):
        sign_envelope(payload, RUNTIME_SEED, COMPLETED, pq_signer=pq_signer())


def test_issuing_refuses_a_classical_key_as_pq_signer() -> None:
    from sm_signing import SigAlg, SigningError, load_signer

    ed25519 = load_signer(SigAlg.ED25519, bytes(32))
    with pytest.raises(SigningError):
        badge(pq_signer=ed25519)


def test_issuing_refuses_no_signers_and_the_same_key_twice() -> None:
    from sm_signing import SigningError

    signer = pq_signer()
    with pytest.raises(SigningError):
        badge(pq_signer=[])
    with pytest.raises(SigningError):
        badge(pq_signer=[signer, signer])


def test_pq_signing_input_needs_a_container() -> None:
    with pytest.raises(ValueError, match="has no"):
        pq_signing_input(badge())
    with pytest.raises(ValueError, match="has no"):
        pq_signing_input({"payload": None})
    broken = forge(badge(pq_signer=pq_signer()), lambda e: container(e).update(v=2))
    with pytest.raises(ValueError):
        pq_signing_input(broken)


def test_unknown_policy_is_an_error() -> None:
    hybrid = badge(pq_signer=pq_signer())
    for bad in ("", "AUTO", "pq_required", "required", None, 1):
        for verify in (verify_badge, verify_envelope, verify_signatures):
            with pytest.raises(ValueError, match="unknown pq_policy"):
                verify(hybrid, pq_policy=bad)  # type: ignore[operator]
        with pytest.raises(ValueError, match="unknown pq_policy"):
            verify_countersigned(counter_sign(hybrid, LAB_SEED, COMPLETED), pq_policy=bad)  # type: ignore[arg-type]
    assert PQ_POLICIES == ("classical", "auto", "pq-required")


# --- issuing ------------------------------------------------------------------


def test_default_output_is_byte_identical() -> None:
    """No ``pq_signer``: the envelope is what 0.4.0 produced, and the payload
    object the caller passed is the one in the envelope, as before."""
    payload = badge()["payload"]
    before = copy.deepcopy(payload)
    plain = sign_envelope(payload, RUNTIME_SEED, COMPLETED)
    assert plain["payload"] is payload and payload == before
    assert plain == sign_envelope(payload, RUNTIME_SEED, COMPLETED, pq_signer=None)
    assert list(plain) == ["payload", "signed_by", "signed_at", "signature"]
    assert "extensions" not in plain["payload"]
    assert json.dumps(badge()) == json.dumps(badge(pq_signer=None, include_pq_pub=False))


def test_issuing_does_not_modify_the_callers_payload() -> None:
    payload = dict(badge()["payload"], extensions={"conformance.run.build": "abc"})
    before = copy.deepcopy(payload)
    hybrid = sign_envelope(payload, RUNTIME_SEED, COMPLETED, pq_signer=pq_signer())
    assert payload == before
    assert hybrid["payload"] is not payload
    assert hybrid["payload"]["extensions"]["conformance.run.build"] == "abc"


def test_hybrid_badge_layout() -> None:
    signer = pq_signer()
    hybrid = badge(pq_signer=signer)
    extensions = hybrid["payload"]["extensions"]
    assert set(extensions) == {PQ_EXTENSION_KEY, PQ_SIGNER_KEY}
    # The signer named inside the signed payload is the envelope's signed_by.
    assert extensions[PQ_SIGNER_KEY] == hybrid["signed_by"] == did_of(RUNTIME_SEED)
    box = container(hybrid)
    assert set(box) == {"v", "signatures"} and box["v"] == 1
    (only,) = box["signatures"]
    assert list(only) == ["alg", "kid", "sig", "pub"]
    assert (only["alg"], only["kid"], only["pub"]) == ("ml-dsa-65", kid_of(signer), pub_of(signer))
    assert len(base64.b64decode(only["sig"], validate=True)) == 3309
    # Nothing outside the signed payload changed shape.
    assert list(hybrid) == ["payload", "signed_by", "signed_at", "signature"]
    assert len(base64.b64decode(hybrid["signature"])) == 64


def test_include_pq_pub_false_omits_the_key() -> None:
    hybrid = badge(pq_signer=pq_signer(), include_pq_pub=False)
    assert list(entry(hybrid)) == ["alg", "kid", "sig"]


def test_signing_is_nested() -> None:
    """ML-DSA signs first, over the payload with no ``sig``; Ed25519 then signs
    the payload with the finished container."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from sm_signing import verifier_for

    from sm_conformance import parse_did_key

    signer = pq_signer()
    hybrid = badge(pq_signer=signer)
    stripped = copy.deepcopy(hybrid["payload"])
    del stripped["extensions"][PQ_EXTENSION_KEY]["signatures"][0]["sig"]
    message = pq_signing_input(hybrid)
    assert message == b"sm-signing/hybrid/v1\x00" + canonical_json(stripped)
    pq_sig = base64.b64decode(entry(hybrid)["sig"])
    verifier = verifier_for(signer.alg, signer.public_key_multibase())
    assert verifier.verify(message, pq_sig) is True
    assert verifier.verify(canonical_json(stripped), pq_sig) is False  # the prefix is signed
    # The Ed25519 signature covers the container, sig included.
    Ed25519PublicKey.from_public_bytes(parse_did_key(hybrid["signed_by"])).verify(
        base64.b64decode(hybrid["signature"]), canonical_json(hybrid["payload"])
    )
    assert entry(hybrid)["sig"].encode() in canonical_json(hybrid["payload"])


def test_two_suites_in_one_badge() -> None:
    a, b = pq_signer("ml-dsa-65"), pq_signer("ml-dsa-87")
    hybrid = badge(pq_signer=[a, b])
    assert [e["alg"] for e in container(hybrid)["signatures"]] == ["ml-dsa-65", "ml-dsa-87"]
    assert verify_badge(hybrid, now=NOW).pq_status == "verified"
    one_trusted = verify_badge(
        hybrid, now=NOW, pq_policy="pq-required", pq_key_resolver=resolver_for(a)
    )
    assert (one_trusted.pq_status, one_trusted.pq_key_source) == ("verified", "resolver")


# --- failure cases: forgeries under auto and pq-required -----------------------


def test_tampered_pq_signature_is_rejected() -> None:
    signer = pq_signer()
    forged = forge(badge(pq_signer=signer), flip_pq_signature)
    assert verify_badge(forged, now=NOW, pq_policy="classical").classical_ok
    for policy in ("auto", "pq-required"):
        err = _rejected(forged, pq_policy=policy, pq_key_resolver=resolver_for(signer))
        assert (err.stage, err.pq_status, err.pq_reason) == (
            "pq_signature",
            "failed",
            "bad-signature",
        )
        assert err.classical_ok is True and err.pq_present is True
    assert _rejected(forged).pq_reason == "bad-signature"  # no resolver: checked against pub


def test_tampered_payload_breaks_the_pq_signature_too() -> None:
    """An attacker with the Ed25519 key changes the counts and re-signs: the
    ML-DSA signature no longer covers the payload."""
    signer = pq_signer()
    forged = forge(badge(pq_signer=signer), lambda e: e["payload"].update(passed=45, skipped=2))
    for policy in ("auto", "pq-required"):
        err = _rejected(forged, pq_policy=policy, pq_key_resolver=resolver_for(signer))
        assert err.pq_reason == "bad-signature"


def test_stripped_container_under_each_policy() -> None:
    def strip(e: dict[str, Any]) -> None:
        del e["payload"]["extensions"]

    stripped = forge(badge(pq_signer=pq_signer()), strip)
    auto = verify_badge(stripped, now=NOW)
    assert (auto.pq_present, auto.pq_status, auto.pq_reason) == (
        False,
        "not-checked",
        "no-container",
    )
    err = _rejected(stripped, pq_policy="pq-required")
    assert (err.pq_present, err.pq_status, err.pq_reason) == (False, "not-checked", "no-container")


def test_removing_the_container_without_resigning_breaks_ed25519() -> None:
    hybrid = badge(pq_signer=pq_signer())
    del hybrid["payload"]["extensions"][PQ_EXTENSION_KEY]
    with pytest.raises(VerificationError, match="signature verification failed") as caught:
        verify_badge(hybrid, now=NOW)
    assert not isinstance(caught.value, PQVerificationError)


def test_wrong_key_for_kid_is_rejected() -> None:
    signer, other = pq_signer(), pq_signer()

    def swap_kid(e: dict[str, Any]) -> None:
        entry(e)["kid"] = kid_of(other)

    forged = forge(badge(pq_signer=signer), swap_kid)
    for policy in ("auto", "pq-required"):
        assert _rejected(forged, pq_policy=policy).pq_reason == "kid-mismatch"
    # A resolver that hands out a key which is not the one `kid` names.
    hybrid = badge(pq_signer=signer, include_pq_pub=False)
    err = _rejected(hybrid, pq_key_resolver=lambda issuer, alg, kid: other.public_key_bytes())
    assert err.pq_reason == "kid-mismatch"


@pytest.mark.parametrize("alg", ["ed25519", "ml-dsa-99", "ML-DSA-65", "", 65, None])
def test_unknown_alg_is_rejected(alg: Any) -> None:
    forged = forge(badge(pq_signer=pq_signer()), lambda e: entry(e).update(alg=alg))
    for policy in ("auto", "pq-required"):
        err = _rejected(forged, pq_policy=policy)
        assert err.pq_status == "failed"
        assert err.pq_reason in ("unknown-alg", "malformed-container")
    if isinstance(alg, str) and alg:
        assert _rejected(forged).pq_reason == "unknown-alg"


@pytest.mark.parametrize(
    "value",
    [None, "text", 7, [], {}, {"v": 1}, {"v": 2, "signatures": [{}]}, {"v": 1, "signatures": []}],
    ids=repr,
)
def test_malformed_container_is_rejected(value: Any) -> None:
    def replace(e: dict[str, Any]) -> None:
        e["payload"]["extensions"][PQ_EXTENSION_KEY] = value

    forged = forge(badge(pq_signer=pq_signer()), replace)
    assert verify_badge(forged, now=NOW, pq_policy="classical").pq_present is True
    for policy in ("auto", "pq-required"):
        err = _rejected(forged, pq_policy=policy)
        assert (err.pq_status, err.pq_reason) == ("failed", "malformed-container")


@pytest.mark.parametrize("claimed", ["absent", did_of(OTHER_SEED), "", None, 7, ["did:key:z"]])
def test_container_made_for_another_signer_is_rejected(claimed: Any) -> None:
    """The signed payload must name the envelope's ``signed_by``. Checked before
    any key is used, so even a trusted key does not help."""
    signer = pq_signer()

    def rename(e: dict[str, Any]) -> None:
        if claimed == "absent":
            del e["payload"]["extensions"][PQ_SIGNER_KEY]
        else:
            e["payload"]["extensions"][PQ_SIGNER_KEY] = claimed

    forged = forge(badge(pq_signer=signer), rename)
    for kw in (
        {},
        {"pq_policy": "pq-required", "pq_key_resolver": resolver_for(signer)},
        {"pq_policy": "pq-required", "pq_trust_inline_pub": True},
    ):
        err = _rejected(forged, **kw)
        assert (err.pq_status, err.pq_reason, err.pq_key_source) == (
            "failed",
            "signer-mismatch",
            None,
        )
    assert verify_badge(forged, now=NOW, pq_policy="classical").classical_ok


def test_signer_member_without_a_container_is_not_interpreted() -> None:
    """The signer member only means something next to a container. On its own it
    is one more extension key, whatever it says — as it is to an older verifier."""
    for claimed in (did_of(RUNTIME_SEED), did_of(OTHER_SEED), 7):
        lone = badge(extensions={PQ_SIGNER_KEY: claimed})
        verdict = verify_badge(lone, now=NOW)
        assert (verdict.pq_present, verdict.pq_status, verdict.pq_reason) == (
            False,
            "not-checked",
            "no-container",
        )
        assert _rejected(lone, pq_policy="pq-required").pq_reason == "no-container"


def test_hybrid_payload_under_another_envelope_is_rejected() -> None:
    """Anyone can copy a published payload, ML-DSA signature and all, and sign it
    with a key of their own. The copy must not pass as the copier's hybrid badge."""
    signer = pq_signer()
    original = badge(pq_signer=signer)
    copied = forge(original, lambda e: None, seed=OTHER_SEED)
    assert copied["payload"] == original["payload"]
    assert copied["signed_by"] == did_of(OTHER_SEED) != original["signed_by"]
    assert verify_envelope(copied, pq_policy="classical") == original["payload"]
    for kw in ({}, {"pq_policy": "pq-required", "pq_key_resolver": resolver_for(signer)}):
        assert _rejected(copied, **kw).pq_reason == "signer-mismatch"


def test_pq_check_never_runs_on_a_badge_that_failed_classically() -> None:
    signer = pq_signer()
    hybrid = badge(pq_signer=signer)
    calls: list[tuple[str, str]] = []

    def resolver(issuer: str, alg: str, kid: str) -> bytes | None:
        calls.append((issuer, kid))
        return signer.public_key_bytes()

    broken = copy.deepcopy(hybrid)
    broken["payload"]["passed"] = 45
    with pytest.raises(VerificationError, match="signature verification failed"):
        verify_badge(broken, now=NOW, pq_policy="pq-required", pq_key_resolver=resolver)
    bad_shape = forge(hybrid, lambda e: e["payload"].update(runtime="Not Valid"))
    with pytest.raises(VerificationError, match="schema validation"):
        verify_badge(bad_shape, now=NOW, pq_policy="pq-required", pq_key_resolver=resolver)
    assert calls == []
    verify_badge(hybrid, now=NOW, pq_policy="pq-required", pq_key_resolver=resolver)
    # Asked once, about the signer of this badge and nobody else.
    assert calls == [(did_of(RUNTIME_SEED), kid_of(signer))]


def test_gates_after_the_signatures_still_apply_to_a_hybrid_badge() -> None:
    signer = pq_signer()
    failing = badge(pq_signer=signer, passed=43, failed=3)
    with pytest.raises(VerificationError, match="non-passing run") as caught:
        verify_badge(
            failing, now=NOW, pq_policy="pq-required", pq_key_resolver=resolver_for(signer)
        )
    assert not isinstance(caught.value, PQVerificationError)
    with pytest.raises(VerificationError, match="suite_digest mismatch"):
        verify_badge(badge(pq_signer=signer), now=NOW, expected_suite_digest="sha256:" + "b" * 64)


# --- the legacy badge, and the three policies on a good hybrid badge ---------


def test_legacy_badge_still_passes() -> None:
    plain = badge()
    for policy in ("classical", "auto"):
        verdict = verify_badge(plain, now=NOW, pq_policy=policy)
        assert verdict.gates == ("signature", "accounting", "future_skew", "pass")
        assert (verdict.classical_ok, verdict.pq_present, verdict.pq_verified) == (
            True,
            False,
            None,
        )
    assert verify_badge(plain, now=NOW).pq_reason == "no-container"
    assert verify_badge(plain, now=NOW) == verify_badge(plain, now=NOW, pq_policy="auto")
    assert verify_envelope(plain) == plain["payload"]
    err = _rejected(plain, pq_policy="pq-required")
    assert (err.pq_present, err.pq_reason) == (False, "no-container")


def test_hybrid_badge_under_each_policy() -> None:
    signer = pq_signer()
    hybrid = badge(pq_signer=signer)

    classical = verify_badge(hybrid, now=NOW, pq_policy="classical")
    assert (classical.pq_present, classical.pq_status, classical.pq_reason) == (
        True,
        "not-checked",
        "policy-classical",
    )
    assert classical.gates == ("signature", "accounting", "future_skew", "pass")

    auto = verify_badge(hybrid, now=NOW)
    assert isinstance(auto, BadgeVerdict)
    assert (auto.classical_ok, auto.pq_present, auto.pq_status, auto.pq_reason) == (
        True,
        True,
        "verified",
        "verified",
    )
    # Verified only under the key the badge itself carries: not a gate that
    # passed, and not pq_verified (anyone who can forge Ed25519 can produce it).
    assert auto.pq_verified is None and auto.pq_key_source == "inline"
    assert auto.gates == ("signature", "accounting", "future_skew", "pass")
    assert auto.payload == hybrid["payload"] and auto.signed_by == hybrid["signed_by"]

    required = verify_badge(
        hybrid, now=NOW, pq_policy="pq-required", pq_key_resolver=resolver_for(signer)
    )
    assert (required.pq_status, required.pq_key_source) == ("verified", "resolver")
    assert required.pq_verified is True
    assert required.gates == ("signature", "pq_signature", "accounting", "future_skew", "pass")
    assert "ml-dsa-65" in required.pq_detail

    # Trust on first use accepts under pq-required, and still claims no gate.
    tofu = verify_badge(hybrid, now=NOW, pq_policy="pq-required", pq_trust_inline_pub=True)
    assert (tofu.pq_status, tofu.pq_key_source, tofu.pq_verified) == ("verified", "inline", None)
    assert "pq_signature" not in tofu.gates


def test_not_checked_is_never_verified() -> None:
    """No key for an entry without ``pub``: accepted under ``auto`` on the
    Ed25519 signature, and every part of the report says the ML-DSA signature
    was not verified."""
    hybrid = badge(pq_signer=pq_signer(), include_pq_pub=False)
    verdict = verify_badge(hybrid, now=NOW)
    assert verdict.classical_ok is True and verdict.pq_present is True
    assert (verdict.pq_status, verdict.pq_reason) == ("not-checked", "key-unavailable")
    assert verdict.pq_verified is None and verdict.pq_key_source is None
    assert "pq_signature" not in verdict.gates
    report = verify_signatures(hybrid)
    assert isinstance(report, SignatureReport)
    assert report.pq_verified is None and report.payload == hybrid["payload"]
    err = _rejected(hybrid, pq_policy="pq-required")
    assert (err.pq_status, err.pq_reason) == ("not-checked", "key-unavailable")


def test_report_properties() -> None:
    base: dict[str, Any] = dict(payload={}, signed_by="did:key:z")
    assert SignatureReport(**base).pq_verified is None
    # Verified counts as verified only under a key the verifier vouches for.
    for source in ("resolver", "pinned"):
        verified = SignatureReport(**base, pq_status="verified", pq_key_source=source)
        assert verified.pq_verified is True
    assert SignatureReport(**base, pq_status="verified").pq_verified is None
    assert SignatureReport(**base, pq_status="verified", pq_key_source="inline").pq_verified is None
    assert SignatureReport(**base, pq_status="failed").pq_verified is False
    gates: dict[str, Any] = dict(countersigned=False, countersigned_by=None, method=None, gates=())
    assert BadgeVerdict(**base, **gates, pq_status="failed").pq_verified is False
    inline = BadgeVerdict(**base, **gates, pq_status="verified", pq_key_source="inline")
    assert inline.pq_verified is None
    pinned = BadgeVerdict(**base, **gates, pq_status="verified", pq_key_source="pinned")
    assert pinned.pq_verified is True
    # A verdict built the 0.4.0 way still constructs, with honest defaults.
    old_style = BadgeVerdict({}, "did:key:z", False, None, None, ("signature",))
    assert (old_style.pq_present, old_style.pq_status, old_style.pq_reason) == (
        False,
        "not-checked",
        "not-evaluated",
    )
    assert pq_available() is True


# --- counter-signed -----------------------------------------------------------


def test_countersigned_hybrid_badge() -> None:
    signer = pq_signer()
    hybrid = badge(pq_signer=signer)
    wrapped = counter_sign(hybrid, LAB_SEED, COMPLETED, method="lab-rerun")
    verdict = verify_badge(
        wrapped,
        now=NOW,
        require_countersigned=True,
        trusted_signers=[did_of(LAB_SEED)],
        pq_policy="pq-required",
        pq_key_resolver=resolver_for(signer),
    )
    assert verdict.gates[:3] == ("countersignature", "signature", "pq_signature")
    assert (verdict.signed_by, verdict.pq_status, verdict.pq_key_source) == (
        hybrid["signed_by"],
        "verified",
        "resolver",
    )
    assert verify_countersigned(wrapped) == hybrid["payload"]
    assert verify_countersigned_signatures(wrapped).pq_key_source == "inline"


def test_countersigned_forgery_is_a_countersign_error_and_a_pq_error() -> None:
    """The lab's Ed25519 key signs whatever it is given; a forged inner container
    is still caught, and the error satisfies both exception contracts."""
    signer = pq_signer()
    forged = forge(badge(pq_signer=signer), flip_pq_signature)
    wrapped = counter_sign(forged, LAB_SEED, COMPLETED)
    assert verify_countersigned(wrapped, pq_policy="classical") == forged["payload"]
    with pytest.raises(CountersignError, match="inner badge") as caught:
        verify_countersigned(wrapped)
    err = caught.value
    assert isinstance(err, CountersignPQError) and isinstance(err, PQVerificationError)
    assert (err.stage, err.pq_status, err.pq_reason) == ("pq_signature", "failed", "bad-signature")
    assert _rejected(wrapped).pq_reason == "bad-signature"
    assert _rejected(counter_sign(badge(), LAB_SEED, COMPLETED), pq_policy="pq-required").pq_reason
    # A broken counter-signature is reported as that, before anything post-quantum.
    broken = copy.deepcopy(wrapped)
    broken["payload"]["method"] = "verified"
    with pytest.raises(CountersignError, match="counter-signature verification failed") as plain:
        verify_badge(broken, now=NOW)
    assert not isinstance(plain.value, PQVerificationError)


# --- CLI ----------------------------------------------------------------------


def test_cli_reports_the_post_quantum_status(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    signer = pq_signer()
    signed_by = did_of(RUNTIME_SEED)
    hybrid = _write(tmp_path, badge(pq_signer=signer))
    key_file = _write(tmp_path, trusted_keys((RUNTIME_SEED, signer)), "trusted-keys.json")

    # Verified, but under the key the badge itself carries: said on the first line.
    assert cli_main([hybrid]) == 0
    out = capsys.readouterr().out
    assert out.splitlines()[0].startswith("OK (post-quantum signature verified only under")
    assert "NOT under a key this verifier trusts" in out.splitlines()[0]
    assert "post-quantum signature: VERIFIED, key NOT trusted" in out and "key_source=inline" in out
    assert "gates=signature,accounting," in out

    assert cli_main([hybrid, "--pq-policy", "pq-required"]) == 1
    assert "FAIL: pq_signature:" in capsys.readouterr().err

    # Verified under a key trusted for this signer: the one unqualified OK.
    assert cli_main([hybrid, "--pq-policy", "pq-required", "--pq-trusted-key-file", key_file]) == 0
    out = capsys.readouterr().out
    assert out.splitlines()[0] == f"OK: signed by {signed_by}"
    assert (
        "    post-quantum signature: VERIFIED (status=verified reason=verified "
        "policy=pq-required key_source=resolver)"
    ) in out.splitlines()
    assert "gates=signature,pq_signature," in out
    assert cli_main([hybrid, "--pq-policy", "pq-required", "--pq-trust-inline-pub"]) == 0
    assert "key NOT trusted" in capsys.readouterr().out

    # Present and not looked at: never a bare OK.
    assert cli_main([hybrid, "--pq-policy", "classical"]) == 0
    out = capsys.readouterr().out
    assert out.splitlines()[0] == (
        "OK (Ed25519 signature only; post-quantum signature present, NOT checked: "
        f"policy-classical under policy classical): signed by {signed_by}"
    )
    assert (
        "    post-quantum signature: present, NOT checked "
        "(status=not-checked reason=policy-classical policy=classical)"
    ) in out.splitlines()

    no_pub = _write(tmp_path, badge(pq_signer=signer, include_pq_pub=False), "no-pub.json")
    assert cli_main([no_pub]) == 0
    out = capsys.readouterr().out
    assert "post-quantum signature present, NOT checked: key-unavailable" in out.splitlines()[0]
    assert "post-quantum signature: present, NOT checked" in out and "key-unavailable" in out
    assert "pq_signature" not in out.split("gates=")[1].splitlines()[0]
    assert cli_main([no_pub, "--pq-trusted-key-file", key_file]) == 0
    out = capsys.readouterr().out
    assert out.splitlines()[0] == f"OK: signed by {signed_by}"
    assert "post-quantum signature: VERIFIED (" in out

    forged = _write(tmp_path, forge(badge(pq_signer=signer), flip_pq_signature), "forged.json")
    assert cli_main([forged]) == 1
    err = capsys.readouterr().err
    assert err.startswith("FAIL: pq_signature:") and "does not verify" in err
    assert cli_main([forged, "--pq-policy", "classical"]) == 0
    capsys.readouterr()


def test_cli_output_for_a_plain_badge(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """A badge without a container: the lines 0.4.0 printed, unchanged, and one
    more that states the post-quantum status (there is none)."""
    plain = badge()
    assert cli_main([_write(tmp_path, plain)]) == 0
    out = capsys.readouterr().out
    assert out.splitlines() == [
        f"OK: signed by {plain['signed_by']}",
        "    runtime=sm-test versions=['0.3'] passed=46 failed=0",
        "    suite_digest=sha256:" + "a" * 64,
        "    gates=signature,accounting,future_skew,pass",
        "    post-quantum signature: none (status=not-checked reason=no-container policy=auto)",
    ]
    assert cli_main([_write(tmp_path, plain), "--pq-policy", "pq-required"]) == 1
    assert "no post-quantum container" in capsys.readouterr().err


def test_cli_trusted_key_file_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from sm_signing import SigAlg, multikey_encode

    signer = pq_signer()
    signed_by = did_of(RUNTIME_SEED)
    hybrid = _write(tmp_path, badge(pq_signer=signer))

    def refused(content: Any, expect: str, name: str = "keys.json") -> None:
        assert cli_main([hybrid, "--pq-trusted-key-file", _write(tmp_path, content, name)]) == 2
        captured = capsys.readouterr()
        assert expect in captured.err and captured.out == ""

    assert cli_main([hybrid, "--pq-trusted-key-file", str(tmp_path / "missing.json")]) == 2
    assert "file not found" in capsys.readouterr().err
    refused("not a key", "is not a JSON file")
    # A bare key, the format before keys were per signer: trusted for nobody.
    refused(pub_of(signer) + "\n", "is not a JSON file")
    refused([pub_of(signer)], "a key without a signer is trusted for nobody")
    refused({"did:web:signer.example": [pub_of(signer)]}, "not a canonical Ed25519 did:key")
    refused({signed_by + "#key-1": [pub_of(signer)]}, "not a canonical Ed25519 did:key")
    refused({signed_by: pub_of(signer)}, "must be a list of multibase public keys")
    refused({signed_by: ["zzzz"]}, "not a multibase ML-DSA public key")
    refused({signed_by: [12]}, "not a multibase ML-DSA public key")
    refused({signed_by: ["z" + "1" * 5000]}, "not a multibase ML-DSA public key")
    refused(
        {signed_by: [multikey_encode(SigAlg.ED25519, bytes(range(32)))]},
        "not an ML-DSA public key",
    )
    refused({signed_by: [pub_of(signer)] * 17}, "more than 16 keys")
    with pytest.raises(SystemExit):
        cli_main([hybrid, "--pq-policy", "strict"])
    capsys.readouterr()
