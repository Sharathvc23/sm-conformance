"""Behaviour without the ``pq`` extra (SPEC.md §16.5).

``sm_conformance`` must import and work without the hybrid profile
implementation. These tests run in every environment: the ``no_pq`` fixture makes
the implementation unimportable, which is exactly what an install without the
extra looks like, and in such an install the fixture changes nothing.

Rules pinned here, and the wrong answers they exclude:
  * ``auto``: a container is not examined; the badge is accepted on its Ed25519
    signature and reported ``not-checked`` / ``backend-unavailable``. Wrong
    answer: ``verified``, or ``pq_signature`` in ``gates``.
  * ``pq-required``: rejected. Wrong answer: accepted because nothing could be
    checked (a silent downgrade).
  * a pinned signer: rejected under ``auto`` too. Wrong answer: a missing
    dependency quietly undoing the pin.
  * issuing a hybrid badge: an error that says what to install. Wrong answer: a
    badge silently issued without the post-quantum signature.
"""

from __future__ import annotations

import json
import subprocess
import sys
import types
from collections.abc import Iterator
from pathlib import Path
from typing import Any, cast

import pytest
from pq_support import (
    COMPLETED,
    FIXTURES,
    LAB_SEED,
    LEGACY_VECTOR_PATHS,
    NOW,
    PQ_VECTOR_PATHS,
    RUNTIME_SEED,
    badge,
    did_of,
    load_vector,
    require_pq,
    resign,
)

from sm_conformance import (
    PQ_EXTENSION_KEY,
    PQ_SIGNER_KEY,
    CountersignError,
    PQUnavailableError,
    PQVerificationError,
    VerificationError,
    counter_sign,
    pq_available,
    pq_signing_input,
    sign_envelope,
    verify_badge,
    verify_countersigned,
    verify_envelope,
    verify_signatures,
)
from sm_conformance import pq as pq_module
from sm_conformance.cli import main as cli_main

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def no_pq(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Make the hybrid profile implementation unimportable for one test."""
    monkeypatch.setitem(sys.modules, "sm_signing", None)
    yield


class FakeStore:
    """A binding store that needs nothing from the extra."""

    def __init__(self, pinned: set[str] | None = None) -> None:
        self.pinned = pinned or set()
        self.pin_calls = 0

    def get(self, subject: str) -> Any:
        return object() if subject in self.pinned else None

    def pin(self, subject: str, alg: Any, kid: str, *, pub: str | None = None) -> Any:
        self.pin_calls += 1
        raise AssertionError("nothing can be pinned without the implementation")


def _with_extension(value: Any, signer: Any = "same") -> dict[str, Any]:
    """A badge whose container is ``value``, Ed25519-signed as usual."""
    envelope = badge()
    extensions: dict[str, Any] = {PQ_EXTENSION_KEY: value}
    if signer != "absent":
        extensions[PQ_SIGNER_KEY] = did_of(RUNTIME_SEED) if signer == "same" else signer
    envelope["payload"]["extensions"] = extensions
    return resign(envelope)


def _inner_payload(envelope: dict[str, Any]) -> dict[str, Any]:
    payload: dict[str, Any] = envelope["payload"].get("badge", envelope)["payload"]
    return payload


# --- failure cases --------------------------------------------------------------


def test_availability_is_reported(no_pq: None) -> None:
    assert pq_available() is False


def test_an_implementation_that_predates_the_trust_rules_counts_as_absent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An install that has ``verify_hybrid`` but not ``KeySource`` would accept a
    pub-only key under ``pq-required``. It must not be asked to."""
    old = types.ModuleType("sm_signing")
    old.verify_hybrid = lambda *a, **k: (_ for _ in ()).throw(AssertionError("called"))  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "sm_signing", old)
    assert pq_available() is False
    hybrid = load_vector(PQ_VECTOR_PATHS[0])["envelope"]
    assert verify_badge(hybrid, now=NOW).pq_reason == "backend-unavailable"
    with pytest.raises(PQVerificationError):
        verify_badge(hybrid, now=NOW, pq_policy="pq-required")


def test_issuing_a_hybrid_badge_without_the_extra_raises(no_pq: None) -> None:
    payload = badge()["payload"]
    with pytest.raises(PQUnavailableError, match=r"sm-conformance\[pq\]"):
        sign_envelope(payload, RUNTIME_SEED, COMPLETED, pq_signer=cast(Any, object()))
    with pytest.raises(PQUnavailableError, match=r"sm-conformance\[pq\]"):
        badge(pq_signer=cast(Any, object()))
    assert "extensions" not in payload  # nothing half-built was left behind
    hybrid = load_vector(PQ_VECTOR_PATHS[0])["envelope"]
    with pytest.raises(PQUnavailableError, match=r"sm-conformance\[pq\]"):
        pq_signing_input(hybrid)


@pytest.mark.parametrize("path", PQ_VECTOR_PATHS, ids=lambda p: p.stem)
def test_hybrid_vectors_without_the_extra(path: Path, no_pq: None) -> None:
    v = load_vector(path)
    envelope = v["envelope"]
    present = PQ_EXTENSION_KEY in _inner_payload(envelope).get("extensions", {})
    reason = "backend-unavailable" if present else "no-container"

    classical = verify_badge(envelope, now=NOW, pq_policy="classical")
    assert (classical.pq_status, classical.pq_reason) == ("not-checked", "policy-classical")

    auto = verify_badge(envelope, now=NOW)  # the default policy
    assert auto.classical_ok is True and auto.pq_present is present
    assert (auto.pq_status, auto.pq_reason, auto.pq_key_source) == ("not-checked", reason, None)
    assert auto.pq_verified is None
    assert "pq_signature" not in auto.gates
    if present:
        assert "sm-conformance[pq]" in auto.pq_detail

    with pytest.raises(PQVerificationError) as caught:
        verify_badge(envelope, now=NOW, pq_policy="pq-required")
    err = caught.value
    assert (err.stage, err.pq_status, err.pq_reason) == ("pq_signature", "not-checked", reason)
    assert err.classical_ok is True and err.pq_present is present


@pytest.mark.parametrize("value", [None, "text", {"v": 1, "signatures": []}, {"v": 99}], ids=repr)
def test_a_container_is_not_examined_without_the_extra(value: Any, no_pq: None) -> None:
    """Even a container that is plainly malformed, or made for another signer, is
    only reported as not checked: without the extra this verifier does not
    implement the extension."""
    for signer in ("same", "absent", "did:key:z6MkSomebodyElse"):
        envelope = _with_extension(value, signer)
        verdict = verify_badge(envelope, now=NOW)
        assert verdict.pq_present is True
        assert (verdict.pq_status, verdict.pq_reason) == ("not-checked", "backend-unavailable")
        assert verify_envelope(envelope) == envelope["payload"]
        assert verify_signatures(envelope).pq_verified is None
        with pytest.raises(PQVerificationError):
            verify_badge(envelope, now=NOW, pq_policy="pq-required")


def test_pinned_signer_is_rejected_without_the_extra(no_pq: None) -> None:
    hybrid = load_vector(PQ_VECTOR_PATHS[0])["envelope"]
    plain = load_vector(FIXTURES / "valid-signed-badge.json")["envelope"]
    assert plain["signed_by"] == hybrid["signed_by"]
    pinned = FakeStore({hybrid["signed_by"]})
    for envelope, reason in ((hybrid, "backend-unavailable"), (plain, "no-container")):
        for policy in ("auto", "pq-required"):
            with pytest.raises(PQVerificationError) as caught:
                verify_badge(envelope, now=NOW, pq_policy=policy, pq_binding_store=pinned)
            err = caught.value
            assert (err.pq_status, err.pq_reason, err.pq_pin_required) == (
                "not-checked",
                reason,
                True,
            )
        # `classical` does not consult the store; a store with no pin changes nothing.
        assert verify_badge(envelope, now=NOW, pq_policy="classical", pq_binding_store=pinned)
        unpinned = verify_badge(envelope, now=NOW, pq_binding_store=FakeStore())
        assert (unpinned.pq_reason, unpinned.pq_pin_required) == (reason, False)
    assert pinned.pin_calls == 0


def test_pin_new_writes_nothing_without_the_extra(no_pq: None) -> None:
    hybrid = load_vector(PQ_VECTOR_PATHS[0])["envelope"]
    store = FakeStore()
    verdict = verify_badge(hybrid, now=NOW, pq_binding_store=store, pq_pin_new=True)
    assert verdict.pq_status == "not-checked" and store.pin_calls == 0


def test_non_canonical_subject_is_refused_without_the_extra(no_pq: None) -> None:
    checked = pq_module.check(
        True,
        {"v": 1, "signatures": []},
        lambda c: b"",
        policy="auto",
        resolver=None,
        binding_store=cast(Any, FakeStore()),
        subject="did:key:z6Mk...#alias",
        subject_is_canonical=False,
        signer="did:key:z6Mk...#alias",
    )
    assert (checked.accepted, checked.status, checked.reason) == (
        False,
        "failed",
        "invalid-subject",
    )


def test_countersigned_hybrid_without_the_extra(no_pq: None) -> None:
    hybrid = load_vector(PQ_VECTOR_PATHS[0])["envelope"]
    wrapped = counter_sign(hybrid, LAB_SEED, COMPLETED)
    assert verify_countersigned(wrapped) == hybrid["payload"]
    assert verify_badge(wrapped, now=NOW).pq_reason == "backend-unavailable"
    with pytest.raises(CountersignError, match="pq_signature") as caught:
        verify_countersigned(wrapped, pq_policy="pq-required")
    assert isinstance(caught.value, PQVerificationError)


def test_profile_installed_but_ml_dsa_backend_unusable(monkeypatch: pytest.MonkeyPatch) -> None:
    """The other way a backend goes missing: the profile implementation is there
    but its ML-DSA backend is not (a cryptography-library build without ML-DSA).
    Checks that need no cryptography are still made; the signature is not."""
    require_pq()
    monkeypatch.setitem(sys.modules, "sm_signing.backends.mldsa", None)
    assert pq_available() is True
    hybrid = load_vector(PQ_VECTOR_PATHS[0])["envelope"]
    auto = verify_badge(hybrid, now=NOW)
    assert (auto.pq_status, auto.pq_reason) == ("not-checked", "backend-unavailable")
    assert auto.pq_verified is None and "pq_signature" not in auto.gates
    with pytest.raises(PQVerificationError) as caught:
        verify_badge(hybrid, now=NOW, pq_policy="pq-required", pq_trust_inline_pub=True)
    assert (caught.value.pq_status, caught.value.pq_reason) == (
        "not-checked",
        "backend-unavailable",
    )
    # A wrong signature that is well formed cannot be told from a right one here ...
    tampered = load_vector(FIXTURES / "pq" / "pq-03-pq-signature-tampered.json")["envelope"]
    assert verify_badge(tampered, now=NOW).pq_reason == "backend-unavailable"
    # ... but a kid that does not match its key, or another signer's container, can.
    for stem, reason in (
        ("pq-04-kid-mismatch", "kid-mismatch"),
        ("pq-05-unknown-alg", "unknown-alg"),
        ("pq-06-malformed-container", "malformed-container"),
        ("pq-08-signer-mismatch", "signer-mismatch"),
    ):
        envelope = load_vector(FIXTURES / "pq" / f"{stem}.json")["envelope"]
        with pytest.raises(PQVerificationError) as structural:
            verify_badge(envelope, now=NOW)
        assert (structural.value.pq_status, structural.value.pq_reason) == ("failed", reason)


def test_argument_errors_do_not_depend_on_the_extra(no_pq: None) -> None:
    plain = badge()
    with pytest.raises(ValueError, match="unknown pq_policy"):
        verify_badge(plain, now=NOW, pq_policy="strict")
    with pytest.raises(ValueError, match="pq_pin_new needs pq_binding_store"):
        verify_badge(plain, now=NOW, pq_pin_new=True)
    with pytest.raises(TypeError, match="must be a bool"):
        verify_badge(plain, now=NOW, pq_trust_inline_pub=1)  # type: ignore[arg-type]


def test_cli_without_the_extra(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], no_pq: None
) -> None:
    vector = load_vector(PQ_VECTOR_PATHS[0])
    signed_by = vector["envelope"]["signed_by"]
    path = tmp_path / "badge.json"
    path.write_text(json.dumps(vector["envelope"]), encoding="utf-8")
    key = tmp_path / "trusted-keys.json"
    key.write_text(json.dumps(vector["pq_variants"]["trusted-key"]["pq_public_keys"]))
    pins = tmp_path / "pins.json"
    pins.write_text(json.dumps(vector["pq_variants"]["pinned-key"]["pq_pinned_keys"]))

    assert cli_main([str(path), "--pq-policy", "pq-required"]) == 1
    assert "FAIL: pq_signature:" in capsys.readouterr().err
    # A trusted key was given and cannot be used: an error, never a quiet "not checked".
    assert cli_main([str(path), "--pq-trusted-key-file", str(key)]) == 2
    assert "sm-conformance[pq]" in capsys.readouterr().err

    # Accepted on the Ed25519 signature, and the first line says exactly that.
    assert cli_main([str(path)]) == 0
    out = capsys.readouterr().out
    assert out.splitlines()[0] == (
        "OK (Ed25519 signature only; post-quantum signature present, NOT checked: "
        f"backend-unavailable under policy auto): signed by {signed_by}"
    )
    assert "post-quantum signature: present, NOT checked" in out
    assert "reason=backend-unavailable" in out and "pq_signature" not in out
    assert "VERIFIED" not in out

    # A pin is a commitment this verifier cannot check without the extra: it
    # rejects, under `auto` too, instead of printing an OK.
    assert cli_main([str(path), "--pq-pinned-key-file", str(pins)]) == 1
    captured = capsys.readouterr()
    assert "has a pinned post-quantum key" in captured.err and captured.out == ""


def test_lookups_never_raise_on_a_payload_of_the_wrong_shape() -> None:
    _is_canonical_did_key = pq_module.is_canonical_did_key

    for junk in (None, "payload", 7, [], {"extensions": None}, {"extensions": ["x"]}):
        assert pq_module.find_container(junk) == (False, None)
        assert pq_module.find_signer(junk) != did_of(RUNTIME_SEED)
    assert pq_module.find_container({"extensions": {PQ_EXTENSION_KEY: None}}) == (True, None)
    assert _is_canonical_did_key(did_of(RUNTIME_SEED)) is True
    for alias in (
        None,
        7,
        "",
        "did:web:example.com",
        did_of(RUNTIME_SEED) + "#key-1",
        did_of(RUNTIME_SEED) + " ",
        did_of(RUNTIME_SEED).upper(),
        "did:key:z" + "1" * 100_000,  # refused by its length, before any decoding
        "did:key:z\u00e9",
    ):
        assert _is_canonical_did_key(alias) is False
    with pytest.raises(ValueError, match="has no"):
        pq_signing_input(cast(Any, "not an envelope"))


# --- everything that was already there -----------------------------------------


@pytest.mark.parametrize("path", LEGACY_VECTOR_PATHS, ids=lambda p: p.stem)
def test_ed25519_only_vectors_are_untouched(path: Path, no_pq: None) -> None:
    v = load_vector(path)
    outcome = v["expected_outcome"]
    for policy in ("classical", "auto"):
        if outcome == "verify_pass":
            verdict = verify_badge(v["envelope"], now=NOW, pq_policy=policy)
            assert verdict.gates == ("signature", "accounting", "future_skew", "pass")
            assert (verdict.pq_present, verdict.pq_verified) == (False, None)
        else:
            with pytest.raises(VerificationError) as caught:
                verify_badge(v["envelope"], now=NOW, pq_policy=policy)
            assert not isinstance(caught.value, PQVerificationError)
    with pytest.raises(VerificationError) as required:
        verify_badge(v["envelope"], now=NOW, pq_policy="pq-required")
    # Only a badge that got past Ed25519 and schema is refused at the pq stage.
    assert isinstance(required.value, PQVerificationError) is (
        outcome in ("verify_pass", "pass_gate_fail")
    )


def test_ordinary_issuing_and_verifying_do_not_import_the_implementation() -> None:
    """In a fresh interpreter: import the package, build, verify, counter-sign and
    run the CLI on a plain badge. The optional dependency is never imported, and
    with it blocked everything still works."""
    code = """
import json, sys, tempfile, datetime as dt
blocked = sys.argv[1] == "blocked"
if blocked:
    sys.modules["sm_signing"] = None
import sm_conformance as c
from sm_conformance.cli import main
kw = dict(signing_key32=bytes(range(32)), suite_digest="sha256:" + "f" * 64,
          protocol_versions=["0.3"], completed_at="2026-12-05T12:00:00+00:00", passed=1, failed=0)
now = dt.datetime(2026, 12, 6, tzinfo=dt.UTC)
plain = c.build_badge("r", **kw)
assert c.verify_badge(plain, now=now).pq_reason == "no-container"
assert c.verify_envelope(plain) == plain["payload"]
wrapped = c.counter_sign(plain, bytes([7] * 32), "2026-12-05T12:00:00+00:00")
assert c.verify_badge(wrapped, now=now).countersigned
try:
    c.verify_badge(plain, now=now, pq_policy="pq-required")
except c.PQVerificationError as exc:
    assert exc.pq_reason == "no-container"
else:
    raise SystemExit("pq-required accepted a badge without a container")
with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tmp:
    json.dump(plain, tmp)
assert main([tmp.name]) == 0
if not blocked:
    assert "sm_signing" not in sys.modules, "the optional dependency was imported"
print("ok")
"""
    for mode in ("open", "blocked"):
        done = subprocess.run(
            [sys.executable, "-c", code, mode],
            capture_output=True,
            text=True,
            cwd=REPO_ROOT,
            check=False,
        )
        assert done.returncode == 0, done.stderr
        assert done.stdout.strip().endswith("ok")
