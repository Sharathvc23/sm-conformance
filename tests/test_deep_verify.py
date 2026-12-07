"""Reference checks for the badge's cryptography, encodings, gates and time bounds.

Sources of the vectors (all redistributable):
- RFC 8032 §7.1, tests 1-3: Ed25519 keys, messages and signatures.
- The eight points of small order on edwards25519 (the torsion subgroup), with the
  non-canonical spellings y + p; computed independently of this package.
- RFC 8785 §3.2.2.2: string escaping and member ordering of JCS, in the badge's
  ASCII/integer value space (SPEC.md §6).
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
from pathlib import Path
from typing import Any

import base58
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sm_conformance import (
    CanonicalizationError,
    CountersignError,
    VerificationError,
    build_badge,
    canonical_json,
    compute_suite_digest,
    counter_sign,
    derive_did_key,
    ed25519_key_problem,
    parse_did_key,
    sign_envelope,
    verify_badge,
)

pytestmark = pytest.mark.filterwarnings("error")

NOW = dt.datetime(2026, 12, 7, 12, 0, 0, tzinfo=dt.UTC)
SEED = bytes(range(32))
DIGEST = "sha256:" + "ab" * 32

# RFC 8032 §7.1 TEST 1, 2 and 3: (secret key, public key, message, signature).
RFC8032 = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
]

# The eight points of order 1, 2, 4 or 8, in their canonical encodings.
SMALL_ORDER = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
]
# The other six spellings of those points: x = 0 with the sign bit set, and y + p.
SMALL_ORDER_OTHER_SPELLINGS = [
    "0100000000000000000000000000000000000000000000000000000000000080",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
]
# y + p for y = 2 and y = 3 (not small order): non-canonical spellings of a point.
NON_CANONICAL = [
    "efffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
]
NEUTRAL = (1).to_bytes(32, "little")
CONSTANT_SIGNATURE = base64.b64encode(NEUTRAL + bytes(32)).decode("ascii")  # R = 0, S = 0


def _badge(**kw: Any) -> dict[str, Any]:
    args: dict[str, Any] = dict(
        signing_key32=SEED,
        suite_digest=DIGEST,
        protocol_versions=["0.3"],
        completed_at="2026-12-07T11:00:00Z",
        passed=5,
        failed=0,
    )
    args.update(kw)
    return build_badge("example-runtime", **args)


# --- Ed25519 ---------------------------------------------------------------------


@pytest.mark.parametrize(("sk", "pk", "msg", "sig"), RFC8032)
def test_rfc8032_vectors(sk: str, pk: str, msg: str, sig: str) -> None:
    priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(sk))
    assert priv.public_key().public_bytes_raw().hex() == pk
    assert priv.sign(bytes.fromhex(msg)).hex() == sig
    assert ed25519_key_problem(bytes.fromhex(pk)) is None


@pytest.mark.parametrize("pk", SMALL_ORDER + SMALL_ORDER_OTHER_SPELLINGS)
def test_small_order_keys_are_refused(pk: str) -> None:
    assert ed25519_key_problem(bytes.fromhex(pk)) == "small-order"


@pytest.mark.parametrize("pk", NON_CANONICAL)
def test_non_canonical_keys_are_refused(pk: str) -> None:
    assert ed25519_key_problem(bytes.fromhex(pk)) == "non-canonical"


@pytest.mark.parametrize("value", [b"", bytes(31), bytes(33), "00" * 32, None])
def test_key_problem_never_raises(value: Any) -> None:
    assert ed25519_key_problem(value) == "length"


def test_ordinary_keys_pass_the_key_check() -> None:
    for i in range(64):
        pub = Ed25519PrivateKey.from_private_bytes(bytes([i]) * 32).public_key()
        assert ed25519_key_problem(pub.public_bytes_raw()) is None
    # Largest canonical y (p - 1 is small order, p - 2 is not) is still accepted.
    assert ed25519_key_problem((2**255 - 21).to_bytes(32, "little")) is None


def test_constant_signature_under_the_neutral_key_admits_nothing() -> None:
    """Before 0.5.2 this one signature, made with no secret, verified every payload."""
    for passed in range(25):
        payload = _badge(passed=passed)["payload"]
        forged = {
            "payload": payload,
            "signed_by": derive_did_key(NEUTRAL),
            "signed_at": "2026-12-07T11:00:00Z",
            "signature": CONSTANT_SIGNATURE,
        }
        with pytest.raises(VerificationError, match="small-order"):
            verify_badge(forged, now=NOW)


@pytest.mark.parametrize("pk", SMALL_ORDER + SMALL_ORDER_OTHER_SPELLINGS + NON_CANONICAL)
def test_every_weak_signer_is_refused_before_the_signature(pk: str) -> None:
    forged = {
        "payload": _badge()["payload"],
        "signed_by": derive_did_key(bytes.fromhex(pk)),
        "signed_at": "2026-12-07T11:00:00Z",
        "signature": CONSTANT_SIGNATURE,
    }
    with pytest.raises(VerificationError, match="invalid signed_by"):
        verify_badge(forged, now=NOW)


def test_constant_countersignature_under_the_neutral_key_is_refused() -> None:
    envelope = {
        "payload": {"schema_version": 1, "badge": _badge(), "method": "lab-rerun"},
        "countersigned_by": derive_did_key(NEUTRAL),
        "countersigned_at": "2026-12-07T11:00:00Z",
        "countersignature": CONSTANT_SIGNATURE,
    }
    with pytest.raises(CountersignError, match="small-order"):
        verify_badge(envelope, now=NOW, trusted_signers=[derive_did_key(NEUTRAL)])


def test_non_canonical_s_is_refused() -> None:
    envelope = _badge()
    sig = base64.b64decode(envelope["signature"])
    order = 2**252 + 27742317777372353535851937790883648493
    s_plus_l = int.from_bytes(sig[32:], "little") + order
    envelope["signature"] = base64.b64encode(sig[:32] + s_plus_l.to_bytes(32, "little")).decode()
    with pytest.raises(VerificationError, match="signature verification failed"):
        verify_badge(envelope, now=NOW)


# --- Canonical JSON (RFC 8785, in the badge's value space) --------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ({"b": 1, "a": [True, False, None]}, '{"a":[true,false,null],"b":1}'),
        ({"s": '\b\t\n\f\r"\\/'}, '{"s":"\\b\\t\\n\\f\\r\\"\\\\/"}'),
        ({"s": "\u0000\u001f\u007f"}, '{"s":"\\u0000\\u001f\x7f"}'),
        (
            {"n": [2**53 - 1, -(2**53 - 1), 0, -1]},
            '{"n":[9007199254740991,-9007199254740991,0,-1]}',
        ),
        ({"B": 1, "a": 2, "_": 3, "10": 4, "9": 5}, '{"10":4,"9":5,"B":1,"_":3,"a":2}'),
    ],
)
def test_jcs_reference_outputs(value: dict[str, Any], expected: str) -> None:
    assert canonical_json(value) == expected.encode("ascii")


# --- Suite digest (SPEC.md §8) -------------------------------------------------------


def test_suite_digest_matches_the_spec_construction(tmp_path: Path) -> None:
    files = {"b.json": b"{}", "a/z.json": b'{"x":1}\n', "A.json": b"[]", "c.txt": b"ignored"}
    for rel, data in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_bytes(data)
    h = hashlib.sha256()
    for rel in ("A.json", "a/z.json", "b.json"):  # code-point order of the POSIX path
        h.update(rel.encode() + b"\x00" + files[rel] + b"\x00")
    assert compute_suite_digest(tmp_path) == "sha256:" + h.hexdigest()


# --- Skip identities ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("skipped", "ids", "admitted"),
    [
        (0, None, True),
        (2, ["a", "b"], True),
        (2, None, False),
        (3, ["a"], False),  # two skips left unnamed
        (1, ["a", "b"], False),  # more names than skips
        (0, ["a"], False),
    ],
)
def test_require_skip_ids_needs_one_id_per_skip(
    skipped: int, ids: list[str] | None, admitted: bool
) -> None:
    envelope = _badge(passed=1, skipped=skipped, skipped_vectors=ids)
    if admitted:
        assert "require_skip_ids" in verify_badge(envelope, now=NOW, require_skip_ids=True).gates
    else:
        with pytest.raises(VerificationError, match="skipped"):
            verify_badge(envelope, now=NOW, require_skip_ids=True)


def test_an_unnamed_skip_cannot_hide_a_forbidden_vector() -> None:
    envelope = _badge(passed=1, skipped=3, skipped_vectors=["harmless"])
    with pytest.raises(VerificationError, match="every skip must be identified"):
        verify_badge(envelope, now=NOW, require_skip_ids=True, forbid_skip=["adversarial-1"])


# --- Time bounds ---------------------------------------------------------------------

US = dt.timedelta(microseconds=1)


def _iso(t: dt.datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@pytest.mark.parametrize("days", [0.5, 1, 30])
def test_max_age_is_inclusive_to_the_microsecond(days: float) -> None:
    edge = NOW - dt.timedelta(days=days)
    for delta, admitted in ((-US, True), (dt.timedelta(0), True), (US, False)):
        t = _iso(edge - delta)
        envelope = _badge(completed_at=t, signed_at=t)
        if admitted:
            verify_badge(envelope, now=NOW, max_age_days=days)
        else:
            with pytest.raises(VerificationError, match="stale"):
                verify_badge(envelope, now=NOW, max_age_days=days)


@pytest.mark.parametrize("field", ["completed_at", "signed_at", "countersigned_at"])
def test_future_skew_is_inclusive_to_the_microsecond(field: str) -> None:
    edge = NOW + dt.timedelta(seconds=300)
    for delta, admitted in ((dt.timedelta(0), True), (US, False)):
        t = _iso(edge + delta)
        if field == "countersigned_at":
            envelope = counter_sign(_badge(), SEED, t)
        elif field == "completed_at":
            envelope = _badge(completed_at=t, signed_at=_iso(NOW))
        else:
            envelope = _badge(signed_at=t)
        if admitted:
            verify_badge(envelope, now=NOW)
        else:
            with pytest.raises(VerificationError, match="forward-dated"):
                verify_badge(envelope, now=NOW)


@pytest.mark.parametrize(
    "completed_at",
    ["2026-12-07T12:00:00+01:00", "2026-12-07T11:00:00", "2016-12-31T23:59:60Z"],
)
def test_timestamps_outside_the_profile_are_refused(completed_at: str) -> None:
    envelope = _badge(completed_at=completed_at, signed_at="2026-12-07T11:00:00Z")
    with pytest.raises(VerificationError) as info:
        verify_badge(envelope, now=NOW)
    assert json.dumps(str(info.value))  # a clean rejection, not a crash


# --- Gaps found by the mutation check ------------------------------------------------


@pytest.mark.parametrize("n", [2**53, -(2**53), 2**53 + 1])
def test_integers_past_two_to_the_53_minus_one_are_refused(n: int) -> None:
    with pytest.raises(CanonicalizationError):
        canonical_json({"n": n})


def test_a_did_key_for_another_key_type_is_refused() -> None:
    # 0xe7 0x01 is the multicodec prefix of a secp256k1 public key.
    other = "did:key:z" + base58.b58encode(b"\xe7\x01" + bytes(range(32))).decode()
    with pytest.raises(ValueError, match="Ed25519"):
        parse_did_key(other)


@pytest.mark.parametrize("bucket", ["failed", "xfailed", "errored"])
def test_the_pass_gate_reads_each_bucket_not_only_exit_status(bucket: str) -> None:
    payload = _badge()["payload"]
    payload[bucket] = 1  # exit_status stays 0: a producer that lies about it
    envelope = sign_envelope(payload, SEED, "2026-12-07T11:00:00Z")
    with pytest.raises(VerificationError, match="non-passing run"):
        verify_badge(envelope, now=NOW)
    assert verify_badge(envelope, now=NOW, allow_failures=True).payload[bucket] == 1
