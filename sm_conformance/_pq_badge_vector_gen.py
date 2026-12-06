"""Hybrid (post-quantum) badge vector generator — SPEC.md §16.10.

Dev tool, like ``_badge_vector_gen``; needs the ``pq`` extra. Run from the repo
root to write the vectors in ``tests/fixtures/pq/``::

    python -m sm_conformance._pq_badge_vector_gen            # keep stored badges
    python -m sm_conformance._pq_badge_vector_gen --force    # re-sign everything

**ML-DSA signing is randomized**, so unlike the Ed25519-only vectors these are
not reproducible byte for byte: the stored files are the vectors. Without
``--force`` the badge of a vector that already exists on disk is kept exactly as
it is and only the statements around it (description, expectations) are
rewritten. ``--force`` signs again and changes every ``sig``.

The seeds are fixed test seeds, not production signers. Every badge here has a
valid Ed25519 signature and a passing-run payload: a verifier that does not
implement §16 — every release before 0.5.0 — accepts all of them
(``expected_outcome``). What a §16 verifier concludes is in ``expected_pq``, per
policy, for a verifier that has no key of its own; ``pq_variants`` restate it for
a verifier whose resolver holds ``pq_public_keys``, whose binding store holds
``pq_pinned_keys``, or that set ``pq_trust_inline_pub``.

``pq_public_keys`` maps a signer (the Ed25519 ``did:key`` of ``signed_by``) to
the ML-DSA public keys the verifier trusts **for that signer**:
``{"<did:key>": ["<multibase public key>", ...]}``. It is the argument of
``sm_conformance.pq_issuer_key_resolver`` and the content of a
``--pq-trusted-key-file``. A key listed under one signer is not a key for another.

Each output file has this shape::

    {
      "id":               "<vector-id>",
      "description":      "<what the badge is and who made it>",
      "spec_ref":         "<SPEC.md section refs>",
      "profile":          "pq-signatures",
      "expected_outcome": "verify_pass",
      "verifier_options": { "allow_failures": false },
      "expected_pq":      { "<policy>": { "outcome", "pq_status", "pq_reason",
                                          "pq_key_source"?, "pq_pin_required"? } },
      "pq_variants":      { "<name>": { "description", "pq_public_keys"?,
                                        "pq_pinned_keys"?, "pq_trust_inline_pub"?,
                                        "expected_pq" } },
      "pq_signing_input_sha256": "<hex>",   # absent when the container is malformed
      "private_keys":     { "<role>": "<base64 seed>" },
      "envelope":         { ... }           # the badge (or counter-signed badge)
    }
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sm_conformance.badge import (
    canonical_json,
    derive_did_key,
    pq_signing_input,
    sign_envelope,
)
from sm_conformance.countersign import counter_sign
from sm_conformance.pq import PQ_EXTENSION_KEY, PQ_SIGNER_KEY

# Fixed test seeds. RUNTIME_SEED is the seed of the Ed25519-only vectors, so the
# hybrid vectors are signed by the same did:key.
RUNTIME_SEED = bytes(range(32))
OTHER_RUNTIME_SEED = bytes(range(32, 64))
LAB_SEED = bytes(range(64, 96))
PQ_RUNTIME_SEED = bytes(range(96, 128))
PQ_OTHER_SEED = bytes(range(128, 160))
PQ_RUNTIME_87_SEED = bytes(range(160, 192))
FIXED_COMPLETED_AT = "2026-12-05T12:00:00+00:00"
FIXED_SIGNED_AT = "2026-12-05T12:00:00+00:00"
FIXED_SUITE_DIGEST = "sha256:" + "f" * 64  # synthetic digest, not a real run

OUTPUT_DIR = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "pq"

PASS = "verify_pass"
PQ_FAIL = "pq_signature_fail"


def _base_payload() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "runtime": "spec-reference",
        "protocol_versions": ["0.3"],
        "suite_digest": FIXED_SUITE_DIGEST,
        "completed_at": FIXED_COMPLETED_AT,
        "exit_status": 0,
        "passed": 46,
        "failed": 0,
        "skipped": 1,
        "xfailed": 0,
        "xpassed": 0,
        "total_vectors": 47,
        "extensions": {"conformance.run.build": "a16905c"},
    }


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _did(seed: bytes) -> str:
    key = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
    return derive_did_key(key)


def _signer(seed: bytes, alg: str = "ml-dsa-65") -> Any:
    from sm_signing import SigAlg, load_signer

    return load_signer(SigAlg(alg), seed)


def _kid(signer: Any) -> str:
    from sm_signing import key_id

    return str(key_id(signer.public_key_bytes()))


def _pub(signer: Any) -> str:
    from sm_signing import multikey_encode

    return str(multikey_encode(signer.alg, signer.public_key_bytes()))


def _resign(envelope: dict[str, Any], seed: bytes) -> dict[str, Any]:
    """Recompute the Ed25519 signature the way every issuer does: what a party
    that holds — or can forge with — the Ed25519 key can always do."""
    key = Ed25519PrivateKey.from_private_bytes(seed)
    envelope["signed_by"] = derive_did_key(key.public_key().public_bytes_raw())
    envelope["signature"] = _b64(key.sign(canonical_json(envelope["payload"])))
    return envelope


def _entry(envelope: dict[str, Any], index: int = 0) -> dict[str, Any]:
    entry: dict[str, Any] = envelope["payload"]["extensions"][PQ_EXTENSION_KEY]["signatures"][index]
    return entry


def _expect(
    outcome: str,
    status: str,
    reason: str,
    key_source: str | None = None,
    *,
    pin_required: bool = False,
) -> dict[str, Any]:
    out: dict[str, Any] = {"outcome": outcome, "pq_status": status, "pq_reason": reason}
    if key_source is not None:
        out["pq_key_source"] = key_source
    if pin_required:
        out["pq_pin_required"] = True
    return out


def _both(expectation: dict[str, Any]) -> dict[str, Any]:
    return {"auto": expectation, "pq-required": copy.deepcopy(expectation)}


def _keys(issuer_seed: bytes, *signers: Any) -> dict[str, list[str]]:
    """``pq_public_keys``: the keys of ``signers``, trusted for one issuer only."""
    return {_did(issuer_seed): [_pub(s) for s in signers]}


def _pin(subject_seed: bytes, signer: Any) -> dict[str, Any]:
    return {_did(subject_seed): {"alg": str(signer.alg), "kid": _kid(signer), "pub": _pub(signer)}}


# --- the badges -------------------------------------------------------------


def _hybrid(pq_seed: bytes = PQ_RUNTIME_SEED, *, include_pub: bool = True) -> dict[str, Any]:
    return sign_envelope(
        _base_payload(),
        RUNTIME_SEED,
        FIXED_SIGNED_AT,
        pq_signer=_signer(pq_seed),
        include_pq_pub=include_pub,
    )


def build_01() -> dict[str, Any]:
    return _hybrid()


def build_02() -> dict[str, Any]:
    return _hybrid(include_pub=False)


def build_03() -> dict[str, Any]:
    envelope = _hybrid()
    entry = _entry(envelope)
    sig = bytearray(base64.b64decode(entry["sig"]))
    sig[0] ^= 0xFF
    entry["sig"] = _b64(bytes(sig))
    return _resign(envelope, RUNTIME_SEED)


def build_04() -> dict[str, Any]:
    envelope = _hybrid()
    _entry(envelope)["kid"] = _kid(_signer(PQ_OTHER_SEED))
    return _resign(envelope, RUNTIME_SEED)


def build_05() -> dict[str, Any]:
    envelope = _hybrid()
    _entry(envelope)["alg"] = "ed25519"
    return _resign(envelope, RUNTIME_SEED)


def build_06() -> dict[str, Any]:
    envelope = _hybrid()
    envelope["payload"]["extensions"][PQ_EXTENSION_KEY]["v"] = 2
    return _resign(envelope, RUNTIME_SEED)


def build_07() -> dict[str, Any]:
    envelope = _hybrid()
    del envelope["payload"]["extensions"][PQ_EXTENSION_KEY]
    del envelope["payload"]["extensions"][PQ_SIGNER_KEY]
    return _resign(envelope, RUNTIME_SEED)


def build_08() -> dict[str, Any]:
    # The payload of pq-01's kind, untouched, in an envelope signed by another key.
    return _resign(_hybrid(), OTHER_RUNTIME_SEED)


def build_09() -> dict[str, Any]:
    return _hybrid(PQ_OTHER_SEED)


def build_10() -> dict[str, Any]:
    from sm_signing import hybrid_signing_input

    forger = _signer(PQ_OTHER_SEED)
    payload = _base_payload()
    entry = {"alg": "ml-dsa-65", "kid": _kid(_signer(PQ_RUNTIME_SEED)), "pub": _pub(forger)}
    payload["extensions"][PQ_SIGNER_KEY] = _did(RUNTIME_SEED)
    payload["extensions"][PQ_EXTENSION_KEY] = {"v": 1, "signatures": [entry]}
    sig = forger.sign(hybrid_signing_input(canonical_json(payload)))
    payload["extensions"][PQ_EXTENSION_KEY]["signatures"] = [
        {"alg": entry["alg"], "kid": entry["kid"], "sig": _b64(sig), "pub": entry["pub"]}
    ]
    return sign_envelope(payload, RUNTIME_SEED, FIXED_SIGNED_AT)


def build_11(inner: dict[str, Any]) -> dict[str, Any]:
    return counter_sign(copy.deepcopy(inner), LAB_SEED, FIXED_SIGNED_AT, method="lab-rerun")


def build_12() -> dict[str, Any]:
    return sign_envelope(
        _base_payload(),
        RUNTIME_SEED,
        FIXED_SIGNED_AT,
        pq_signer=[_signer(PQ_RUNTIME_SEED), _signer(PQ_RUNTIME_87_SEED, "ml-dsa-87")],
    )


def build_13() -> dict[str, Any]:
    # A complete, well-formed hybrid badge of the OTHER runtime (its Ed25519 key,
    # its did:key named in the signed payload) whose ML-DSA signature is made with
    # the first runtime's ML-DSA key.
    return sign_envelope(
        _base_payload(),
        OTHER_RUNTIME_SEED,
        FIXED_SIGNED_AT,
        pq_signer=_signer(PQ_RUNTIME_SEED),
    )


# --- the statements about them ----------------------------------------------


def _vectors() -> list[dict[str, Any]]:
    runtime, other = _signer(PQ_RUNTIME_SEED), _signer(PQ_OTHER_SEED)
    runtime_87 = _signer(PQ_RUNTIME_87_SEED, "ml-dsa-87")
    keys_all = {"runtime": _b64(RUNTIME_SEED), "pq_runtime": _b64(PQ_RUNTIME_SEED)}
    keys_forger = {**keys_all, "pq_other": _b64(PQ_OTHER_SEED)}
    verified = _expect(PASS, "verified", "verified", "inline")
    untrusted = _expect(PQ_FAIL, "not-checked", "key-untrusted", "inline")
    # A resolver was asked and holds no key for this signer's kid: an unknown key
    # is not an inline key, so 'auto' accepts on Ed25519 and says it is untrusted.
    unknown_key = {
        "auto": _expect(PASS, "not-checked", "key-untrusted", "inline"),
        "pq-required": copy.deepcopy(untrusted),
    }
    by_resolver = _both(_expect(PASS, "verified", "verified", "resolver"))
    by_pin = _both(_expect(PASS, "verified", "verified", "pinned", pin_required=True))
    signer_mismatch = _both(_expect(PQ_FAIL, "failed", "signer-mismatch"))
    trusted_key = {
        "description": "The verifier's key resolver holds the runtime's ML-DSA key, "
        "registered for the runtime's did:key (signed_by).",
        "pq_public_keys": _keys(RUNTIME_SEED, runtime),
    }
    issuer_mismatch = _both(_expect(PQ_FAIL, "failed", "key-issuer-mismatch"))
    pinned_key = {
        "description": "The verifier's binding store holds the runtime's ML-DSA key as "
        "the pin for signed_by.",
        "pq_pinned_keys": _pin(RUNTIME_SEED, runtime),
    }
    hybrid_variants = {
        "trusted-key": {**trusted_key, "expected_pq": by_resolver},
        "pinned-key": {**pinned_key, "expected_pq": by_pin},
        "pinned-other-key": {
            "description": "The verifier's binding store holds a different ML-DSA key as "
            "the pin for signed_by: the signature verifies, but not from the pinned key.",
            "pq_pinned_keys": _pin(RUNTIME_SEED, other),
            "expected_pq": _both(_expect(PQ_FAIL, "failed", "binding-mismatch", pin_required=True)),
        },
        "trust-inline-pub": {
            "description": "The verifier opted in to counting a key that only 'pub' "
            "vouches for (trust on first use).",
            "pq_trust_inline_pub": True,
            "expected_pq": _both(verified),
        },
    }
    return [
        {
            "id": "pq-01-hybrid-with-pub",
            "description": "Hybrid badge: Ed25519 signature plus one ML-DSA-65 signature, "
            "public key carried in 'pub'. A verifier with no key of its own verifies it "
            "under 'auto' with the badge's own key (inline) and rejects it under "
            "'pq-required', which needs a key the verifier trusts.",
            "spec_ref": "SPEC.md §16.2, §16.3, §16.4",
            "build": build_01,
            "expected_pq": {"auto": verified, "pq-required": untrusted},
            "pq_variants": hybrid_variants,
            "private_keys": keys_all,
        },
        {
            "id": "pq-02-hybrid-without-pub",
            "description": "Hybrid badge whose container omits 'pub'. A verifier with no "
            "key cannot check the ML-DSA signature: 'auto' accepts on the Ed25519 "
            "signature and reports it as not checked; 'pq-required' rejects.",
            "spec_ref": "SPEC.md §16.2, §16.4",
            "build": build_02,
            "expected_pq": {
                "auto": _expect(PASS, "not-checked", "key-unavailable"),
                "pq-required": _expect(PQ_FAIL, "not-checked", "key-unavailable"),
            },
            "pq_variants": {
                "trusted-key": {**trusted_key, "expected_pq": by_resolver},
                "pinned-key": {**pinned_key, "expected_pq": by_pin},
            },
            "private_keys": keys_all,
        },
        {
            "id": "pq-03-pq-signature-tampered",
            "description": "First byte of the ML-DSA signature flipped, then the Ed25519 "
            "signature recomputed over the result: the forgery of a party that holds, or "
            "can forge with, the Ed25519 key only. Rejected under 'auto' and 'pq-required'.",
            "spec_ref": "SPEC.md §16.4, §16.6",
            "build": build_03,
            "expected_pq": _both(_expect(PQ_FAIL, "failed", "bad-signature", "inline")),
            "pq_variants": {
                "trusted-key": {
                    **trusted_key,
                    "expected_pq": _both(_expect(PQ_FAIL, "failed", "bad-signature", "resolver")),
                },
            },
            "private_keys": keys_all,
        },
        {
            "id": "pq-04-kid-mismatch",
            "description": "'kid' replaced with the identifier of another key while 'pub' "
            "and 'sig' are kept; Ed25519 signature recomputed. 'kid' is not the SHA-256 of "
            "the key that was supplied for it.",
            "spec_ref": "SPEC.md §16.4, §16.6",
            "build": build_04,
            "expected_pq": _both(_expect(PQ_FAIL, "failed", "kid-mismatch", "inline")),
            "private_keys": keys_forger,
        },
        {
            "id": "pq-05-unknown-alg",
            "description": "Entry names 'ed25519', which is not an algorithm of the "
            "container; Ed25519 signature recomputed.",
            "spec_ref": "SPEC.md §16.2, §16.6",
            "build": build_05,
            "expected_pq": _both(_expect(PQ_FAIL, "failed", "unknown-alg")),
            "private_keys": keys_all,
        },
        {
            "id": "pq-06-malformed-container",
            "description": "Container version 'v' is 2; Ed25519 signature recomputed.",
            "spec_ref": "SPEC.md §16.2, §16.6",
            "build": build_06,
            "expected_pq": _both(_expect(PQ_FAIL, "failed", "malformed-container")),
            "private_keys": keys_all,
            "no_signing_input": True,
        },
        {
            "id": "pq-07-container-stripped",
            "description": "The container and the signer member removed from a hybrid "
            "badge and the Ed25519 signature recomputed: the downgrade open to a party "
            "that can forge the Ed25519 signature. Indistinguishable from a badge that "
            "never had a container, so 'auto' accepts it unless the signer is pinned; "
            "'pq-required' rejects it.",
            "spec_ref": "SPEC.md §16.4, §16.7, §16.9",
            "build": build_07,
            "expected_pq": {
                "auto": _expect(PASS, "not-checked", "no-container"),
                "pq-required": _expect(PQ_FAIL, "not-checked", "no-container"),
            },
            "pq_variants": {
                "pinned-key": {
                    **pinned_key,
                    "expected_pq": _both(
                        _expect(PQ_FAIL, "not-checked", "no-container", pin_required=True)
                    ),
                },
            },
            "private_keys": keys_all,
            "no_signing_input": True,
        },
        {
            "id": "pq-08-signer-mismatch",
            "description": "The payload of a hybrid badge, ML-DSA signature included, "
            "re-enveloped under another Ed25519 key. The signed payload still names the "
            "original signer, not this envelope's signed_by, so the ML-DSA signature is "
            "not this signer's. Rejected even when the verifier trusts the ML-DSA key.",
            "spec_ref": "SPEC.md §16.2, §16.4",
            "build": build_08,
            "expected_pq": signer_mismatch,
            "pq_variants": {
                "trusted-key": {**trusted_key, "expected_pq": signer_mismatch},
                "trust-inline-pub": {
                    "description": "Opting in to in-badge keys does not lift the signer check.",
                    "pq_trust_inline_pub": True,
                    "expected_pq": signer_mismatch,
                },
            },
            "private_keys": {**keys_all, "other_runtime": _b64(OTHER_RUNTIME_SEED)},
        },
        {
            "id": "pq-09-attacker-key-in-pub",
            "description": "A well-formed hybrid badge under the runtime's Ed25519 key "
            "whose ML-DSA key is somebody else's: what a party that can forge the Ed25519 "
            "signature produces. 'auto' verifies it and reports the key as inline — nobody "
            "but the badge vouches for it. 'pq-required' rejects it, with or without the "
            "runtime's real key in the resolver; a pin for the real key rejects it under "
            "both policies.",
            "spec_ref": "SPEC.md §16.4, §16.7, §16.9",
            "build": build_09,
            "expected_pq": {"auto": verified, "pq-required": untrusted},
            "pq_variants": {
                "trusted-key": {
                    **trusted_key,
                    "expected_pq": unknown_key,
                },
                "pinned-key": {
                    **pinned_key,
                    "expected_pq": _both(
                        _expect(PQ_FAIL, "failed", "binding-mismatch", pin_required=True)
                    ),
                },
            },
            "private_keys": keys_forger,
        },
        {
            "id": "pq-10-pub-conflicts-with-trusted-key",
            "description": "Entry names the runtime's 'kid' but carries another key in "
            "'pub' and that key's signature. A verifier whose resolver holds the runtime's "
            "key for that 'kid' finds the two keys differ (key-conflict): 'pub' never "
            "overrides the resolver. A verifier with no key sees a 'pub' that does not "
            "hash to 'kid' (kid-mismatch).",
            "spec_ref": "SPEC.md §16.4, §16.6",
            "build": build_10,
            "expected_pq": _both(_expect(PQ_FAIL, "failed", "kid-mismatch", "inline")),
            "pq_variants": {
                "trusted-key": {
                    **trusted_key,
                    "expected_pq": _both(_expect(PQ_FAIL, "failed", "key-conflict", "resolver")),
                },
            },
            "private_keys": keys_forger,
        },
        {
            "id": "pq-11-countersigned-hybrid",
            "description": "The badge of pq-01 inside a lab counter-signature (SPEC.md "
            "§12). The policy governs the inner badge, and a pin is looked up under the "
            "inner signed_by; the counter-signature is Ed25519 only.",
            "spec_ref": "SPEC.md §12, §16.8",
            "build": build_11,
            "wraps": "pq-01-hybrid-with-pub",
            "expected_pq": {"auto": verified, "pq-required": untrusted},
            "pq_variants": {
                "trusted-key": {**trusted_key, "expected_pq": by_resolver},
                "pinned-key": {**pinned_key, "expected_pq": by_pin},
            },
            "private_keys": {**keys_all, "lab": _b64(LAB_SEED)},
        },
        {
            "id": "pq-12-two-suites",
            "description": "Hybrid badge with two ML-DSA signatures, ML-DSA-65 and "
            "ML-DSA-87, both keys in 'pub'. Under 'pq-required' one entry verified under "
            "a trusted key is enough as long as no entry fails.",
            "spec_ref": "SPEC.md §16.2, §16.4",
            "build": build_12,
            "expected_pq": {"auto": verified, "pq-required": untrusted},
            "pq_variants": {
                "trusted-key": {**trusted_key, "expected_pq": by_resolver},
                "both-keys-trusted": {
                    "description": "The verifier's key resolver holds both ML-DSA keys "
                    "for the runtime.",
                    "pq_public_keys": _keys(RUNTIME_SEED, runtime, runtime_87),
                    "expected_pq": by_resolver,
                },
            },
            "private_keys": {**keys_all, "pq_runtime_87": _b64(PQ_RUNTIME_87_SEED)},
        },
        {
            "id": "pq-13-key-of-another-signer",
            "description": "Two signers, each with an ML-DSA key of its own. This is a "
            "well-formed hybrid badge of the second signer (its Ed25519 signature, its "
            "did:key in the signed payload) whose ML-DSA signature was made with the "
            "FIRST signer's ML-DSA key. A trusted key is trusted for one signer: a "
            "verifier that holds that key for the first signer rejects this badge under "
            "'auto' and 'pq-required' (key-issuer-mismatch), and never reports the key as "
            "trusted. A verifier with no key of its own cannot tell: 'auto' verifies under "
            "the badge's own key (inline) and 'pq-required' rejects.",
            "spec_ref": "SPEC.md §16.4, §16.6, §16.7",
            "build": build_13,
            "expected_pq": {"auto": verified, "pq-required": untrusted},
            "pq_variants": {
                "each-signer-has-its-key": {
                    "description": "The verifier's key resolver holds one ML-DSA key per "
                    "signer: the first signer's key for the first signer, another key for "
                    "this badge's signer. The key that signed is the first signer's.",
                    "pq_public_keys": {
                        **_keys(RUNTIME_SEED, runtime),
                        **_keys(OTHER_RUNTIME_SEED, other),
                    },
                    "expected_pq": issuer_mismatch,
                },
                "key-trusted-for-the-other-signer-only": {
                    "description": "The verifier's key resolver holds the key that signed, "
                    "but for the first signer; it holds no key for this badge's signer.",
                    "pq_public_keys": _keys(RUNTIME_SEED, runtime),
                    "expected_pq": issuer_mismatch,
                },
                "key-trusted-for-this-signer": {
                    "description": "The verifier registered the same ML-DSA key for this "
                    "badge's signer as well: then it is this signer's key.",
                    "pq_public_keys": {
                        **_keys(RUNTIME_SEED, runtime),
                        **_keys(OTHER_RUNTIME_SEED, runtime),
                    },
                    "expected_pq": by_resolver,
                },
                "own-key-only": {
                    "description": "The verifier's key resolver holds only this signer's "
                    "own ML-DSA key and has never seen the key that signed: it is an "
                    "unknown key: 'auto' accepts on Ed25519 and reports the post-quantum "
                    "signature as not checked (key-untrusted), as in pq-09.",
                    "pq_public_keys": _keys(OTHER_RUNTIME_SEED, other),
                    "expected_pq": unknown_key,
                },
                "pinned-own-key": {
                    "description": "The verifier's binding store holds this signer's own "
                    "ML-DSA key as the pin for signed_by.",
                    "pq_pinned_keys": _pin(OTHER_RUNTIME_SEED, other),
                    "expected_pq": _both(
                        _expect(PQ_FAIL, "failed", "binding-mismatch", pin_required=True)
                    ),
                },
            },
            "private_keys": {
                "other_runtime": _b64(OTHER_RUNTIME_SEED),
                "pq_runtime": _b64(PQ_RUNTIME_SEED),
                "pq_other": _b64(PQ_OTHER_SEED),
            },
        },
    ]


def _inner(envelope: dict[str, Any]) -> dict[str, Any]:
    inner: dict[str, Any] = envelope["payload"].get("badge", envelope)
    return inner


def main(argv: list[str] | None = None) -> None:
    force = "--force" in (sys.argv[1:] if argv is None else argv)
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    print(f"Hybrid badge vectors → {OUTPUT_DIR}")
    built: dict[str, dict[str, Any]] = {}
    for spec in _vectors():
        out = OUTPUT_DIR / f"{spec['id']}.json"
        if out.exists() and not force:
            envelope = json.loads(out.read_text(encoding="utf-8"))["envelope"]
            note = "kept badge"
        else:
            envelope = spec["build"](built[spec["wraps"]]) if "wraps" in spec else spec["build"]()
            note = "signed"
        built[spec["id"]] = envelope
        doc: dict[str, Any] = {
            "id": spec["id"],
            "description": spec["description"],
            "spec_ref": spec["spec_ref"],
            "profile": "pq-signatures",
            "expected_outcome": PASS,
            "verifier_options": {"allow_failures": False},
            "expected_pq": spec["expected_pq"],
        }
        if "pq_variants" in spec:
            doc["pq_variants"] = spec["pq_variants"]
        if not spec.get("no_signing_input"):
            digest = hashlib.sha256(pq_signing_input(_inner(envelope))).hexdigest()
            doc["pq_signing_input_sha256"] = digest
        doc["private_keys"] = spec["private_keys"]
        doc["envelope"] = envelope
        out.write_text(json.dumps(doc, indent=2, sort_keys=False) + "\n", encoding="utf-8")
        print(f"  {note}: {out.name}")
    print("Done.")


if __name__ == "__main__":
    main()
