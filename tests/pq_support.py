"""Support for the post-quantum signature tests (SPEC.md §16).

The hybrid tests need the ``pq`` extra (``pip install -e '.[pq]'``): a working
ML-DSA backend. Where it is missing they are skipped. A skip must never be how CI
goes green, so CI sets ``SM_CONFORMANCE_REQUIRE_PQ=1``, and then a missing or
unusable extra is an error instead of a skip (:func:`require_pq`).

Nothing in this module imports the extra at import time, so the test modules
that use it can be collected in an environment without it.
"""

from __future__ import annotations

import base64
import copy
import datetime as dt
import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sm_conformance import (
    PQ_EXTENSION_KEY,
    build_badge,
    canonical_json,
    derive_did_key,
    pq_issuer_key_resolver,
)

REQUIRE_PQ_ENV = "SM_CONFORMANCE_REQUIRE_PQ"

FIXTURES = Path(__file__).resolve().parent / "fixtures"
PQ_VECTORS_DIR = FIXTURES / "pq"
PQ_VECTOR_PATHS = sorted(PQ_VECTORS_DIR.glob("*.json"))
LEGACY_VECTOR_PATHS = sorted(FIXTURES.glob("*.json"))

#: A clock one day after the vectors were completed.
NOW = dt.datetime(2026, 12, 6, 12, 0, 0, tzinfo=dt.UTC)
COMPLETED = "2026-12-05T12:00:00+00:00"

NON_CLASSICAL_POLICIES = ("auto", "pq-required")

RUNTIME_SEED = bytes([1] * 32)
OTHER_SEED = bytes([2] * 32)
LAB_SEED = bytes([7] * 32)


def pq_usable() -> Exception | None:
    """``None`` when ML-DSA signing works here, else the reason it does not."""
    try:
        from sm_signing import SigAlg, load_signer

        load_signer(SigAlg.ML_DSA_65, bytes(32)).sign(b"probe")
    except Exception as exc:  # any failure means: not usable here
        return exc
    return None


def require_pq() -> None:
    """Skip the calling test without the ``pq`` extra; fail it when
    ``SM_CONFORMANCE_REQUIRE_PQ=1`` says the extra must be there."""
    problem = pq_usable()
    if problem is None:
        return
    if os.environ.get(REQUIRE_PQ_ENV) == "1":
        raise RuntimeError(
            f"{REQUIRE_PQ_ENV}=1 but ML-DSA is not usable here; install the 'pq' extra"
        ) from problem
    pytest.skip("needs the 'pq' extra (pip install -e '.[pq]')")


def load_vector(path: Path) -> dict[str, Any]:
    doc: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return doc


def did_of(seed: bytes) -> str:
    key = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
    return derive_did_key(key)


def pq_signer(alg: str = "ml-dsa-65", seed: bytes | None = None) -> Any:
    """A fresh ML-DSA signer, or the one derived from ``seed``."""
    from sm_signing import SigAlg, generate_secret, load_signer

    suite = SigAlg(alg)
    return load_signer(suite, seed if seed is not None else generate_secret(suite))


def kid_of(signer: Any) -> str:
    from sm_signing import key_id

    return str(key_id(signer.public_key_bytes()))


def pub_of(signer: Any) -> str:
    """The ``pub`` member for ``signer``: multibase(multicodec || raw public key)."""
    from sm_signing import multikey_encode

    return str(multikey_encode(signer.alg, signer.public_key_bytes()))


def badge(seed: bytes = RUNTIME_SEED, **over: Any) -> dict[str, Any]:
    """A passing-run badge signed by ``seed``; ``pq_signer=...`` makes it hybrid."""
    kw: dict[str, Any] = dict(
        runtime="sm-test",
        signing_key32=seed,
        suite_digest="sha256:" + "a" * 64,
        protocol_versions=["0.3"],
        completed_at=COMPLETED,
        passed=46,
        failed=0,
        skipped=1,
        total_vectors=47,
    )
    kw.update(over)
    return build_badge(**kw)


def container(envelope: dict[str, Any]) -> dict[str, Any]:
    found: dict[str, Any] = envelope["payload"]["extensions"][PQ_EXTENSION_KEY]
    return found


def entry(envelope: dict[str, Any], index: int = 0) -> dict[str, Any]:
    found: dict[str, Any] = container(envelope)["signatures"][index]
    return found


def resign(envelope: dict[str, Any], seed: bytes = RUNTIME_SEED) -> dict[str, Any]:
    """(Re)compute the Ed25519 signature the way every issuer does, in place."""
    key = Ed25519PrivateKey.from_private_bytes(seed)
    envelope["signed_by"] = derive_did_key(key.public_key().public_bytes_raw())
    envelope["signature"] = base64.b64encode(key.sign(canonical_json(envelope["payload"]))).decode()
    return envelope


def forge(
    envelope: dict[str, Any],
    mutate: Callable[[dict[str, Any]], None],
    seed: bytes = RUNTIME_SEED,
) -> dict[str, Any]:
    """Model an attacker who holds (or can break) the Ed25519 key only: change a
    copy of ``envelope`` with ``mutate`` and re-sign it classically, so that the
    post-quantum check is all that stands between the forgery and acceptance."""
    forged = copy.deepcopy(envelope)
    mutate(forged)
    return resign(forged, seed)


def flip_pq_signature(envelope: dict[str, Any]) -> None:
    """Flip one byte of the first entry's ML-DSA signature, keeping valid base64."""
    target = entry(envelope)
    sig = bytearray(base64.b64decode(target["sig"]))
    sig[0] ^= 0xFF
    target["sig"] = base64.b64encode(bytes(sig)).decode("ascii")


def resolver_for(
    *signers: Any, issuer: str | bytes = RUNTIME_SEED
) -> Callable[[str, str, str], bytes | None]:
    """A key resolver that trusts the public keys of ``signers`` for ONE issuer:
    ``issuer`` (a ``did:key``, or the Ed25519 seed of one; default: the signer of
    :func:`badge`). Written by hand, without the package's own helper: an exact
    ``(issuer, alg, kid)`` lookup that answers ``None`` for anything else."""
    did = issuer if isinstance(issuer, str) else did_of(issuer)
    keys = {(did, str(s.alg), kid_of(s)): s.public_key_bytes() for s in signers}

    def resolve(issuer: str, alg: str, kid: str) -> bytes | None:
        return keys.get((issuer, alg, kid))

    return resolve


def trusted_keys(*pairs: tuple[bytes, Any]) -> dict[str, list[str]]:
    """``{issuer did:key: [multibase public key, ...]}`` for ``(seed, signer)``
    pairs: the argument of ``pq_issuer_key_resolver`` and the content of a
    ``--pq-trusted-key-file``."""
    out: dict[str, list[str]] = {}
    for seed, signer in pairs:
        out.setdefault(did_of(seed), []).append(pub_of(signer))
    return out


def new_store() -> Any:
    from sm_signing import InMemoryBindingStore

    return InMemoryBindingStore()


def pin(store: Any, seed: bytes, signer: Any) -> None:
    """Record ``signer``'s key as the pin for the Ed25519 identity of ``seed``, as
    an administrator (or an earlier enrolment) would have."""
    store.pin(did_of(seed), signer.alg, kid_of(signer), pub=pub_of(signer))


class RecordingStore:
    """A binding store that counts every call, to prove what verification did."""

    def __init__(self) -> None:
        self.inner = new_store()
        self.gets: list[str] = []
        self.pins: list[str] = []

    def get(self, subject: str) -> Any:
        self.gets.append(subject)
        return self.inner.get(subject)

    def pin(self, subject: str, alg: Any, kid: str, *, pub: str | None = None) -> Any:
        self.pins.append(subject)
        return self.inner.pin(subject, alg, kid, pub=pub)


# --- stored vectors -----------------------------------------------------------


def vector_configurations(vector: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """``(name, configuration)`` for a hybrid vector: its base configuration (a
    verifier with no key of its own), then each of its ``pq_variants``."""
    base: dict[str, Any] = {"expected_pq": vector["expected_pq"]}
    return [("base", base), *vector.get("pq_variants", {}).items()]


def vector_cases() -> list[Any]:
    """One pytest case per (vector, configuration, policy)."""
    return [
        pytest.param(path, name, policy, id=f"{path.stem}/{name}/{policy}")
        for path in PQ_VECTOR_PATHS
        for name, _ in vector_configurations(load_vector(path))
        for policy in NON_CLASSICAL_POLICIES
    ]


def vector_resolver(config: dict[str, Any]) -> Callable[[str, str, str], bytes | None] | None:
    """The key resolver a vector configuration prescribes: ``pq_public_keys`` maps
    each signer's ``did:key`` to the ML-DSA keys trusted for that signer."""
    published = config.get("pq_public_keys")
    if not published:
        return None
    return pq_issuer_key_resolver(published)


def vector_store(config: dict[str, Any]) -> Any:
    """The binding store a vector configuration prescribes: one that holds exactly
    its ``pq_pinned_keys``, or ``None``."""
    pinned = config.get("pq_pinned_keys")
    if not pinned:
        return None
    from sm_signing import SigAlg

    store = new_store()
    for subject, key in pinned.items():
        store.pin(subject, SigAlg(key["alg"]), key["kid"], pub=key.get("pub"))
    return store
