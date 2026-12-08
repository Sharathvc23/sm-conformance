# sm-conformance

**Mechanical, cryptographically-attestable protocol conformance — signed badges any party re-verifies offline.**

A protocol is only "open" if compliance is *checkable*. `sm-conformance` is the
toolkit for that check: a runtime runs a vectors-driven suite, then ships a small
JSON **badge** signed by its own Ed25519 key recording *which* suite it passed
(pinned by a `suite_digest`) and the pass/fail counts. Anyone holding the
runtime's `did:key` can re-verify the badge **offline** — no service, no vendor,
no trust-me. This package owns exactly that envelope: building it, signing it,
pinning it, and verifying it. It does **not** define your protocol's tests — you
bring those.

## What this package secures (v0.1)

- **Offline-verifiable attestation.** A badge is an Ed25519 signature over an
  RFC 8785 (JCS) canonical JSON payload, with the signed value space constrained
  to ASCII strings, integers, booleans, and null so two implementations cannot
  diverge; verification needs only the embedded `did:key` and an Ed25519 verifier — no
  network, no proprietary service.
- **Load-bearing structure.** `verify_envelope` validates the payload against the
  JSON Schema *on the verify path* — a malformed-but-signed badge is rejected, not
  merely flagged in a test.
- **Corpus pinning.** `suite_digest` is a SHA-256 over the vector corpus, so a
  badge proves *which* suite ran; swapping in a weaker corpus changes the digest.
- **Honest gating — in the library, not just the CLI.** `verify_badge` refuses a
  badge that records `failed`, `errored` or `xfailed > 0` or a non-zero
  `exit_status` unless you explicitly opt into signature-only mode
  (`allow_failures=True`), and rejects a badge whose `completed_at`, `signed_at`
  or `countersigned_at` is more than a small skew (default 300 s) in the future —
  a forward-dated badge would otherwise satisfy any age bound forever. The CLI is
  a thin front-end to the same function, so the two cannot disagree.
- **Adversarially tested.** Tampered payloads, tampered signatures, wrong signer,
  non-`did:key` signer, missing fields, pass-gate evasion, forward-dated
  timestamps and out-of-range integers are all covered by golden vectors and unit
  tests (376 tests).
- **Optional post-quantum signature.** A badge can carry an ML-DSA (FIPS 204)
  signature next to its Ed25519 one, and a verifier can require it. Nothing is
  replaced, and every existing verifier keeps accepting the badge — see
  [Post-quantum signatures](#post-quantum-signatures-optional).

## What this package does NOT do

- **Run your tests.** It attests *the result* of a suite; wiring a suite (and the
  adapter that plugs a runtime in) is the consumer's responsibility — see the
  reference example.
- **Prove a self-signed run happened.** A rung-1 badge is a *claim* by the key
  holder; its `total_vectors` is self-attested and catches only an honest partial
  run. Closing under-execution against an adversarial signer is what
  `--expected-total-vectors` (a count the verifier knows independently) and rung-2
  lab counter-signing are for — both shipped, see [`SPEC.md`](./SPEC.md) §9, §11.

## Features

- `verify_badge(envelope, …) -> BadgeVerdict` — **the admission gate**: signature +
  schema + every SPEC §9 gate (pass gate, corpus pin, vector accounting, skip
  policy, build/code-digest pins, freshness incl. the future-skew guard, rung-2
  method/signer policy). `BadgeVerdict.gates` names the checks that actually ran.
- `sign_envelope` / `verify_envelope` — build and check a signed badge.
  `verify_envelope` is the signature+schema *primitive*; it is **not** a pass gate.
- `build_badge(runtime, …)` — turnkey generator: assemble + sign a badge from a
  test run's counts, the skipped-vector IDs, and run provenance. `exit_status` is
  derived from `failed`, `errored` **and** `xfailed`, matching the verifier's gate.
- `pq_signer=` on `build_badge` / `sign_envelope` and `pq_policy=` on every verify
  function — an optional ML-DSA signature next to the Ed25519 one (SPEC §16), with
  the two signatures reported separately. Needs the `pq` extra.
- `compute_suite_digest(path)` — pin a badge to a vector corpus (cross-platform stable).
- `derive_did_key` / `parse_did_key` — W3C `did:key` (base58btc, multicodec `0xed01`).
- `ed25519_key_problem(pub)` — why a key cannot name a signer (small order, non-reduced,
  wrong length); verification refuses such a `signed_by` / `countersigned_by` (SPEC §9).
- `run_extensions(surface, target, build=…)` — namespaced run provenance incl. build.
- `sm-verify-badge` CLI with admission gates: `--expected-suite-digest`,
  `--expected-total-vectors`, `--max-skipped` / `--forbid-skip` / `--require-skip-ids`,
  `--expected-build`, `--max-age-days`, `--max-future-skew-s`,
  `--require-countersigned` (see SPEC §9.1), and `--pq-policy` /
  `--pq-trusted-key-file` / `--pq-trust-inline-pub` (SPEC §16). Also
  `python -m sm_conformance`.
- JSON Schemas for the envelope + counter-signed envelope (`sm_conformance/schema/`),
  enforced on the verify path.

## Where the badge lives

On disk a runtime ships its badge at `.sm/conformance.json`. A runtime that
serves it over HTTP **should** do so at the canonical URL **`/.well-known/conformance.json`**
— unauthenticated (it's verifiable offline by anyone against the embedded `did:key`)
— and advertise that URL from its discovery doc (a `conformance` field in the
agent's well-known metadata document). See [`SPEC.md`](./SPEC.md) §3.2.

The path was `.nanda/conformance.json` until 0.5.x. The rename has two phases:
through 0.6.x a runtime writes the badge at both paths with identical bytes, and
from 0.7.0 shipping only the new path is the default. Readers always accept the old path, after
the new one: `sm_conformance.find_badge(root)` / `lookup_badge(root)` and
`sm-verify-badge <directory>` look for `.sm/conformance.json` first and then for the
old path. The CLI says which file it read, warns when the other path holds different
bytes, and refuses (exit 2) a path that is a link leading outside the directory, a
link loop, or a file larger than 4 MiB. It reads the badge once and verifies exactly
the bytes it read. The badge
bytes are the same at either path.

**Deprecation policy** (worded the same in sm-arp, sm-parc, sm-conformance and
sm-dissociation-receipt):

- **Verifying.** The old names are always accepted when verifying signed or stored
  data. Signed ledgers, credentials and badges live a long time, so verification of
  the old names is not removed.
- **Writing.** The old names stay the default for writing throughout the 0.6.x
  release line, and the new names are opt-in. The new names become the default in
  0.7.0.
- **Badge files.** A runtime that ships `.nanda/conformance.json` keeps shipping it next to
  `.sm/conformance.json`, with identical bytes, through sm-conformance 0.6.x. From
  sm-conformance 0.7.0, shipping only `.sm/conformance.json` is the default.

## Installation

```bash
pip install sm-conformance
# with the optional post-quantum signatures: pip install 'sm-conformance[pq]'
# working draft: pip install git+https://github.com/Sharathvc23/sm-conformance.git
```

## Quick start

```python
from sm_conformance import build_badge, compute_suite_digest, verify_badge

seed = bytes(range(32))                      # your runtime's Ed25519 seed (32 bytes)
badge = build_badge(
    "my-runtime",
    signing_key32=seed,
    suite_digest=compute_suite_digest("vectors"),  # SHA-256 over your corpus
    protocol_versions=["0.1"],
    completed_at="2026-05-31T00:00:00+00:00",
    passed=42, failed=0, skipped=0,          # exit_status is derived for you
)

# The admission gate: signature + schema + pass gate + freshness/skew guard, and
# any pin you assert. Raises VerificationError if any gate refuses the badge.
verdict = verify_badge(badge, expected_suite_digest=badge["payload"]["suite_digest"])
print(verdict.gates)      # ('signature', 'suite_digest', 'future_skew', 'pass')

# Low-level primitive — proves signature + shape ONLY; a failing run verifies here.
from sm_conformance import verify_envelope
verify_envelope(badge)
```

```bash
sm-verify-badge badge.json --expected-suite-digest sha256:<hex>
```

## Post-quantum signatures (optional)

Badges are long-lived: other repositories store them and verify them years later, and
an Ed25519 signature would not survive a large quantum computer. A badge can carry a
second signature, ML-DSA (FIPS 204), next to the Ed25519 one. Nothing is replaced:
`schema_version` stays `1`, `signed_by` stays an Ed25519 `did:key`, and a badge with the
extra signature is still a valid badge for every existing verifier — the three
published releases before this one (0.3.1, 0.3.2, 0.4.0) accept all the stored hybrid
vectors. The full rules are in [`SPEC.md`](./SPEC.md) §16.

It needs the optional `pq` extra, which installs `sm-signing` from PyPI. Without it
this package imports and behaves exactly as before.

```bash
pip install 'sm-conformance[pq]'
```

```python
from sm_signing import SigAlg, generate_secret, load_signer

# An ML-DSA-65 key. The secret is a 32-byte seed; store it like any signing key.
pq = load_signer(SigAlg.ML_DSA_65, generate_secret(SigAlg.ML_DSA_65))

badge = build_badge("my-runtime", signing_key32=seed, pq_signer=pq, ...)
badge["payload"]["extensions"]
# {"stellarminds.ai.hybrid_signer": "did:key:z6Mk…",          # == badge["signed_by"]
#  "stellarminds.ai.hybrid_signatures":
#    {"v": 1, "signatures": [{"alg": "ml-dsa-65", "kid": "sha256:…", "sig": "…", "pub": "z…"}]}}

verdict = verify_badge(badge)                # pq_policy="auto" is the default
verdict.classical_ok, verdict.pq_status      # True, "verified"
verdict.pq_key_source                        # "inline": only the badge vouches for the key
verdict.pq_verified                          # None: an in-badge key is not a trusted one

verify_badge(badge, pq_policy="classical")   # ignore it: what an older verifier does

# Require it. The verifier must already trust the runtime's ML-DSA key, for this
# runtime's did:key: here, a resolver over keys it holds per signer. The key a badge
# carries in "pub" is not enough, and a key trusted for another signer never counts.
from sm_conformance import pq_issuer_key_resolver
from sm_signing import multikey_encode

resolver = pq_issuer_key_resolver(
    {badge["signed_by"]: [multikey_encode(SigAlg.ML_DSA_65, pq.public_key_bytes())]}
)
verdict = verify_badge(badge, pq_policy="pq-required", pq_key_resolver=resolver)
verdict.pq_key_source, verdict.pq_verified   # "resolver", True; "pq_signature" in gates

verify_badge(badge, pq_policy="pq-required")  # raises PQVerificationError: key-untrusted
```

| `pq_policy` | What it requires |
|---|---|
| `"classical"` | The Ed25519 signature. The post-quantum signature is ignored. |
| `"auto"` (default) | The Ed25519 signature. If a post-quantum signature is present and can be checked, it must verify: a wrong signature, a `kid` that does not match its key, a malformed container, an unknown `alg` or a container made for another signer rejects the badge. If it cannot be checked (the `pq` extra is not installed, or the key is not available), the badge is accepted and `pq_status` is `"not-checked"`. The badge's own `pub` is accepted as the key, and reported as `pq_key_source == "inline"`. |
| `"pq-required"` | Both, and the post-quantum signature must verify under **a key the verifier trusts**: one returned by `pq_key_resolver`, or the one pinned for the signer in `pq_binding_store`. A badge without one is rejected, including when the `pq` extra is missing. With neither a resolver nor a pin, every badge is rejected. |

`BadgeVerdict` always reports the two signatures separately: `classical_ok`,
`pq_present`, `pq_status` (`"verified"`, `"failed"` or `"not-checked"`), `pq_reason`,
`pq_key_source` (`"resolver"`, `"pinned"`, `"inline"` or `None`), `pq_pin_required`,
and `pq_verified` (`True` / `False` / `None`). A verdict with
`pq_status == "not-checked"` rests on the Ed25519 signature only. `pq_verified` is
`True`, and `"pq_signature"` is in `gates`, only when a post-quantum signature verified
under a key the verifier vouches for (`pq_key_source` `"resolver"` or `"pinned"`). A
signature that verified only under the badge's own `pub` is reported as
`pq_status == "verified"` with `pq_key_source == "inline"`, and is neither: anyone who
can forge the Ed25519 signature can produce one. A post-quantum
rejection raises `PQVerificationError`, a `VerificationError` with
`stage == "pq_signature"` and the same fields.

Things to know:

- **`pq-required` needs a key from you, not from the badge.** Anyone who can forge the
  Ed25519 signature can also replace the post-quantum signature with one made by a key
  of their own and put that key in `pub`. So a signature that verifies only under the
  badge's own `pub` does not satisfy `pq-required` (`pq_reason == "key-untrusted"`).
  Give the verifier the runtime's key (`pq_key_resolver`, or `--pq-trusted-key-file` on
  the CLI) or pin it (`pq_binding_store`). `pq_trust_inline_pub=True` turns the rule
  off, but only for signers you have no record of; it then proves only that *some*
  ML-DSA key signed the badge.
- **Trust on first use never overrides a signer you know.** With
  `pq_trust_inline_pub=True`, a key carried in the badge is trusted only for a signer
  for which your resolver holds no key and your binding store holds no pin. For a
  signer your resolver knows, an in-badge key that differs from the one you hold is
  `not-checked` / `key-untrusted` (rejected under `pq-required`) and is never pinned;
  for a pinned signer it is `binding-mismatch`. `pq_issuer_key_resolver` tells the two
  cases apart. A resolver you write yourself must raise `PQKeyNotEnrolledError` for a
  signer it holds keys for when the `kid` is none of them; one that returns `None` cannot
  be told from a resolver that has never heard of the signer. So
  `pq_trust_inline_pub=True` together with a resolver is accepted only when the
  resolver is marked issuer-aware, and raises `ValueError` otherwise:
  `pq_issuer_key_resolver` marks its resolver, and a resolver of your own that keeps
  the rule can set `__sm_pq_issuer_aware__ = True`. Without a resolver,
  `pq_trust_inline_pub=True` works as before.
  The marker is a promise about behaviour, kept as a plain attribute.
  `functools.partial`, a lambda and a bound method that wrap a marked resolver do not
  carry it, so combining one with `pq_trust_inline_pub=True` raises `ValueError` (mark
  the wrapper yourself if it keeps the rule). `functools.wraps` (`update_wrapper`) and
  `functools.lru_cache` copy it, so such a wrapper must keep the rule: it must never
  swallow `PQKeyNotEnrolledError` and never return `None` for a signer whose keys it
  holds. For a `kid` that is none of an enrolled signer's keys, `pq_issuer_key_resolver`
  raises `PQKeyNotEnrolledError`: the signature is then `not-checked` /
  `key-untrusted` under `auto` (accepted on Ed25519), the badge is rejected under
  `pq-required`, and the key is never pinned.
- **The resolver wins, and is per signer.** `pq_key_resolver(issuer, alg, kid)` returns
  the raw public key bytes of a key you trust **for that issuer** (the badge's
  `signed_by`), or `None`. A key trusted for one signer never verifies another signer's
  badge. `pq_issuer_key_resolver({did: [pub, ...]})` builds such a resolver: it raises
  `PQKeyIssuerError` for a key held for another signer, which rejects the badge under
  `auto` too (`key-issuer-mismatch`). A resolver that just returns `None` for that key
  gets `not-checked` / `key-untrusted` instead: rejected under `pq-required`, accepted on
  Ed25519 under `auto`. To reject under `auto`, raise `PQKeyIssuerError`, or use
  `pq_issuer_key_resolver`. The resolver is asked for every
  signature, with or without `pub`, and a `pub` that differs from its answer rejects the
  badge (`key-conflict`). When it returns `None`, the badge's own `pub` is not used in
  its place: the signature is `not-checked` / `key-untrusted`.
- **Pinning is explicit.** `pq_binding_store` (any object with `get` and `pin`, such as
  `sm_signing.InMemoryBindingStore`) holds one pinned ML-DSA key per `signed_by`.
  Verifying only reads it; `pq_pin_new=True` pins the key of a badge whose every
  post-quantum signature verified, for a signer that has no pin yet, after every other
  check has accepted the badge. It pins only a key your resolver vouches for; a key
  that only the badge's own `pub` vouches for is pinned only with
  `pq_trust_inline_pub=True`, and only for a signer you have no record of (trust on
  first use). Once a signer is
  pinned, `auto` is as strict as `pq-required` for it: a badge with the signature
  removed is rejected. Pin while Ed25519 still holds — once it is breakable, a binding
  is only as good as the record of it made before that point.
- **The signer is named inside the signed payload.** `signed_by` sits outside it, so a
  hybrid badge repeats it as `extensions["stellarminds.ai.hybrid_signer"]`; a payload
  copied into an envelope signed by another key is rejected (`signer-mismatch`).
- **The lab counter-signature is Ed25519 only.** For a counter-signed badge the policy
  governs the inner badge (SPEC §16.8).

## Reference fixtures

`tests/fixtures/` holds the golden badge vectors — one positive
(`valid-signed-badge`) and six negative (`tampered-payload`, `tampered-signature`,
`wrong-signer`, `non-didkey-signer`, `missing-signature`, `failing-run`), each
self-declaring its expected verification outcome. They are deterministic
(regenerate with `python -m sm_conformance._badge_vector_gen`). The keys are
fixed test seeds, not production signers.

`tests/fixtures/pq/` holds thirteen hybrid vectors (SPEC §16.10): every one is a valid
badge to a verifier that ignores the post-quantum signature, and each states what a
verifier that checks it concludes under `auto` and `pq-required`. They are stored, not
regenerated — ML-DSA signing is randomized.
`python tests/compat/released_verifier.py`, run by an interpreter that has an older
release installed, checks that release against them.

## Specification

- [`SPEC.md`](./SPEC.md) — normative envelope, canonical encoding, signing,
  suite-digest, verification algorithm, and trust ladder. Working draft.
- [`THREATMODEL.md`](./THREATMODEL.md) — what a badge does and does not prove,
  threats T1–T11, the trust-rung roadmap, and a relying-party checklist.
- [`WHITEPAPER.md`](./WHITEPAPER.md) — why mechanical conformance matters for an
  internet of independently-built agents.

## Related packages

| Package | Role |
| --- | --- |
| [`sm-attest-viewer`](https://github.com/Sharathvc23/sm-attest-viewer) | Renderer for attested agent action-envelope chains |
| [`sm-decision-inspector`](https://github.com/Sharathvc23/sm-decision-inspector) | Human-in-the-loop decision workbench |

## License

[MIT](./LICENSE)

---

*First published: 2026-05-31 | Last modified: 2026-12-06*

*Personal research contributions. [Stellarminds.ai](https://stellarminds.ai)*
