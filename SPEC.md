# Conformance Badge — Working Draft

**Version (wire):** `sm-conformance/0.1`
**Status:** Working Draft. Reviewable, not yet frozen.
**Last updated:** 2026-12-08

> **Source of truth.** When an implementation disagrees with this specification,
> the implementation is wrong by definition. Behaviour changes require a PR to
> this document plus updates to `sm_conformance/schema/`, the vectors under
> `tests/fixtures/`, and the reference implementation. Conformance is verified
> mechanically by the test suite.

> **Conformance language.** Normative requirements use RFC 2119 keywords
> (**MUST**, **SHOULD**, **MAY**). All other text is non-normative.

---

## 1. Scope and non-goals

### 1.1 Scope
This document defines the **conformance badge**: a signed, self-describing JSON
record that a runtime passed a conformance suite at a specific corpus. It defines
the envelope shape, the canonical encoding signed over, the signing algorithm,
the suite-digest pin, and the verification algorithm.

### 1.2 Non-goals
- It does **not** define any particular protocol's tests, vectors, or adapter.
  Those belong to the consuming suite.
- It does **not** define transport, storage, or where a badge is published.
- It does **not** by itself establish third-party trust — see §11.

### 1.3 Audiences
| Audience | Read |
| --- | --- |
| Runtime author shipping a badge | §4–§8 |
| Verifier implementer | §6, §9, §10 |
| Registry / relying party | §11 |
| Anyone adding or requiring a post-quantum signature | §16 |

## 2. Relationship to other specifications
Ed25519 signatures per RFC 8032; `did:key` per the W3C did:key method (multibase
base58btc over multicodec `0xed01 ‖ pubkey32`); canonical JSON aligned with
RFC 8785 (JCS) for ASCII payloads; SHA-256 per FIPS 180-4. An optional second
signature uses ML-DSA per FIPS 204 (§16). The badge is the
verifiable-conformance layer for an internet of independently-built agents.

**Why not a supply-chain provenance framework?** Such frameworks are excellent for software *supply-chain*
provenance — "this artifact was built from this source in this pipeline" — and a
conformance badge composes *under* them (a `lab-rerun` counter-signature can itself be
produced in an attested CI pipeline; SPEC §11 rung 3). But the badge's job is narrower
and its constraints are different: it answers "did *this runtime* pass *this suite*,"
and it must be verifiable by **anyone, fully offline, in any language, with no service
on the path**. Some presume a transparency log and a certificate-authority PKI; others
presume a layout-and-functionary model; both pull in dependencies and online trust
roots a relying party at internet scale cannot assume. The badge deliberately bottoms
out on four primitives a 200-line verifier reimplements in any language — Ed25519,
canonical JSON, SHA-256, `did:key` — with **possession of the key as the only trust
root** and the trust ladder (§11) layering lab/CI attestation on top when more is
needed. Decentralized, dependency-light verification is the requirement that rules the
heavier toolchains out as the *base* layer, not as composable rungs above it.

## 3. What the badge is and is not
A badge is a **claim by the holder of a signing key** that a suite was run with a
given corpus and these were the counts. The signature proves the claim came from
that key holder and the payload was not altered. It does **not**, on its own,
prove the run actually happened or that the counts are truthful — a key holder
can sign a fabricated payload. §11 covers establishing trust in untrusted
settings.

### 3.1 A badge attests one run; it is not a transferable credential
A badge commits to a *specific* run, identified by its `suite_digest` (which
corpus), `completed_at` (when), `runtime` (who), and — for a live run — the
`conformance.run.*` extensions (the surface and target it ran against). A relying
party **MUST** bind acceptance to that context: it **MUST NOT** treat a badge as a
free-floating credential transferable to a different corpus, target, or session.
Concretely, a verifier that admits a runtime on a badge **MUST** check the badge's
`suite_digest` against the corpus it actually requires (`--expected-suite-digest`),
**SHOULD** apply a freshness bound on `completed_at` appropriate to its setting, and
for a server runtime **SHOULD** confirm the run target matches the deployment it is
admitting. A badge detached from the context it was issued for proves nothing about
the context it is presented in — this binding is the assumption every other
guarantee in this document rests on.

### 3.2 Publishing the badge
A runtime ships its badge on disk at `.sm/conformance.json` (the convention a
repository, registry crawler, or CI artifact looks for). A runtime that also serves
it over HTTP **SHOULD** do so at the canonical URL **`/.well-known/conformance.json`**
— **unauthenticated**, since the badge is verifiable offline by anyone against the
embedded `did:key`, and gating a public proof behind authentication defeats its
purpose. A runtime **SHOULD** advertise that URL from its discovery document (e.g. a
`conformance` field in the agent's well-known metadata document) so a relying party reaches
it in one hop. The on-disk path and the served URL are distinct concerns: the file
is where the artifact lives, `.well-known/` is where discovery metadata is fetched.

**Renamed path (0.6.0, two phases).** The on-disk path has a new, neutral name. The
badge's bytes, its wire version `sm-conformance/0.1` and its signature are unchanged;
only where the file lives changes.

| Old name (deprecated) | New name |
|---|---|
| `.nanda/conformance.json` | `.sm/conformance.json` |

- **Writing.** `.sm/conformance.json` is the primary path. Through sm-conformance
  0.6.x (phase 1) a runtime **SHOULD** write its badge at both paths, with identical
  bytes, and a runtime that already ships `.nanda/conformance.json` **MUST** keep
  shipping it next to `.sm/conformance.json`, with identical bytes. From
  sm-conformance 0.7.0 (phase 2), shipping only `.sm/conformance.json` is the default.
- **Reading.** A reader (a verifier, crawler or CI step) that looks a badge up under a
  runtime's root **MUST** try `.sm/conformance.json` first and **MUST** then try
  `.nanda/conformance.json`. When both exist the new path wins; a reader **SHOULD**
  report which file it read, and **SHOULD** warn when the other path holds different
  bytes, because a reader on the other path would see a different badge. A candidate
  counts when it is a regular file, or a link (at the file or at a directory above
  it) that resolves to a regular file inside the root. A link that resolves outside
  the root **MUST** be refused, at either path; it does not fall through to the other
  path. A link loop, or any other error while looking a path up, **MUST** be refused
  the same way. A reader **MUST** resolve and check a candidate, then read its bytes
  once from the checked file and verify exactly those bytes; it **MUST NOT** reopen
  the candidate by its path, which would follow a link that may have changed. A
  reader **SHOULD** bound the size of what it reads; the reference implementation
  refuses a file larger than 4 MiB (`MAX_BADGE_FILE_BYTES`) at either path. The
  reference implementation is `sm_conformance.lookup_badge(root)`, whose `data`
  holds the bytes read, and `sm-verify-badge <directory>` uses it.
- Reading the old path is never removed (see the policy below): a badge is a signed
  record and may be read long after it was written.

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

## 4. Envelope

```json
{
  "payload": { ... },
  "signed_by": "did:key:z6Mk...",
  "signed_at": "<rfc3339-utc>",
  "signature": "<base64-ed25519>"
}
```

### 4.1 Required members
`payload` (object), `signed_by` (did:key), `signed_at` (RFC 3339 UTC),
`signature` (base64 Ed25519 over §6). All **MUST** be present.

### 4.2 Strictness
The envelope object is closed: unknown top-level members **MUST** be rejected by
the schema (`additionalProperties: false`).

## 5. Payload

### 5.1 Required members
`schema_version` (const `1`), `runtime` (`^[a-z0-9-]+$`), `protocol_versions`
(non-empty array of `^[0-9]+\.[0-9]+$`), `suite_digest` (§8), `completed_at`
(RFC 3339 UTC), `exit_status` (int), and the counts `passed` / `failed` /
`skipped` / `xfailed` / `xpassed` (non-negative ints).

### 5.2 Optional members
`adapter` (string), `total_vectors` (non-negative int), `errored` (non-negative
int), `skipped_vectors`, and `extensions` (object).
`extensions` keys **MUST** be namespace-prefixed (`<domain>.<sub>.<field>`). A
verifier **MUST** preserve and **MUST NOT** fail on unrecognised extension keys,
and is **not required** to interpret them. New extension keys **MAY** ship without
bumping `schema_version`. Two keys, `stellarminds.ai.hybrid_signer` and
`stellarminds.ai.hybrid_signatures`, are defined by §16 (post-quantum signatures); a
verifier that does not implement §16 treats them like any other unrecognised key.

`errored` is the count of tests that **errored** — a setup or teardown failure that
prevented the test body from running — as distinct from a test that ran and
`failed`. A run with `errored > 0` did not actually exercise that part of the
corpus, so a verifier **MUST** treat it as non-passing (rejected unless
`--allow-failures`), exactly like `failed > 0`. When present it also counts toward
the completeness sum below, so an error cannot silently shrink the executed corpus.

`total_vectors` is the count of vectors the run should have executed. When present,
the counts **MUST** be complete: `passed + failed + skipped + xfailed + xpassed +
errored == total_vectors`. **This is self-attested** — a runtime that ran a subset can report a
matching smaller `total_vectors` and satisfy the equality. It therefore catches an
*honest* partial run, not a dishonest one. The transferable guarantee is §9's
`--expected-total-vectors`, where the count a verifier compares against comes from
what it independently knows for the `suite_digest`, not from the runtime. Closing
*count* fabrication against an adversarial signer is what rung-2 lab-rerun (§11)
is for — but a re-run reproduces a capability-gated **skip**, so lab-rerun does
**not** close coverage gaps; that is what `skipped_vectors` + a skip policy below
are for.

`skipped_vectors` (array of unique non-empty strings) is the **identity** of the
skipped vectors. The bare `skipped` count is insufficient: a runtime can skip the
one adversarial vector it would fail and still satisfy the `total_vectors`
accounting and `failed == 0`. When `skipped > 0` a producer **SHOULD** enumerate
`skipped_vectors` (length equal to `skipped`), and a relying party gates on it
(§9: `--max-skipped`, `--forbid-skip`, `--require-skip-ids`).

`exit_status` is the process-style status of the run: a producer **MUST** emit `0`
only when `failed == errored == xfailed == 0` — the same predicate the verifier's
pass gate (§9 step 11) applies — and non-zero otherwise. The reference generator
derives it with `derive_exit_status`. (Until 0.4.0 it looked at `failed` alone.)

`extensions.conformance.run.build` (string) records **which build** of the runtime
was tested — a commit SHA, image digest, or version. `suite_digest` pins the *suite
corpus*, not the runtime, so without this an auditor cannot answer "which build
passed?" and a regressed redeploy keeps verifying on the old badge. A relying party
asserts it with `--expected-build`.

## 6. Canonical encoding
The signature is over the UTF-8 bytes of `canonical_json(payload)`, computed by
**RFC 8785 (JCS)**. The signed value space is **constrained**: a payload **MUST**
contain only ASCII strings, integers, booleans, null, and nested objects/arrays of
the same. Integers **MUST** satisfy |n| ≤ 2^53 − 1: RFC 8785 §3.1 serializes numbers
as IEEE 754 doubles, and a larger integer is not exactly representable, so two
implementations may emit different digits for it. A value outside this space (a
float, an out-of-range integer, a non-ASCII string, raw bytes) **MUST** be rejected —
on both the sign and the verify paths, as the implementation's own canonicalization
error rather than a lower-level library failure — before any signature is computed
or checked. The constraint is what makes the encoding unambiguous: two
conformant implementations (this library and the `arp` receipt suite use the same
JCS library) produce byte-identical canonical bytes for every admissible payload,
so a signature is portable across them. Rejecting the rest is not a limitation but
the guarantee — an implementation cannot sign, or be made to accept, a value it
would canonicalize differently from a peer.

## 7. Signing
`signature = base64(Ed25519_sign(seed, canonical_json(payload)))`, where `base64`
is **standard** base64 (RFC 4648 §4, the `+`/`/` alphabet with `=` padding) — **not**
url-safe (§4 of 4648, not §5). `signed_by` **MUST** be the `did:key` derived from the
signing key's public key. The key that signs the badge is the runtime's own key, so
possession is the provenance.

A badge **MAY** additionally carry one or more ML-DSA (FIPS 204) signatures inside
`payload.extensions` (§16). They are made *before* the Ed25519 signature, which is then
computed exactly as above over a payload that includes them. Nothing in this section
changes for a badge that has none, and the Ed25519 signature is never optional.

## 8. Suite digest
`suite_digest = "sha256:" + hex(SHA-256(corpus))` where the corpus hash folds each
`*.json` vector file's POSIX-relative path and raw bytes (NUL-delimited). For
cross-platform reproducibility three things are **normative**: (a) files are sorted
on their **POSIX-relative-path string** (not on platform-dependent path objects);
(b) the corpus is **`*.json` only**; (c) vector bytes **MUST** be checked out with
LF line endings (ship a `.gitattributes` pinning `*.json text eol=lf`, or a CRLF
checkout forks the digest). Any change to any vector changes the digest, invalidating
prior badges. A verifier **MAY** assert an expected digest to pin a badge to a known
corpus.

> **Scope (load-bearing).** The digest pins the *vector corpus*. For a suite whose
> pass/fail is **vector-driven** (e.g. the client signing suite) it pins what was
> checked. For a suite that is **behavioral code** (e.g. an HTTP server suite whose
> assertions live in test modules, not vectors), the digest does **not** pin the
> deciding code — two revisions of those tests yield the same digest. Such a suite
> **SHOULD** carry a signed **`conformance.suite.code_digest`** extension —
> `compute_code_digest(root)` hashes the test modules with the same byte-stable
> scheme — and a relying party pins it with `--expected-code-digest` (§9). Until a
> badge carries it, corpus-pinning is inert for that suite and a relying party
> **MUST NOT** treat the digest alone as proof of *what behavior* was checked.

## 9. Verification algorithm
A verifier **MUST**, in order: (1) confirm the four envelope members are present;
(2) parse `signed_by` to a 32-byte Ed25519 key (reject non-`did:key`), and reject a key
that is one of the 14 encodings of a point of small order (order 1, 2, 4 or 8) or whose
y-coordinate is not reduced (y ≥ 2^255 − 19): under a small-order key one signature made
without any secret verifies every payload, and a non-reduced key is a second spelling of
another key; (3) base64-
decode `signature`; (4) verify the signature over `canonical_json(payload)`
(rejecting a payload outside the §6 value space before checking); (5) **validate the
envelope against the schema** (`conformance-envelope.schema.json`) — the schema is
load-bearing on the verify path, not merely a test-time check, so a malformed-but-
signed payload is rejected; (6) if an expected `suite_digest` was supplied, confirm
it matches; (7) if `total_vectors` is present, confirm `passed + failed + skipped +
xfailed + xpassed + errored == total_vectors`, and if an expected total was supplied
(`--expected-total-vectors`), confirm `total_vectors` equals it; (8) apply the skip
policy — fail if `skipped > --max-skipped`, if any `--forbid-skip` ID is in
`skipped_vectors`, or (with `--require-skip-ids`) if `skipped > 0` without
`skipped_vectors`, or if the number of IDs in `skipped_vectors` differs from `skipped`
(an unnamed skip is one `--forbid-skip` cannot see); (9) if `--expected-build` was supplied, confirm
`extensions.conformance.run.build` equals it; (10) if `--max-age-days` was supplied,
confirm the **signed `completed_at`** (never the unsigned `countersigned_at`, §12.1)
is within the bound, **and in every case** reject a badge whose `completed_at`,
`signed_at` or (if present) `countersigned_at` lies more than a small skew
(`--max-future-skew-s`, default **300 s**) ahead of the verifier's clock — a
forward-dated badge would otherwise satisfy any age bound indefinitely; (11) unless
signature-only mode is requested, reject a payload recording `failed != 0`,
`exit_status != 0`, `xfailed != 0`, or `errored != 0`.
Schema validation (5) runs **after**
signature verification (4): the verifier authenticates the bytes, then enforces their
structure. Each negative vector in `tests/fixtures/` fixes the stage at which a
malformed badge **MUST** fail.

A verifier that implements §16 applies its post-quantum policy as step (5a): after
(1)–(5) have succeeded and before (6). A verifier that does not implement §16 has no
such step and is conformant to this section.

Steps (1)–(5) are the *signature primitive* (`verify_envelope`, and for rung 2
`verify_countersigned`); they prove who signed and that the shape is valid, nothing
about the run result. Steps (6)–(11) and the §12.2 admission gates are the *pass
gate*. The reference implementation exposes both as **one** function,
`sm_conformance.verify_badge(envelope, …) -> BadgeVerdict`, which the
`sm-verify-badge` CLI wraps; a library consumer **MUST** use it (or re-implement the
whole of §9), not stop at the primitive — a `failed: 99` badge verifies at step (5).

### 9.1 Locked-down invocation
For registry admission of an untrusted runtime, all gates **SHOULD** be on at once —
pin the corpus *and* the count, demand skip identities and bound them, pin the build,
bound freshness, and require a lab counter-signature:

```
sm-verify-badge badge.json \
  --expected-suite-digest sha256:<known> --expected-total-vectors <N> \
  --require-skip-ids --max-skipped <K> --forbid-skip <id> \
  --expected-build <sha> --max-age-days 90 \
  --require-countersigned --require-method lab-rerun --trusted-signer did:key:z<lab>
```

(The future-skew guard needs no flag — it is on by default; `--max-future-skew-s`
only tunes the tolerance.)

A self-signed badge with only `--expected-suite-digest` is **non-repudiation + a
stable reference**, not proof a run happened (§3, §11).

## 10. Verifier output
On success the verifier reports the signer, runtime, versions, counts, and the list
of gates that were applied, exit 0.
On failure it reports the failing stage, exit 1. Malformed input (not found / not
JSON) is exit 2.

## 11. Establishing trust (the ladder)
A self-signed badge is the bottom rung. For untrusted settings, trust is
established by one of: (a) **lab re-run** — a neutral party re-runs the suite and
signs the result; (b) **counter-signed** — the runtime signs, a lab signs the
runtime's envelope, both verifiable; (c) **attested CI** — the badge is produced
in a pipeline whose supply-chain provenance attestation the relying
party trusts. Registry admission **SHOULD** require one of these, not a bare
self-signature.

## 12. The counter-signed envelope (rung 2)

Rung 2 of the trust ladder (§11) — a neutral lab's counter-signature over a runtime's badge — has a normative wire format. A **counter-signed envelope** wraps a badge (§4) in a lab signature:

```json
{
  "payload": {
    "schema_version": 1,
    "badge": { "...": "a §4 badge envelope, verbatim" },
    "method": "lab-rerun"
  },
  "countersigned_by": "did:key:z...",
  "countersigned_at": "<rfc3339-utc>",
  "countersignature": "<base64 Ed25519 over canonical_json(payload)>"
}
```

The lab signs `canonical_json(payload)` (§6) with its own Ed25519 key. Because `method` and the entire inner `badge` sit inside the signed payload, neither can be altered without invalidating the counter-signature. `method` is normative:

- `lab-rerun` — the lab re-ran the conformance suite against the runtime's deployed surface and obtained the inner badge. The strongest attestation.
- `verified` — the lab confirmed the inner badge's signature and counts only, without re-running.

### 12.1 Verification

A verifier given a counter-signed envelope **MUST**:

1. Verify the inner `payload.badge` as a badge per §9 (the runtime's own signature). Reject if it fails.
2. Recover the lab public key from `countersigned_by` (`did:key`, §9.2), reject it as in §9 step (2) if it is a small-order or non-reduced key, and verify `countersignature` over `canonical_json(payload)`. Reject if it fails.
3. Apply the pass gate and freshness/skew checks (§9 steps 10–11) to the **inner** badge payload, and the §12.2 admission gates to the wrapper.

Like the badge's `signed_at`, `countersigned_at` sits outside the signed payload, so it is **forgeable**: a holder can set it to any value without invalidating the countersignature. A relying party **MUST NOT** gate freshness on `countersigned_at` (it **SHOULD** still refuse a `countersigned_at` that lies in the future beyond the §9 skew — an honest lab never emits one, so a future value is an inconsistency, not evidence). Freshness, if required, **MUST** be taken from a **signed** timestamp — the inner badge's `completed_at` (which `verify_countersigned` returns and `--max-age-days` reads). Note that a `method: "verified"` counter-sign (the lab confirmed the inner signature and counts without re-running) carries **no fresh signed timestamp of its own** beyond that inner `completed_at`, so it cannot support a freshness claim newer than the original run; only `lab-rerun` re-stamps a recent run.

Both signatures **MUST** verify. A relying party that trusts the `countersigned_by` lab thereby gains the lab's attestation that the inner badge is genuine — the assurance a self-signed badge cannot provide, and the rung registry admission requires for untrusted runtimes.

The inner badge **MAY** carry post-quantum signatures (§16); the counter-signature covers them like the rest of the inner badge. The counter-signature itself is Ed25519 only (§16.8).



### 12.2 Admission gates

A verifier **SHOULD** let a relying party *require* rung 2: reject a badge that is not counter-signed, whose method is below a required minimum (`lab-rerun` > `verified`), or whose `countersigned_by` is not in a trusted-signer set. The reference verifier exposes `--require-countersigned`, `--require-method`, and `--trusted-signer` for this. This is how SPEC §11's "registry admission SHOULD require a rung" is mechanically enforced.

## 13. Test vectors
`tests/fixtures/` contains one positive and six negative golden vectors, each
self-declaring its `expected_outcome`. They are language-agnostic: a non-Python
verifier passes the same JSON files. They are deterministic — regenerated
byte-identically by `python -m sm_conformance._badge_vector_gen`.

`tests/fixtures/pq/` contains the vectors of §16 (see §16.10). They are stored, not
regenerated: ML-DSA signing is randomized.

## 14. Versioning
SemVer. A breaking change to the envelope/payload shape or signing input bumps the
major and `schema_version`; additive optional fields or extension keys bump minor;
clarifications bump patch. §16 added two extension keys and no field: `schema_version`
stays `1` and the wire version stays `sm-conformance/0.1`.

## 15. References
RFC 8032 (Ed25519), RFC 8785 (JCS), RFC 4648 (base64), FIPS 180-4 (SHA-256),
FIPS 204 (ML-DSA), W3C did:key method.

## 16. Post-quantum signatures (optional extension)

**Status:** Working Draft. **Applies to:** badges with `schema_version` `1`; neither it
nor the wire version changes. **Extension members:**
`extensions["stellarminds.ai.hybrid_signatures"]` and
`extensions["stellarminds.ai.hybrid_signer"]`.

This section adds requirements only for implementations that choose to support it. It
changes no requirement of §1–§15.

### 16.1 Purpose and compatibility
A badge is a long-lived record: other repositories store it and verify it years after
it was signed. An attacker with a large enough quantum computer could forge Ed25519
signatures. This extension lets a runtime add a post-quantum signature, ML-DSA
(FIPS 204), next to the Ed25519 signature, and lets a verifier say what it requires of
that signature.

- The Ed25519 signature is not removed, replaced or changed. `signed_by` stays an
  Ed25519 `did:key`.
- A badge that verifies without this extension keeps verifying.
- Hashing is out of scope: SHA-256 is used exactly as in §8.

A badge that carries the extension (a **hybrid badge**) is an ordinary badge. The two
members are keys of `payload.extensions` in the namespaced form §5.2 requires; no member
is added to the payload or to the envelope, so both schemas accept it unchanged; and
`signature` is computed exactly as in §7. A verifier that does not implement this
section sees two more unrecognised extension keys, which by §5.2 it **MUST** preserve
and **MUST NOT** fail on, and verifies the badge on its Ed25519 signature as before.
Every published release of the reference verifier before this section existed (0.3.1,
0.3.2 and 0.4.0) does exactly that (§16.10). Issuers therefore need not wait for verifiers to upgrade.

`payload.extensions` is the only place that has this property. The payload, the
envelope and the counter-signed envelope (§12) are closed objects: a new member
anywhere else is rejected by every existing verifier (§4.2).

### 16.2 The extension members

```json
"extensions": {
  "stellarminds.ai.hybrid_signer": "did:key:z6Mk...",
  "stellarminds.ai.hybrid_signatures": {
    "v": 1,
    "signatures": [
      {"alg": "ml-dsa-65", "kid": "sha256:<64 lowercase hex>", "sig": "<base64>", "pub": "<multibase>"}
    ]
  }
}
```

`stellarminds.ai.hybrid_signer` (string) is the Ed25519 `did:key` that signs the badge.
In a hybrid badge it **MUST** be present and **MUST** equal the envelope's `signed_by`.
It exists because `signed_by` is outside the signed payload (§4): without it the
post-quantum signature would cover the run result but not whose badge it is, and a
payload copied into an envelope signed by another key would carry the original
runtime's post-quantum signature with it. Without the container the member has no
meaning, and a verifier does not interpret it.

`stellarminds.ai.hybrid_signatures` is the **container**:

| Member | Type | Requirement |
|---|---|---|
| `v` | integer | **MUST** be `1`. |
| `signatures` | array | **MUST** be a non-empty array of entries. Two entries **MUST NOT** name the same key. |
| `alg` | string | **REQUIRED.** One of `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87` (the parameter sets of FIPS 204). `ml-dsa-65` is the default and **RECOMMENDED**. Any other value, `ed25519` included, is an unknown `alg`. |
| `kid` | string | **REQUIRED.** `sha256:` followed by the lowercase hex SHA-256 of the raw public key bytes. |
| `sig` | string | **REQUIRED.** Standard base64 with padding (RFC 4648 §4) of the raw ML-DSA signature. |
| `pub` | string | **OPTIONAL.** The public key: multibase (base58btc, leading `z`) of `varint(multicodec) ‖ raw public key`, with multicodec `0x1210` for `ml-dsa-44`, `0x1211` for `ml-dsa-65` and `0x1212` for `ml-dsa-87`. When it is absent the verifier needs the key from elsewhere (§16.4). When it is present it is a convenience, not a credential: a key that only `pub` vouches for does not satisfy `pq-required`. |

A verifier **MUST** ignore container and entry members it does not know; they are still
covered by both signatures. A JSON `null`, or any other value that is not a well-formed
container, is a malformed container. A container is bounded (§16.9). All values are
ASCII strings and one integer, so the container is inside the signed value space of §6.
The other members of `extensions` are unaffected.

An ML-DSA-65 signature is 3,309 bytes and its public key 1,952 bytes. As compact JSON
a hybrid badge with one ML-DSA-65 entry is about 7.9 kB with `pub` and about 5.2 kB
without it, where the same badge without the extension is about 0.6 kB.

### 16.3 Signing
Signing is nested. The post-quantum signature is made first, and the Ed25519 signature
is made over the result.

1. Build the payload with both extension members present, every container entry holding
   `alg`, `kid` (and `pub`) but no `sig`.
2. Let `C` be `canonical_json(payload)` of that payload — the canonical encoding of §6,
   the same bytes the Ed25519 signature would cover. The post-quantum signing input is
   the 20 ASCII bytes `sm-signing/hybrid/v1`, then one `0x00` byte, then `C`.
3. Each entry's key signs that input with ML-DSA (FIPS 204, empty context string). The
   result fills the entry's `sig`. The order of the entries is part of `C`.
4. Compute `signature` exactly as in §7. Its input now includes the whole container,
   `sig` values included.

Removing or altering a post-quantum signature therefore breaks the Ed25519 signature,
and each post-quantum signature covers the run result, the signer's `did:key` and the
identifier and (if present) the bytes of every key in the container. An ML-DSA key used
here **MUST NOT** also sign raw bytes chosen by another party.

### 16.4 Verification
Steps (1)–(5) of §9 come first and **MUST** succeed under every policy. Nothing in the
container is examined, and nothing may be recorded about its keys, for a badge that
fails them. Then, as step (5a), for a badge that carries the container:

1. **Signer.** `extensions["stellarminds.ai.hybrid_signer"]` **MUST** be a string equal
   to `signed_by`. Otherwise the badge is rejected (`signer-mismatch`) before any key is
   used.
2. **Each entry.** Rebuild `C` from the received payload with `sig` removed from every
   entry, and verify the entry's `sig` over the signing input of §16.3 with the entry's
   key. The SHA-256 of that key **MUST** equal `kid`.

**Where the key comes from**, for each entry, in this order:

1. **The verifier's key resolver**: a lookup by `(issuer, alg, kid)`, where `issuer` is
   the `signed_by` of the badge being verified, into the keys the verifier trusts **for
   that signer**. A key is trusted only for the signer it was registered for: a key held
   for one signer **MUST NOT** verify a badge of another. Such a key is never verified
   for the other signer under any policy. Whether the badge is also *rejected* under
   `auto` depends on what the resolver says. A resolver that reports that it knows the
   key but holds it for another signer (in the reference implementation, by raising
   `PQKeyIssuerError`, as `pq_issuer_key_resolver` does) makes the entry fail
   (`key-issuer-mismatch`) under `auto` and `pq-required`. A resolver that only answers
   "no key for this signer" leaves the entry `not-checked` / `key-untrusted`: the badge is
   rejected under `pq-required` and accepted on its Ed25519 signature under `auto`, like
   any badge whose post-quantum signature cannot be trusted (§16.9). When a verifier has
   a resolver it **MUST** consult it for every entry, with or without `pub`. A key it
   returns is the key that is used; if the entry also carries a `pub` that decodes to a
   different key, the entry fails (`key-conflict`). An in-badge `pub` **MUST NOT**
   override the resolver.
2. Otherwise **the entry's own `pub`**; or, if the entry has none and names the key
   pinned for the signer (§16.7), the key recorded in that pin.

**An unknown key is not an inline key.** When the verifier has a resolver and it returns
nothing for the signer's `kid`, an entry that verifies under its own `pub` is reported
`not-checked` / `key-untrusted` under `auto` as under `pq-required`: the verifier was
asked and does not know the key. Only a verifier that opted in to in-badge keys
(`pq_trust_inline_pub`) counts it, and only for a signer it has no record of (below).

**An in-badge key never overrides an enrolled signer.** Trust on first use
(`pq_trust_inline_pub`) applies only to a signer for which the verifier's resolver holds
no key and its binding store holds no pin. For a signer the resolver holds keys for, an
entry whose key comes only from its own `pub` is treated exactly as without the switch:
`not-checked` / `key-untrusted`, so the badge is rejected under `pq-required`, accepted
on its Ed25519 signature under `auto`, and never pinned (§16.7). For a pinned signer,
any key but the pinned one is a `binding-mismatch` (§16.7). Otherwise the switch would
let whoever can forge the Ed25519 signature replace the very key the verifier holds for
that signer. A resolver therefore has to say when it holds keys for a signer but not the
one asked for; in the reference implementation it raises `PQKeyNotEnrolledError`, as
`pq_issuer_key_resolver` does. A resolver that answers only "no key" cannot be told
from one that has never heard of the signer, so a verifier **MUST** refuse
`pq_trust_inline_pub` together with a resolver that is not declared to keep this rule
(an *issuer-aware* resolver), as a caller error, before it examines the badge. In the
reference implementation such a resolver carries the attribute
`__sm_pq_issuer_aware__ = True`, which `pq_issuer_key_resolver` sets; any other resolver
combined with `pq_trust_inline_pub=True` raises `ValueError`. Trust on first use without
a resolver is unchanged: every signer is then one the verifier has no record of, and a
pin still guards every later badge.

The marker is a promise about behaviour, kept as a plain attribute. `functools.partial`,
a lambda and a bound method that wrap a marked resolver do not carry it, so the opt-in
together with one of them raises `ValueError`. `functools.wraps` (`update_wrapper`) and
`functools.lru_cache` copy it, so such a wrapper must keep the rule: it must never
swallow `PQKeyNotEnrolledError` and never return `None` for a signer whose keys it
holds. For a `kid` that is none of an enrolled signer's keys, `pq_issuer_key_resolver`
raises `PQKeyNotEnrolledError`: the signature is `not-checked` / `key-untrusted` under
`auto`, the badge is rejected under `pq-required`, and nothing is pinned.

The verifier reports the source of the key (§16.6): `resolver`; `pinned`, when it is the
key pinned for the signer; or `inline`, when only the badge's own `pub` vouches for it.

A **policy** is chosen by the verifier, never by the badge. An unknown policy name is an
error, not a default.

- `classical` — the container is ignored, and so are the resolver and the binding
  store. This is the behaviour of a verifier without this section.
- `auto` (default) — if a container is present and an entry can be checked (an ML-DSA
  implementation is available **and** a key is available), it **MUST** verify. A wrong
  signature, a `kid` that does not match the key, a malformed container, an unknown
  `alg` or a signer mismatch rejects the badge. If an entry cannot be checked, the badge
  is accepted on its Ed25519 signature and the result **MUST** say the post-quantum
  signature was not verified. A key that comes from `pub` alone counts here, for a
  verifier without a resolver, and is reported as `inline`. For a signer that has a
  pinned key, `auto` is as strict as `pq-required` (§16.7).
- `pq-required` — a container **MUST** be present, no entry may fail, and at least one
  entry **MUST** verify **under a key the verifier trusts**: one its resolver returned,
  or the one pinned for the signer. Everything else rejects: a missing container, a
  missing ML-DSA implementation and a missing key all reject. Fail closed.

**The trust rule of `pq-required`.** A signature that verifies only under the badge's
own `pub` does **not** satisfy `pq-required`: its entry is reported `not-checked` /
`key-untrusted`, and unless another entry verifies under a trusted key the badge is
rejected. `pq-required` exists to resist an attacker who can forge the Ed25519
signature, and that attacker can replace the container and put a key of their own in
`pub`. A wrong signature under an in-badge key still fails the badge, so `pq-required`
is never more lenient than `auto`. Without a resolver and without a pin, `pq-required`
rejects every badge. A verifier **MAY** opt in to counting in-badge keys
(`pq_trust_inline_pub`) for signers it has no record of; that is trust on first use — it
establishes that the holder of *some* ML-DSA key signed the badge, not that the key is
the signer's — and the result still reports the key as `inline`.

An entry that names an algorithm outside the set of §16.2 rejects the badge under `auto`
and `pq-required`, even next to an entry that verifies.

### 16.5 A verifier that knows the policies but cannot check
The reference implementation delegates the checks of §16.4 to an optional dependency
(§16.11). When it is not installed, the container is **not examined at all**:

- `auto` — the badge is accepted on its Ed25519 signature and reported `not-checked` /
  `backend-unavailable`. It **MUST NOT** be reported as verified.
- `pq-required` — the badge is rejected.
- If the signer has a pinned key (§16.7), the badge is rejected under `auto` as well: a
  missing dependency must not silently undo a pin.

When the dependency is installed but ML-DSA itself is unusable, the checks that need no
cryptography (container shape and limits, the signer member, `alg`, `kid` against the
key) are still made and still reject; a signature that is wrong but well formed cannot
then be told from a right one, so `auto` reports `not-checked` / `backend-unavailable`
and `pq-required` rejects.

### 16.6 Reporting
A verifier **MUST** report the two signatures separately, and **MUST NOT** report or
treat `not-checked` as `verified`:

| Field | Meaning |
|---|---|
| `classical_ok` | the Ed25519 signature (and, for §12, the counter-signature) verified |
| `pq_present` | the payload carries the container |
| `pq_status` | `verified`, `failed` or `not-checked` |
| `pq_reason` | why `pq_status` is what it is (below) |
| `pq_key_source` | `resolver`, `pinned`, `inline`, or none |
| `pq_pin_required` | the signer had a pinned key, so a verified signature from it was required |

A rejection by this section is reported at stage `pq_signature`, distinct from an
Ed25519 or schema failure. `pq_signature` is named among the gates that passed (§10)
only when `pq_status` is `verified` **and** `pq_key_source` is `resolver` or `pinned`. A
signature that verified only under the badge's own `pub` (`pq_key_source` `inline`) is
reported as `pq_status` `verified`, because the signature is mathematically valid, but it
is not a gate that passed and **MUST NOT** be reported as a verified post-quantum
signature on its own: whoever can forge the Ed25519 signature can produce one. In the
reference implementation `pq_verified` is `True` only in the same case as the gate,
`False` when `pq_status` is `failed`, and `None` otherwise.

| Reason | Status | Meaning |
|---|---|---|
| `verified` | verified | a post-quantum signature verified |
| `policy-classical` | not-checked | policy `classical` ignored the container |
| `no-container` | not-checked | the payload carries no container |
| `key-unavailable` | not-checked | no key: none resolved, no `pub`, none recorded in a pin |
| `key-untrusted` | not-checked | the signature verifies, but only under the badge's own `pub`, and the policy needs a trusted key or the resolver holds no key for the signer's `kid` |
| `backend-unavailable` | not-checked | the checks could not be made (§16.5) |
| `signer-mismatch` | failed | the signed payload does not name `signed_by` as its signer |
| `malformed-container` | failed | not a well-formed container, or outside the limits of §16.9 |
| `unknown-alg` | failed | an entry names an algorithm outside the set of §16.2 |
| `kid-mismatch` | failed | `kid` is not the SHA-256 of the key supplied for it |
| `key-conflict` | failed | the entry's `pub` is not the key the resolver returned for its `kid` |
| `key-issuer-mismatch` | failed | the resolver holds the entry's key, but for another signer than `signed_by` |
| `bad-signature` | failed | the signature does not verify over the signing input |
| `binding-mismatch` | failed | the verified key is not the one pinned for the signer |
| `invalid-subject` | failed | a binding store or a key resolver was supplied and `signed_by` is not the canonical spelling of an Ed25519 `did:key` |
| `resolver-error` | failed | the key resolver raised, or returned something other than key bytes or nothing |
| `canonicalizer-error` | failed | the canonical bytes could not be produced |

### 16.7 Key binding
`signed_by` stays the name of the signer. An ML-DSA key is tied to it in two ways.

**By the badge.** The Ed25519 signature covers `kid` (and `pub`), and the post-quantum
signature covers the signer's `did:key` (§16.2, §16.3).

**By a binding store.** A verifier **MAY** keep, per `signed_by`, one pinned ML-DSA key
and when it first saw it. The subject of a pin is the `did:key` whose key verified the
Ed25519 signature — for a counter-signed envelope, the inner badge's `signed_by`. When
the store holds a pin for the signer, the pin is a commitment under `auto` as well as
`pq-required`: a signature from the pinned key **MUST** verify. A badge with no
container, a badge whose container was removed and a badge whose entry cannot be
checked are all rejected, and a badge whose only verified signatures are from other keys
is rejected (`binding-mismatch`) whatever vouches for those keys. The pinned key is a
trusted key (§16.4). A store with no pin for the signer changes nothing; `classical`
does not consult the store.

**Verification does not pin.** A verifier reads the store; it **MUST NOT** write to it
unless explicitly asked (`pq_pin_new`). When asked, it pins only for a signer that has
no pin, only when **every** entry verified, and then the key of the strongest suite
present.

**Pin last.** A pin is written only after **every** check of the verification has
accepted the badge: both signatures, step (5a) and, for `verify_badge`, every gate of §9
and §12.2. A badge rejected at any stage leaves the store as it was. If another
verification pinned a different key for the signer in the meantime, the badge is
rejected (`binding-mismatch`).

**Never pin an in-badge key.** A pin is written only for a key the verifier vouches for:
one its resolver returned, or one already pinned. A key that only the badge's own `pub`
vouches for is pinned only when the verifier also opted in to in-badge keys
(`pq_trust_inline_pub`) and has no record of the signer (§16.4): no key in its resolver,
no pin. That is trust on first use. Otherwise whoever can forge the
Ed25519 signature could pin an ML-DSA key of their own and lock the real signer out.
The badge is still accepted or rejected as without `pq_pin_new`; its report says that no
pin was written.

**Limitation.** Once Ed25519 is breakable, a binding is only as good as the record of it
made **before** that point. An attacker who can forge Ed25519 signatures can produce a
well-formed hybrid badge for any `signed_by` with an ML-DSA key of their own, and
nothing in the badge distinguishes it from a genuine one. What distinguishes them is a
record that predates the break: a key in the verifier's resolver, or a pin in its store.
Bindings **SHOULD** therefore be pinned or recorded early. The first pin of a signer the
verifier has no record of is trust on first use, which is why it is an explicit act.
Timestamps inside the badge are the signer's claim and **MUST NOT** serve as that
record.

### 16.8 Counter-signed envelopes
The policy of §16.4 governs the **inner** badge of a counter-signed envelope (§12), after
both Ed25519 signatures and both schemas have verified. The report describes the inner
badge.

The counter-signature itself is **Ed25519 only** in this version. The counter-signed
payload is a closed object with no extension point (§12, §4.2): a container placed there
would be rejected by every existing verifier. `pq-required` therefore establishes a
post-quantum signature by the *runtime*, not by the lab: against an attacker who can
forge Ed25519 signatures, the rung-2 gates of §12.2 (`method`, trusted signer) rest on a
forgeable signature. Giving the counter-signature a post-quantum signature needs a
change to the counter-signed envelope that existing verifiers do not tolerate; for that
change, unlike this one, verifiers would have to upgrade before labs issue.

### 16.9 Limits and security considerations
**Limits.** Everything in a container is controlled by whoever sends the badge, so a
verifier **MUST** bound it before decoding anything; a value over its limit makes the
container malformed without being decoded. At most 8 entries; `pub` at most 4,096
characters; `sig` at most 8,192; `kid` exactly 71; objects and arrays nested at most 32
levels (the container being level 1) and at most 1,024 of them in total, which applies
to members a verifier does not know and must still carry into `C`. A signer **MUST NOT**
produce a container outside these limits.

**Hostile input.** For anything the sender controls — any shape, type, size or depth of
container or entry — verification **MUST** end in a rejection at stage `pq_signature`,
never in an unhandled failure of the verifier. The same holds for a key resolver that
fails (`resolver-error`): a lookup that failed is not a lookup that found nothing. A
binding store that is unavailable is not a property of the badge; that failure
propagates to the caller.

**What `auto` does and does not give.** Under `auto`, an attacker who can forge the
Ed25519 signature can remove both extension members and re-sign, producing a badge that
is accepted with `pq_present` false; or replace the container with one for a key of
their own, producing a badge that is accepted with `pq_status` `verified` and
`pq_key_source` `inline` (or, when the verifier's resolver does not know that key,
`not-checked` / `key-untrusted`); neither is a `pq_signature` gate (§16.6). `auto` is the migration policy: for a signer without a pin it
never rejects a badge that is valid without this section, and it rejects every badge
whose post-quantum signature is present, checkable and wrong. Only `pq-required`, or a
pin, resists a forged Ed25519 signature, and only because it accepts nothing but a key
the verifier already trusts.

**Downgrade by the verifier.** A relying party that needs the post-quantum signature
**MUST** select `pq-required` (or pin the signer) and **MUST** read `pq_status`: an
accepted badge under `auto` is not evidence that anything post-quantum was checked.

**What the extension does not change.** A hybrid badge is still a claim by a key holder
(§3). A post-quantum signature makes that claim harder to forge later; it does not make
the claim true. The gates of §9 and the trust ladder of §11 apply unchanged.

### 16.10 Test vectors
`tests/fixtures/pq/` holds thirteen hybrid vectors. Every one has a valid Ed25519
signature and a passing-run payload, so a verifier that does not implement this section
accepts all of them (`expected_outcome`). `expected_pq` states, per policy, the verdict
and report of a §16 verifier that has no key of its own; `pq_variants` restate it for a
verifier whose resolver holds `pq_public_keys`, whose store holds `pq_pinned_keys`, or
that set `pq_trust_inline_pub`. `pq_signing_input_sha256` is the SHA-256 of the signing
input of §16.3. They cover: a hybrid badge with and without `pub`; a tampered ML-DSA
signature; a `kid` that does not match; an unknown `alg`; a malformed container; a
removed container; a payload re-enveloped under another signer; an attacker's key in
`pub`; a `pub` that conflicts with the trusted key; a counter-signed hybrid badge; a
badge with two suites; and a badge of one signer signed with the ML-DSA key of another. The vectors are stored, not regenerated: ML-DSA signing is
randomized. `tests/compat/released_verifier.py` runs them through a released verifier.

### 16.11 Reference implementation
`pip install 'sm-conformance[pq]'` installs the optional dependency, `sm-signing`, which
implements the container, the signing input and the policies; this package imports it
only when a container has to be made or checked.

- Issue: `build_badge(..., pq_signer=, include_pq_pub=True)` and
  `sign_envelope(..., pq_signer=, include_pq_pub=True)`. Without `pq_signer` the output
  is byte-identical to earlier releases.
- Verify: `verify_badge`, `verify_envelope`, `verify_signatures`, `verify_countersigned`
  and `verify_countersigned_signatures` take `pq_policy` (`"auto"`), `pq_key_resolver`,
  `pq_binding_store`, `pq_trust_inline_pub` (`False`) and `pq_pin_new` (`False`).
  `BadgeVerdict` and `SignatureReport` carry the fields of §16.6; a rejection raises
  `PQVerificationError`, a `VerificationError` whose `stage` is `pq_signature`.
  `pq_key_resolver` is called as `(issuer, alg, kid)`; `pq_issuer_key_resolver` builds
  one from a map of signers to their keys. It raises `PQKeyIssuerError` for a key held
  for another signer, and `PQKeyNotEnrolledError` for a signer it holds keys for when the
  key asked for is none of them; a resolver written by hand should do the same (§16.4).
  `pq_trust_inline_pub=True` together with a resolver needs an issuer-aware one: built
  by `pq_issuer_key_resolver`, or marked with `__sm_pq_issuer_aware__ = True`
  (`PQ_ISSUER_AWARE_MARKER`); otherwise `ValueError` is raised (§16.4).
- CLI: `--pq-policy`, `--pq-trusted-key-file` (a JSON object mapping each signer's
  `did:key` to its multibase ML-DSA keys), `--pq-pinned-key-file` (read only; the CLI
  never pins) and `--pq-trust-inline-pub` (only for signers neither file lists). Every
  run prints the post-quantum status; a
  signature that is present and not checked, or verified only under the badge's own key,
  is never reported with a bare `OK`.
