# Changelog

## v0.6.0 — Neutral badge path, phase 1: both paths written and read

### Changed

- **The badge's on-disk path has a new name, `.sm/conformance.json`** (SPEC §3.2). It
  was `.nanda/conformance.json`. Through 0.6.x a runtime writes the badge at both
  paths, with identical bytes; from 0.7.0 shipping only the new path is the default. The
  badge's bytes, its wire version `sm-conformance/0.1` and its signature do not
  change; only where the file lives does.

### Added

- `sm_conformance.lookup_badge(root)` and `find_badge(root)`, the constants
  `BADGE_PATH`, `LEGACY_BADGE_PATHS` and `BADGE_LOOKUP_ORDER`, and the types
  `BadgeLookup` and `BadgeLocationError` (module `sm_conformance.location`). They look
  for `.sm/conformance.json` first and then for the old `.nanda/conformance.json`; the
  new path wins when both exist, and `lookup_badge` reports whether the other file has
  different bytes. A link at either path that resolves outside the root is refused
  (`BadgeLocationError`); a link that stays inside the root is followed. A link
  loop or any other error while looking is refused the same way, and so is a file
  larger than `MAX_BADGE_FILE_BYTES` (4 MiB) at either path. The badge is read once:
  the candidate is resolved and checked, the checked file is opened, the path is
  resolved again and must still name the opened file, and the bytes are returned in
  `BadgeLookup.data`. `BadgeLookup.path` (and `find_badge`) is that resolved real file,
  inside the root; `BadgeLookup.candidate` is the path as found. The CLI verifies exactly those bytes and never reopens the path,
  so a link swapped after the check cannot change what is verified.
- `sm-verify-badge` (and `python -m sm_conformance`) accepts a runtime's root
  directory as well as a badge file. It reads the badge through `lookup_badge`, says
  on stderr which file it read, and warns when the other path holds different bytes.
  A link out of the directory, a link loop, a file over 4 MiB, or a directory with no
  badge at either path exits 2, with a message and no traceback.
- Tests: `tests/test_badge_location.py`.

No code in this repository writes a badge file to a runtime's root (the vector
generators write test fixtures only), so there is no writer to change.

### Deprecated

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

The stored vectors are byte-identical.

## v0.5.2 — Weak Ed25519 keys and unnamed skips

### Fixed

- **Ed25519 keys of small order, and non-reduced keys, are refused** (SPEC §9 step 2,
  §12.1). `signed_by` and `countersigned_by` are now checked before any signature: the
  14 encodings of a point of order 1, 2, 4 or 8, and any key whose y-coordinate is not
  below 2^255 − 19, are rejected (`invalid signed_by` / `invalid countersigned_by`).
  Under such a key one signature made without any secret verified every payload, so a
  badge or counter-signature could be produced for that `did:key` by anyone. New
  public helper `ed25519_key_problem(public_key)`, exported from `sm_conformance`.
- **`require_skip_ids` (`--require-skip-ids`) now needs one ID per skip** (SPEC §9
  step 8). A badge with `skipped=3` and one ID in `skipped_vectors` used to pass the
  gate, and `forbid_skip` could not see the two unnamed skips. The number of IDs must
  now equal `skipped`. Only this opt-in gate changes; badges are not affected
  otherwise.
- Tests: `tests/test_deep_verify.py` (RFC 8032 §7.1 vectors, the small-order and
  non-reduced keys, RFC 8785 string and ordering outputs, the SPEC §8 digest, skip
  identities, and the age and skew bounds to the microsecond). One existing test used
  `0xff * 32` as "another signer"; that is a non-reduced key, now refused earlier, so it
  uses a real key instead.

The stored vectors are byte-identical.

## v0.5.1 — Trust on first use needs an issuer-aware resolver

### Changed

- **`pq_trust_inline_pub=True` together with a `pq_key_resolver` now needs an
  issuer-aware resolver** (SPEC §16.4). This tightens an opt-in path. A resolver that
  returns `None` for an unknown `kid` of a signer whose keys it holds cannot be told
  apart from one that has never heard of the signer, so with trust on first use the
  badge's own `pub` could stand in for the enrolled key: accepted under `pq-required`
  and, with `pq_pin_new`, pinned. Such a combination now raises `ValueError` at call
  time in `verify_badge`, `verify_envelope`, `verify_signatures`,
  `verify_countersigned`, `verify_countersigned_signatures` and `sm_conformance.pq.check`,
  unless the resolver carries `__sm_pq_issuer_aware__ = True`. The check runs with or
  without the `pq` extra.
- `pq_issuer_key_resolver` now marks the resolver it returns (new constant
  `PQ_ISSUER_AWARE_MARKER`, with `PQ_ISSUER_AWARE_ATTR` kept as an alias), so it, and
  the CLI's `--pq-trusted-key-file`, work as before. `is_issuer_aware(resolver)` tells
  whether a resolver carries the marker; all three are exported from `sm_conformance`.
- README and SPEC: `functools.partial`, lambdas and bound methods drop the marker (the
  call then raises); `functools.wraps` and `lru_cache` copy it, so such a wrapper must
  keep the contract. They also state what the helper does for an unknown `kid` of an
  enrolled signer (`not-checked` under `auto`, rejected under `pq-required`).
- Unchanged: `pq_trust_inline_pub=True` without a resolver (trust on first use; a pin
  still guards every later badge), and every verdict with `pq_trust_inline_pub=False`.

The stored vectors are byte-identical, and no vector configuration changes: the
configurations that set `pq_trust_inline_pub` have no trusted keys, so no resolver.

## v0.5.0 — Optional post-quantum (ML-DSA) signatures on badges

A badge is a long-lived signed record. It can now carry an ML-DSA (FIPS 204) signature
next to its Ed25519 signature, and a verifier can say what it requires of it. Additive:
`schema_version` stays 1, the schemas are byte-identical, the Ed25519-only vectors are
byte-identical, and a badge built without the new argument is byte-for-byte what 0.4.0
built. Normative text: SPEC §16.

- **Wire.** Two keys of `payload.extensions`, the badge's existing extension point:
  `stellarminds.ai.hybrid_signatures`, the container `{"v": 1, "signatures": [{"alg",
  "kid", "sig", "pub"?}]}`, and `stellarminds.ai.hybrid_signer`, the signing `did:key`
  repeated inside the signed payload (`signed_by` is outside it, and the ML-DSA signature
  must say whose badge it signs). ML-DSA signs first, over `sm-signing/hybrid/v1` ‖ `0x00`
  ‖ the canonical payload without any `sig`; Ed25519 then signs the payload as always.
- **Existing verifiers are unaffected.** They see two more extension keys, which SPEC
  §5.2 already tells them to preserve and not fail on. Checked against the real wheels:
  0.3.1, 0.3.2 and 0.4.0 accept all thirteen stored hybrid vectors
  (`tests/compat/released_verifier.py`). Issuers do not need to wait for verifiers.
- **Issue.** `build_badge(..., pq_signer=, include_pq_pub=True)` and
  `sign_envelope(..., pq_signer=, include_pq_pub=True)`.
- **Verify.** `verify_badge`, `verify_envelope`, `verify_countersigned` and the new
  `verify_signatures` / `verify_countersigned_signatures` take `pq_policy` (`"classical"`,
  `"auto"` — the default —, `"pq-required"`), `pq_key_resolver`, `pq_binding_store`,
  `pq_trust_inline_pub` and `pq_pin_new`. `auto`: a post-quantum signature that can be
  checked must verify; one that cannot leaves the badge accepted on Ed25519 and reported
  `not-checked`. `pq-required`: one must verify under a key the verifier trusts (its
  resolver, or the pin for the signer) — a key that only the badge's own `pub` vouches
  for does not count; missing container, key or extra all reject. The resolver is called
  as `(issuer, alg, kid)` and trusts a key for one signer only: a key held for another
  signer is never verified for this one. The new `pq_issuer_key_resolver` builds such a
  resolver from a map of signers to keys; it raises the new `PQKeyIssuerError` for a key
  held for another signer, which rejects the badge under `auto` too
  (`key-issuer-mismatch`). A resolver that returns `None` instead gets `not-checked` /
  `key-untrusted` under `auto` and a rejection under `pq-required`. The resolver is always consulted
  and wins over `pub`; when it returns nothing the badge's own `pub` is not used instead
  (`key-untrusted`). Verification never pins unless `pq_pin_new=True`, then only after
  every check has accepted the badge, and only a key the verifier vouches for (an
  in-badge key needs `pq_trust_inline_pub=True` as well). `pq_trust_inline_pub` is trust
  on first use, and applies only to a signer the verifier has no record of: for a signer
  its resolver holds keys for (the resolver raises the new `PQKeyNotEnrolledError`, as
  `pq_issuer_key_resolver` does) or one with a pin, a different in-badge key is never
  trusted, never satisfies `pq-required` and is never pinned. A pin makes `auto` as strict
  as `pq-required` for that signer; container sizes, counts and depth are bounded.
- **Reporting.** `BadgeVerdict` (and the new `SignatureReport`) gain `classical_ok`,
  `pq_present`, `pq_status`, `pq_reason`, `pq_detail`, `pq_key_source`,
  `pq_pin_required` and `pq_verified`. `pq_verified` is `True`, and `"pq_signature"` is
  in `gates`, only when a post-quantum signature verified under a key the verifier vouches
  for (resolver or pin); one that verified only under the badge's own `pub` is reported
  as `pq_status == "verified"`, `pq_key_source == "inline"`, and is neither. A
  post-quantum rejection raises the new
  `PQVerificationError` (a `VerificationError`, `stage == "pq_signature"`); from
  `verify_countersigned` it is a `CountersignPQError`, which is also a `CountersignError`.
- **CLI.** `--pq-policy`, `--pq-trusted-key-file` (signer `did:key` to its keys),
  `--pq-pinned-key-file` (read only), `--pq-trust-inline-pub`. Every run prints the
  post-quantum status, and a signature that was present but not checked is never
  reported with a bare `OK`. Output for a badge without a container is unchanged
  except for that status line. A badge file that cannot be read as JSON (a directory,
  not UTF-8, nested too deeply, larger than 4 MiB) now exits 2 with a `FAIL:` line
  instead of a traceback.
- **Optional dependency.** New extra `pq = ["sm-signing[pq]>=0.3.1"]`; core dependencies
  are unchanged. Without it the package imports and behaves as before: a container is
  `not-checked` / `backend-unavailable` under `auto` and rejected under `pq-required`,
  and issuing a hybrid badge raises `PQUnavailableError`.
- **Counter-signature.** The policy governs the inner badge. The lab's counter-signature
  stays Ed25519 only: the counter-signed payload has no extension point and existing
  verifiers reject any new member there (SPEC §16.8).
- **Vectors.** `tests/fixtures/pq/` — thirteen stored hybrid vectors (ML-DSA signing is
  randomized) with per-policy expectations; generator `sm_conformance._pq_badge_vector_gen`.
- **Hardening.** A payload nested deeper than the interpreter can walk is now a
  `VerificationError` on the verify path; it used to escape as `RecursionError`.

Docs: SPEC §16 (new) and pointers in §2, §5.2, §7, §9, §12.1, §13, §14, §15; README;
THREATMODEL (TCB, T11, checklist step 5); WHITEPAPER §2, §9. CI installs the `pq` extra
and fails, instead of skipping, if it is missing; a second job runs the suite without it,
and a third runs the stored hybrid vectors through each published release.

## v0.4.0 — Audit 2026-11: future-timestamp guard, library pass gate, errored exit status, canonicalization errors

Four confirmed audit findings, each a promise the docs made that the code did not keep.

- **Future-skew guard (THREATMODEL T5).** T5 said forward-dated badges were defended by a
  "clock-skew guard (reject future timestamps)"; none existed — a badge with `completed_at`
  400 days in the future passed `--max-age-days 30` (and would have for 430 days). The
  verifier now rejects `completed_at` (signed), `signed_at` and `countersigned_at` more than
  `max_future_skew_s` (default **300 s**) ahead of its clock, **on by default**. CLI:
  `--max-future-skew-s SECONDS`; library: `max_future_skew_s=` (`None` disables).
- **Library-level pass gate: `verify_badge()`.** Every SPEC §9 gate lived only in the CLI;
  `verify_envelope()` returned the payload of a `failed=3` badge and a library caller had to
  re-derive the gates by hand (T2's "silent footgun", left in place). New
  `sm_conformance.verify.verify_badge(envelope, *, allow_failures=False, expected_suite_digest=None,
  expected_total_vectors=None, require_total_vectors=False, max_skipped=None, forbid_skip=None,
  require_skip_ids=False, expected_build=None, expected_code_digest=None, max_age_days=None,
  max_future_skew_s=300, require_countersigned=False, require_method=None, trusted_signers=None,
  now=None) -> BadgeVerdict` is the one implementation; the CLI calls it. `BadgeVerdict.gates`
  records which checks actually ran. `verify_envelope` / `verify_countersigned` remain the
  signature+schema primitives and are now documented as **not a pass gate**.
- **`build_badge` exit status.** `exit_status` derived from `failed` alone, so `errored=2`
  (or `xfailed=2`) produced a badge claiming exit 0 — contradicting the verifier's own gate.
  New `derive_exit_status(failed=, errored=, xfailed=)`: 0 iff all three are 0.
- **Big integers.** Ints with |n| > 2^53−1 escaped `_reject_uncanonicalizable` and surfaced
  as a raw `ValueError` traceback from the canonicalization library. They are now rejected as `CanonicalizationError`
  (→ `VerificationError` on the verify path) with a clear message, and any residual JCS
  refusal is wrapped the same way. New cross-language vectors: `max-safe-integer-boundary`
  (valid), `integer-above-2^53` / `integer-below-negative-2^53` (invalid).

**Breaking (module path only):** the CLI module moved from `sm_conformance.verify_badge` to
`sm_conformance.cli` — a submodule named `verify_badge` shadows the `verify_badge` function
the moment it is imported. The `sm-verify-badge` console script is unchanged; `python -m
sm_conformance badge.json` is new. Badge wire format and `schema_version` are unchanged; every
0.1.0 badge still verifies.

Docs: SPEC §5.2 (exit_status), §6 (integer bound), §9 (future-skew step, `verify_badge`),
§12.1; THREATMODEL T2/T5 and checklist now name checks that exist in code; README test
count corrected (said 74, suite has 142). Package root now also exports `build_badge`,
`derive_exit_status`, `CanonicalizationError`, `compute_code_digest`, `BadgeVerdict`,
`DEFAULT_MAX_FUTURE_SKEW_S`, `MAX_SAFE_INTEGER`, `RUN_BUILD_KEY`, `SUITE_CODE_DIGEST_KEY`.

## v0.3.2 — fix `__version__` string

- `sm_conformance.__version__` reported `0.1.0` while the published package was
  already `0.3.x` (the string was never bumped alongside `pyproject.toml`). It now
  matches the package version. No API or behavioral changes.

## v0.3.1 — `errored` outcome bucket

- Add the optional `errored` payload count: a test that **errored** (setup/teardown
  failure) rather than ran-and-failed. Previously such tests fell into no bucket and
  silently vanished from the accounting.
- `errored` counts toward the `total_vectors` completeness sum, and a verifier rejects
  `errored > 0` by default (not a passing run), like `failed`/`xfailed`.


## v0.3.0 — Tier-3 audit fixes: cross-language vectors, tight regex, base64, freshness honesty

- **Cross-language canonicalization vectors** (`sm_conformance/vectors/canonicalization.json`):
  valid→canonical-bytes + invalid (float / non-ASCII) the future Go/Rust/TS verifiers
  check themselves against. Authoring them caught a real bug: **non-ASCII object keys**
  were not rejected (only non-string keys) — now rejected.
- **Tighter `didKey` regex**: Ed25519 did:key is always `z6Mk`+44 base58 chars; bound it
  (was `{32,}`), matching the tight signature regex.
- **SPEC §7**: signature is **standard** base64 (RFC 4648 §4), not url-safe.
- **SPEC §12.1**: a relying party **MUST NOT** gate freshness on the forgeable, unsigned
  `countersigned_at`; use the signed inner `completed_at`. `method: "verified"` carries no
  fresh signed timestamp.
- **SPEC §2**: the "why not a supply-chain provenance framework" case (offline, no transparency log
  or PKI, dependency-light cross-language verify; they compose as rungs above, not the base).


## v0.2.0 — Second hardening: skip-identity, build & code binding, freshness, generator

Closes the holes that survive a correctly-configured verifier (an external audit's
Tier-1/2 findings), and adds the generate side the toolkit was missing.

- **build_badge()** — turnkey generator: counts + skipped-vector IDs + run provenance
  → signed badge.
- **skipped_vectors** (signed) + `--max-skipped` / `--forbid-skip` / `--require-skip-ids`
  — the bare `skipped` count let a runtime skip the adversarial vector it would fail
  and still pass; the identities make skips gateable.
- **compute_code_digest** + `conformance.suite.code_digest` + `--expected-code-digest`
  — pins a behavioral suite's *test code*, which `suite_digest` (vectors-only) cannot.
- **conformance.run.build** + `--expected-build` — "which build passed?"; fixed the
  docstring that claimed commit-binding with no field.
- **`--max-age-days`** against the **signed** `completed_at` (not the forgeable
  `countersigned_at`); reject **`xfailed > 0`** (drift-laundering) by default.
- **compute_suite_digest**: POSIX-string sort + `.gitattributes` (LF) — no cross-platform drift.
- SPEC §3.2/§5.2/§8/§9 (+ §9.1 locked-down invocation). All additive; `schema_version`
  stays 1, every v0.1.0 badge still verifies.


## v0.1.0 — Initial public release

First public release of `sm-conformance` — the signed conformance-badge toolkit,
shipping trust-ladder rungs 1 and 2 with an honest, load-bearing verify path.

**Badge (rung 1, self-signed)**
- Signed badge envelope: build, sign, verify, and pin to a vector corpus by
  `suite_digest`; offline-verifiable against the runtime's `did:key`.
- `sm-verify-badge` CLI + JSON Schemas for the envelope.

**Counter-signature (rung 2, lab-attested)**
- `counter_sign` / `verify_countersigned` — a neutral lab wraps a runtime's badge
  in its own Ed25519 signature, attesting it re-ran (`lab-rerun`) or verified
  (`verified`) it; both signatures verify independently, the signed `method` is
  unalterable.
- Admission gates — `--require-countersigned`, `--require-method`,
  `--trusted-signer` let a relying party *require* rung 2, making registry
  admission enforceable.
- Normative wire format: `SPEC.md` §12.

**Honest canonicalization**
- `canonical_json` uses **RFC 8785 (JCS)** via a JCS library — the same library
  the `arp` receipt suite uses, so the two cannot diverge.
- The signed value space is **constrained**: floats, non-ASCII strings, and bytes
  are rejected on *both* the sign and verify paths (`CanonicalizationError`), before
  any signature is computed or checked.

**Load-bearing verification**
- `verify_envelope` validates against `conformance-envelope.schema.json` **after**
  signature verification — a malformed-but-signed badge is rejected by the library,
  not merely flagged in a test. `verify_countersigned` validates against
  `counter-signed-envelope.schema.json`, so rung 2 is enforced like rung 1.
- Optional signed `total_vectors`; when present the counts MUST sum to it. It is
  self-attested — `verify_badge --expected-total-vectors N` is the transferable
  under-execution check (the count comes from what the verifier knows for the
  `suite_digest`), with `--require-total-vectors` to demand the field. A badge
  attests *one* run and is not a transferable credential (`SPEC.md` §3.1).

The attested-CI rung is the next slice.

**Known follow-up**
- The umbrella's forked `badge.py` (which signs the runtime badges) carries its own
  encoder; aligning it to import this primitive is tracked separately.

- 74 tests; ruff + mypy --strict clean; 93% coverage.
