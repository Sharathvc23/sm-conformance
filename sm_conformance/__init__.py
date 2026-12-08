"""sm-conformance — mechanical, cryptographically-attestable protocol conformance.

A signed **conformance badge**: a runtime runs a vectors-driven suite, then ships
a JSON envelope signed by its own Ed25519 key recording which suite (pinned by a
``suite_digest``) it passed and the counts. Anyone can re-verify the badge
offline against the ``signed_by`` did:key — no service on the path.

Public surface::

    from sm_conformance import build_badge, verify_badge, compute_suite_digest

``verify_badge`` is the admission gate (signature + schema + SPEC.md §9 gates);
``verify_envelope`` / ``verify_countersigned`` are the signature-only primitives
beneath it and do **not** gate on the run result.

A badge MAY also carry post-quantum (ML-DSA) signatures next to the Ed25519 one
(SPEC.md §16): ``build_badge(..., pq_signer=...)`` adds them, ``verify_badge(...,
pq_policy=...)`` says what a verifier requires of them. Both need the optional
``pq`` extra (``pip install 'sm-conformance[pq]'``); without it this package
imports and behaves as before. A trusted ML-DSA key is trusted for one signer:
``pq_key_resolver`` is called as ``(issuer, alg, kid)``, and
``pq_issuer_key_resolver`` builds one from a map of signers to keys.

A runtime ships its badge at ``BADGE_PATH`` (``.sm/conformance.json``) and, during
0.6.x, also at the deprecated ``.nanda/conformance.json``; ``find_badge(root)`` and
``lookup_badge(root)`` read the new path first and then the old one (SPEC.md §3.2).
"""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError as _PackageNotFoundError
from importlib.metadata import version as _dist_version

from sm_conformance.badge import (
    ED25519_MULTICODEC_PREFIX,
    MAX_SAFE_INTEGER,
    RUN_BUILD_KEY,
    RUN_SURFACE_KEY,
    RUN_TARGET_KEY,
    SUITE_CODE_DIGEST_KEY,
    CanonicalizationError,
    PQVerificationError,
    SignatureReport,
    VerificationError,
    build_badge,
    canonical_json,
    compute_code_digest,
    compute_suite_digest,
    derive_did_key,
    derive_exit_status,
    ed25519_key_problem,
    load_signing_key,
    parse_did_key,
    pq_signing_input,
    run_extensions,
    sign_envelope,
    verify_envelope,
    verify_signatures,
)
from sm_conformance.countersign import (
    CountersignError,
    CountersignPQError,
    counter_sign,
    is_countersigned,
    verify_countersigned,
    verify_countersigned_signatures,
)
from sm_conformance.location import (
    BADGE_LOOKUP_ORDER,
    BADGE_PATH,
    LEGACY_BADGE_PATHS,
    MAX_BADGE_FILE_BYTES,
    BadgeLocationError,
    BadgeLookup,
    find_badge,
    lookup_badge,
)
from sm_conformance.pq import (
    PQ_EXTENSION_KEY,
    PQ_ISSUER_AWARE_ATTR,
    PQ_ISSUER_AWARE_MARKER,
    PQ_KEY_SOURCES,
    PQ_POLICIES,
    PQ_PROFILE,
    PQ_SIGNER_KEY,
    PQ_STATUSES,
    PQKeyIssuerError,
    PQKeyNotEnrolledError,
    PQKeyResolver,
    PQUnavailableError,
    is_issuer_aware,
    pq_available,
    pq_issuer_key_resolver,
)
from sm_conformance.verify import (
    DEFAULT_MAX_FUTURE_SKEW_S,
    BadgeVerdict,
    verify_badge,
)

# Derived from installed distribution metadata, never hand-maintained. A literal
# here is a second copy of pyproject's ``version`` with nothing comparing them —
# the shape that shipped sm-provision 0.1.0 reporting "0.0.1" and sm-authority
# 0.1.0 reporting the same wrong value from the same template. Correct today is
# not the test; it drifts at the next bump.
try:  # pragma: no cover - trivial branch, both sides asserted in tests
    __version__ = _dist_version("sm-conformance")
except _PackageNotFoundError:  # running from a source tree, not installed
    __version__ = "0.0.0.dev0"

__all__ = [
    "BADGE_LOOKUP_ORDER",
    "BADGE_PATH",
    "LEGACY_BADGE_PATHS",
    "find_badge",
    "lookup_badge",
    "MAX_BADGE_FILE_BYTES",
    "BadgeLocationError",
    "BadgeLookup",
    "ED25519_MULTICODEC_PREFIX",
    "MAX_SAFE_INTEGER",
    "RUN_BUILD_KEY",
    "RUN_SURFACE_KEY",
    "RUN_TARGET_KEY",
    "SUITE_CODE_DIGEST_KEY",
    "CanonicalizationError",
    "VerificationError",
    "build_badge",
    "canonical_json",
    "compute_code_digest",
    "compute_suite_digest",
    "derive_did_key",
    "derive_exit_status",
    "ed25519_key_problem",
    "load_signing_key",
    "parse_did_key",
    "run_extensions",
    "sign_envelope",
    "verify_envelope",
    # admission gate — the one implementation behind the CLI
    "DEFAULT_MAX_FUTURE_SKEW_S",
    "BadgeVerdict",
    "verify_badge",
    # trust-ladder rung 2 — counter-signature
    "CountersignError",
    "counter_sign",
    "is_countersigned",
    "is_issuer_aware",
    "verify_countersigned",
    # optional post-quantum signatures (SPEC.md §16) — need the `pq` extra to check
    "PQ_EXTENSION_KEY",
    "PQ_ISSUER_AWARE_ATTR",
    "PQ_ISSUER_AWARE_MARKER",
    "PQ_KEY_SOURCES",
    "PQ_POLICIES",
    "PQ_PROFILE",
    "PQ_SIGNER_KEY",
    "PQ_STATUSES",
    "CountersignPQError",
    "PQKeyIssuerError",
    "PQKeyNotEnrolledError",
    "PQKeyResolver",
    "PQUnavailableError",
    "PQVerificationError",
    "SignatureReport",
    "pq_available",
    "pq_issuer_key_resolver",
    "pq_signing_input",
    "verify_countersigned_signatures",
    "verify_signatures",
    "__version__",
]
