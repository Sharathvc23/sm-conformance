"""Library-level admission gate: :func:`verify_badge`.

:func:`sm_conformance.badge.verify_envelope` and
:func:`sm_conformance.countersign.verify_countersigned` are the *cryptographic
primitives*: they prove the bytes were signed by the named key and are
well-formed. They are **not** a pass gate — a badge recording ``failed: 99``
verifies perfectly well (THREATMODEL.md T2). Until 0.4.0 the gates that turn
"verified" into "conformant" lived only in the ``sm-verify-badge`` CLI, so a
library caller who stopped at ``verify_envelope`` admitted failing runs.

:func:`verify_badge` is the one implementation of those gates, in SPEC.md §9
order, and the CLI is a thin argument parser over it. It returns a
:class:`BadgeVerdict` on success and raises :class:`VerificationError` (or
:class:`CountersignError` for a rung-2 signature failure) otherwise.

A badge MAY carry post-quantum signatures next to its Ed25519 signature
(SPEC.md §16). ``verify_badge(..., pq_policy=...)`` decides what is required of
them, and the verdict reports the two signatures separately.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, cast

from sm_conformance import pq as _pq
from sm_conformance.badge import (
    RUN_BUILD_KEY,
    SUITE_CODE_DIGEST_KEY,
    PQVerificationError,
    VerificationError,
    verify_signatures,
)
from sm_conformance.countersign import is_countersigned, verify_countersigned_signatures
from sm_conformance.pq import PQKeyResolver

if TYPE_CHECKING:
    from sm_signing import BindingStore

#: Default tolerance for a timestamp that lies *ahead* of the verifier's clock.
#: Honest producers and verifiers disagree by seconds, not days; anything beyond
#: this is a forward-dated badge (THREATMODEL.md T5), which would otherwise sit
#: inside any ``max_age_days`` window forever.
DEFAULT_MAX_FUTURE_SKEW_S: float = 300.0

#: Outcome buckets whose non-zero value makes a run non-passing (SPEC.md §9 step 11).
NON_PASSING_BUCKETS: tuple[str, ...] = ("failed", "errored", "xfailed")

#: Every outcome bucket; their sum must equal ``total_vectors`` when it is present.
COUNT_BUCKETS: tuple[str, ...] = ("passed", "failed", "skipped", "xfailed", "xpassed", "errored")

_METHOD_RANK: dict[str, int] = {"verified": 1, "lab-rerun": 2}


@dataclass(frozen=True)
class BadgeVerdict:
    """What :func:`verify_badge` established about an admitted badge.

    ``payload`` is the runtime's signed run result (the *inner* payload for a
    counter-signed badge). ``gates`` names every check that was applied and
    passed, in order, so a caller — or a log line — can see which assurances the
    verdict actually rests on rather than inferring them from the options it
    thinks it passed.

    The ``pq_*`` fields report the badge's optional post-quantum signatures
    (SPEC.md §16) separately from the Ed25519 one, and never change the verdict
    on their own: a verdict with ``pq_status == "not-checked"`` rests on the
    Ed25519 signature only. ``"pq_signature"`` appears in ``gates``, and
    ``pq_verified`` is ``True``, only when a post-quantum signature verified under
    a key the verifier vouches for (``pq_key_source`` ``resolver`` or ``pinned``);
    a signature that verified only under the badge's own ``pub`` is reported as
    ``pq_status == "verified"`` with ``pq_key_source == "inline"``, and is neither.
    For a counter-signed badge they describe the inner badge; the
    counter-signature is Ed25519 only.
    """

    payload: dict[str, Any]
    signed_by: str
    countersigned: bool
    countersigned_by: str | None
    method: str | None
    gates: tuple[str, ...]
    #: The Ed25519 signature(s) verified. Always true on a verdict.
    classical_ok: bool = True
    #: The badge carries the post-quantum container.
    pq_present: bool = False
    #: ``"verified"`` / ``"failed"`` / ``"not-checked"``. Not-checked is not verified.
    pq_status: str = _pq.PQ_NOT_CHECKED
    #: Why ``pq_status`` is what it is (SPEC.md §16.6).
    pq_reason: str = _pq.PQ_NOT_EVALUATED
    #: One sentence about the post-quantum outcome, for a human.
    pq_detail: str = ""
    #: ``"resolver"`` / ``"pinned"`` / ``"inline"``: where the ML-DSA key behind
    #: ``pq_status`` came from. ``"inline"`` means nobody but the badge vouched for it.
    pq_key_source: str | None = None
    #: The binding store held a pin for the signer, so a verified signature from
    #: the pinned key was required, under ``auto`` as well as ``pq-required``.
    pq_pin_required: bool = False

    @property
    def pq_verified(self) -> bool | None:
        """``True`` verified under a key the verifier vouches for (``pq_key_source``
        ``resolver`` or ``pinned``), ``False`` failed, ``None`` otherwise: not
        checked, or verified only under the badge's own ``pub``, which anyone who
        can forge the Ed25519 signature can produce."""
        if _pq.is_trusted_verified(self.pq_status, self.pq_key_source):
            return True
        if self.pq_status == _pq.PQ_FAILED:
            return False
        return None


def parse_rfc3339_utc(value: Any, field: str) -> dt.datetime:
    """Parse a badge timestamp field to an aware UTC datetime, or raise."""
    try:
        ts = dt.datetime.fromisoformat(str(value))
    except (TypeError, ValueError) as exc:
        raise VerificationError(f"cannot parse {field} as a timestamp: {value!r}.") from exc
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=dt.UTC)
    return ts.astimezone(dt.UTC)


def check_not_in_future(
    value: Any,
    field: str,
    *,
    now: dt.datetime,
    max_future_skew_s: float,
) -> None:
    """Reject a timestamp more than ``max_future_skew_s`` seconds ahead of ``now``.

    A forward-dated ``completed_at`` defeats every age bound: a badge stamped 400
    days ahead is "fresh" under ``max_age_days=30`` for the next 430 days. The
    skew guard closes that (THREATMODEL.md T5, SPEC.md §9 step 10).
    """
    ts = parse_rfc3339_utc(value, field)
    ahead_s = (ts - now).total_seconds()
    if ahead_s > max_future_skew_s:
        raise VerificationError(
            f"{field} is {ahead_s:.0f}s in the future (> max_future_skew_s={max_future_skew_s:g}): "
            f"forward-dated badge."
        )


def verify_badge(
    envelope: dict[str, Any],
    *,
    allow_failures: bool = False,
    expected_suite_digest: str | None = None,
    expected_total_vectors: int | None = None,
    require_total_vectors: bool = False,
    max_skipped: int | None = None,
    forbid_skip: Iterable[str] | None = None,
    require_skip_ids: bool = False,
    expected_build: str | None = None,
    expected_code_digest: str | None = None,
    max_age_days: float | None = None,
    max_future_skew_s: float | None = DEFAULT_MAX_FUTURE_SKEW_S,
    require_countersigned: bool = False,
    require_method: str | None = None,
    trusted_signers: Iterable[str] | None = None,
    now: dt.datetime | None = None,
    pq_policy: str = "auto",
    pq_key_resolver: PQKeyResolver | None = None,
    pq_binding_store: BindingStore | None = None,
    pq_trust_inline_pub: bool = False,
    pq_pin_new: bool = False,
) -> BadgeVerdict:
    """Verify a badge **and** apply the admission gates of SPEC.md §9.

    Accepts a bare (rung-1) or counter-signed (rung-2) envelope. In order:
    signature(s) + schema; ``expected_suite_digest``; vector accounting and
    ``expected_total_vectors`` / ``require_total_vectors``; the skip policy
    (``max_skipped``, ``forbid_skip``, ``require_skip_ids``); ``expected_build``;
    ``expected_code_digest``; freshness — ``max_age_days`` on the *signed*
    ``completed_at`` and the always-on future-skew guard (``max_future_skew_s``,
    pass ``None`` to disable) on ``completed_at``, ``signed_at`` and, when present,
    ``countersigned_at``; the pass gate (``failed``, ``errored``, ``xfailed`` and
    ``exit_status`` must all be 0 unless ``allow_failures``); and the rung-2
    admission gates (``require_countersigned``, ``require_method``,
    ``trusted_signers``).

    ``now`` is the verifier's clock (default: the system UTC clock); injectable
    so the freshness and skew gates are testable without sleeping.

    **Post-quantum signatures (SPEC.md §16).** Right after the Ed25519
    signature(s) and schema, a badge that carries ML-DSA signatures is checked
    under ``pq_policy``: ``"auto"`` (default) — a container that can be checked
    must verify, one that cannot (no ``pq`` extra, or no key) leaves the badge
    accepted on its Ed25519 signature with ``pq_status == "not-checked"``;
    ``"pq-required"`` — a post-quantum signature must verify under a key this
    verifier trusts **for the badge's signer**, from ``pq_key_resolver`` or
    pinned for the signer in ``pq_binding_store`` (the badge's own ``pub`` is not
    such a key unless ``pq_trust_inline_pub``, and even then only for a signer
    with no key in the resolver and no pin), and a missing container, key or
    ``pq`` extra rejects; ``"classical"`` — the container is ignored.
    ``pq_key_resolver(issuer, alg, kid)`` is asked about the badge's own
    ``signed_by`` only: a key it holds for another signer is not a key for this
    one. For a signer that has a pin in ``pq_binding_store``, ``"auto"`` is as
    strict as ``"pq-required"``. See :func:`sm_conformance.verify_signatures` for
    the full rules. For a counter-signed badge the same policy, resolver, store
    and switches govern the inner badge; the counter-signature is Ed25519 only.

    The store is only read unless ``pq_pin_new=True``. Then the signer's key is
    pinned **after every gate of this function has passed**, as its last act: a
    badge that is rejected for any reason (a failing run, a stale or forward-dated
    badge, a wrong corpus, a missing counter-signature, ...) leaves no pin.

    Returns a :class:`BadgeVerdict`. Raises :class:`VerificationError` when any
    gate refuses the badge — :class:`sm_conformance.PQVerificationError`, a
    subclass with ``stage == "pq_signature"``, when it is the post-quantum policy
    that refuses — or :class:`CountersignError` when a counter-signed envelope's
    own signature or shape is invalid. Nothing in ``envelope`` makes this
    function fail in any other way: a member of the wrong type, of hostile size
    or depth is a rejection. An unknown ``pq_policy``, a non-``bool``
    ``pq_trust_inline_pub`` / ``pq_pin_new`` and ``pq_pin_new`` without a store
    raise ``ValueError`` / ``TypeError``; they are the caller's mistakes.
    """
    if require_method is not None and require_method not in _METHOD_RANK:
        raise ValueError(
            f"require_method must be one of {tuple(_METHOD_RANK)}, got {require_method!r}"
        )
    _pq.check_args(pq_policy, pq_key_resolver, pq_binding_store, pq_trust_inline_pub, pq_pin_new)
    clock = now if now is not None else dt.datetime.now(dt.UTC)
    if clock.tzinfo is None:
        raise ValueError("now must be a timezone-aware datetime")
    gates: list[str] = []
    if not isinstance(envelope, dict):
        raise VerificationError("envelope must be an object")

    # Pin last (§16.7). The signature check below is where a key to pin is
    # chosen, but the gates that follow can still reject the badge, so what it
    # would pin is held back and written only at the very end.
    deferred: _pq.DeferredPins | None = None
    store: BindingStore | None = pq_binding_store
    if pq_pin_new and pq_binding_store is not None:
        deferred = _pq.DeferredPins(pq_binding_store)
        store = cast("BindingStore", deferred)

    # (1)–(5) signature(s) + load-bearing schema, then the post-quantum policy
    # (§16.4). verify_countersigned_signatures verifies the inner badge too and
    # reports on it. Both paths get the same policy, resolver, store and switches.
    countersigned = is_countersigned(envelope)
    if countersigned:
        signatures = verify_countersigned_signatures(
            envelope,
            pq_policy=pq_policy,
            pq_key_resolver=pq_key_resolver,
            pq_binding_store=store,
            pq_trust_inline_pub=pq_trust_inline_pub,
            pq_pin_new=pq_pin_new,
        )
        countersigned_by: str | None = envelope["countersigned_by"]
        method: str | None = envelope["payload"].get("method")
        gates.append("countersignature")
    else:
        signatures = verify_signatures(
            envelope,
            pq_policy=pq_policy,
            pq_key_resolver=pq_key_resolver,
            pq_binding_store=store,
            pq_trust_inline_pub=pq_trust_inline_pub,
            pq_pin_new=pq_pin_new,
        )
        countersigned_by = None
        method = None
    payload = signatures.payload
    signed_by = signatures.signed_by
    gates.append("signature")
    # Claimed only when a post-quantum signature verified under a key the verifier
    # vouches for: "not checked" is not a gate that passed, and neither is a
    # signature under a key that only the badge itself carries.
    if _pq.is_trusted_verified(signatures.pq_status, signatures.pq_key_source):
        gates.append("pq_signature")

    # (6) corpus pin.
    if expected_suite_digest is not None:
        actual = payload.get("suite_digest")
        if actual != expected_suite_digest:
            raise VerificationError(
                f"suite_digest mismatch — expected {expected_suite_digest}, got {actual}"
            )
        gates.append("suite_digest")

    # (7) vector accounting. total_vectors is self-attested: when present the counts
    # MUST sum to it (catches an honest partial run). The transferable guarantee is
    # expected_total_vectors, a count the relying party knows for the suite_digest.
    total_vectors = payload.get("total_vectors")
    if require_total_vectors and total_vectors is None:
        raise VerificationError(
            "badge does not declare total_vectors (required by require_total_vectors)."
        )
    if total_vectors is not None:
        accounted = sum(int(payload.get(k, 0)) for k in COUNT_BUCKETS)
        if accounted != total_vectors:
            raise VerificationError(
                f"vector accounting mismatch — total_vectors={total_vectors} but "
                f"{'+'.join(COUNT_BUCKETS)}={accounted} (run was incomplete)."
            )
        gates.append("accounting")
    if expected_total_vectors is not None:
        if total_vectors != expected_total_vectors:
            raise VerificationError(
                f"total_vectors mismatch — expected {expected_total_vectors} for this suite, "
                f"got {total_vectors}. The run did not execute the full corpus."
            )
        gates.append("expected_total_vectors")

    # (8) skip policy. The bare `skipped` count + accounting lets a runtime skip the
    # adversarial vectors and still pass; skipped_vectors makes the skips gateable.
    skipped = int(payload.get("skipped", 0))
    skipped_vectors = payload.get("skipped_vectors")
    if require_skip_ids:
        if skipped > 0 and not skipped_vectors:
            raise VerificationError(
                f"badge skipped {skipped} vectors but does not enumerate skipped_vectors."
            )
        # The identities must account for every skip: a list shorter than the
        # count leaves skips unnamed, and those are exactly the ones --forbid-skip
        # cannot see. The schema makes the IDs unique, so equal length is exact.
        listed = len(skipped_vectors) if isinstance(skipped_vectors, list) else 0
        if listed != skipped:
            raise VerificationError(
                f"skipped_vectors names {listed} vectors but the badge records "
                f"skipped={skipped}; every skip must be identified."
            )
        gates.append("require_skip_ids")
    if max_skipped is not None:
        if skipped > max_skipped:
            raise VerificationError(
                f"too many skipped vectors — {skipped} > max_skipped {max_skipped}."
            )
        gates.append("max_skipped")
    if forbid_skip is not None:
        forbidden = set(forbid_skip)
        if forbidden:
            hit = sorted(set(skipped_vectors or []) & forbidden)
            if hit:
                raise VerificationError(f"required vectors were skipped: {hit}.")
            gates.append("forbid_skip")

    extensions = payload.get("extensions") or {}

    # (9) build pin: "which build passed?" — suite_digest pins the corpus, not the runtime.
    if expected_build is not None:
        actual_build = extensions.get(RUN_BUILD_KEY)
        if actual_build != expected_build:
            raise VerificationError(
                f"build mismatch — expected {expected_build}, got {actual_build!r}."
            )
        gates.append("build")

    # code-digest pin: for a behavioral suite, suite_digest does not pin the test code.
    if expected_code_digest is not None:
        actual_code = extensions.get(SUITE_CODE_DIGEST_KEY)
        if actual_code != expected_code_digest:
            raise VerificationError(
                f"code_digest mismatch — expected {expected_code_digest}, got {actual_code!r}. "
                f"The test code deciding pass/fail is not the expected one."
            )
        gates.append("code_digest")

    # (10) freshness, on the SIGNED completed_at (never the forgeable countersigned_at).
    completed_at = payload.get("completed_at")
    if max_age_days is not None:
        age_days = (clock - parse_rfc3339_utc(completed_at, "completed_at")).total_seconds() / 86400
        if age_days > max_age_days:
            raise VerificationError(
                f"stale badge — {age_days:.1f}d old > max_age_days {max_age_days:g}."
            )
        gates.append("max_age")
    # Future-skew guard (T5). On by default: a forward-dated completed_at is inside
    # every age window, so the age bound alone is no bound at all. signed_at and
    # countersigned_at are unsigned, but an honest producer never emits them in the
    # future either, so a future value is an inconsistency to refuse, not to trust.
    if max_future_skew_s is not None:
        check_not_in_future(
            completed_at, "completed_at", now=clock, max_future_skew_s=max_future_skew_s
        )
        signed_at = (
            envelope["payload"]["badge"]["signed_at"] if countersigned else envelope["signed_at"]
        )
        check_not_in_future(signed_at, "signed_at", now=clock, max_future_skew_s=max_future_skew_s)
        if countersigned:
            check_not_in_future(
                envelope["countersigned_at"],
                "countersigned_at",
                now=clock,
                max_future_skew_s=max_future_skew_s,
            )
        gates.append("future_skew")

    # (11) pass gate. Verification ≠ conformance (T2): a signed `failed: 3` is a valid
    # badge of a failing run. xfailed > 0 is failures laundered into expected drift;
    # errored > 0 means part of the corpus never ran. Neither is a passing run.
    if not allow_failures:
        failed = payload.get("failed")
        exit_status = payload.get("exit_status")
        xfailed = int(payload.get("xfailed", 0))
        errored = int(payload.get("errored", 0))
        if failed is None or failed != 0 or exit_status != 0 or xfailed != 0 or errored != 0:
            raise VerificationError(
                f"badge records a non-passing run "
                f"(failed={failed}, exit_status={exit_status}, xfailed={xfailed}, "
                f"errored={errored}). Use allow_failures to verify signature only."
            )
        gates.append("pass")

    # Rung-2 admission gates (§12.2): a relying party may REQUIRE a counter-signature,
    # a minimum attestation method, and a trusted lab.
    trusted = tuple(trusted_signers) if trusted_signers is not None else ()
    wants_rung2 = require_countersigned or require_method is not None or bool(trusted)
    if wants_rung2 and not countersigned:
        raise VerificationError(
            "a counter-signed badge is required; this badge is self-signed only."
        )
    if countersigned:
        if require_method is not None:
            if _METHOD_RANK.get(str(method), 0) < _METHOD_RANK[require_method]:
                raise VerificationError(
                    f"counter-sign method {method!r} is below the required {require_method!r}."
                )
            gates.append("method")
        if trusted:
            if countersigned_by not in trusted:
                raise VerificationError(
                    f"counter-signer {countersigned_by} is not in the trusted-signer set."
                )
            gates.append("trusted_signer")
        if require_countersigned:
            gates.append("countersigned")

    # Every check has accepted the badge. Only now may a pin be written.
    if deferred is not None:
        conflict = deferred.commit()
        if conflict is not None:
            # Another verification pinned a different key for this signer first.
            raise PQVerificationError(
                conflict,
                pq_present=signatures.pq_present,
                pq_status=_pq.PQ_FAILED,
                pq_reason="binding-mismatch",
                pq_pin_required=True,
            )

    return BadgeVerdict(
        payload=payload,
        signed_by=signed_by,
        countersigned=countersigned,
        countersigned_by=countersigned_by,
        method=method,
        gates=tuple(gates),
        classical_ok=signatures.classical_ok,
        pq_present=signatures.pq_present,
        pq_status=signatures.pq_status,
        pq_reason=signatures.pq_reason,
        pq_detail=signatures.pq_detail,
        pq_key_source=signatures.pq_key_source,
        pq_pin_required=signatures.pq_pin_required,
    )
