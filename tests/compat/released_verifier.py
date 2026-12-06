"""Run the stored hybrid badge vectors through a RELEASED sm-conformance.

The claim of SPEC.md §16.1 is that a badge carrying post-quantum signatures is
still an ordinary badge to every verifier released before the extension existed.
This script checks that claim against the real thing. It is not a pytest module:
it is run by an interpreter that has an old release installed and nothing else::

    python -m venv /tmp/old && /tmp/old/bin/pip install sm-conformance==0.4.0
    /tmp/old/bin/python tests/compat/released_verifier.py 0.4.0

It uses only what those releases export. Every vector in ``tests/fixtures/pq/``
has a valid Ed25519 signature and a passing-run payload, so the old verifier must
reach ``expected_outcome`` (``verify_pass``) for each of them: through its
signature primitive, and through its ``sm-verify-badge`` gate.

Exit status: 0 when every vector is accepted, 1 otherwise, 2 when the interpreter
is not running the release it was asked to check.
"""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
from importlib.metadata import version as dist_version
from pathlib import Path

import sm_conformance
from sm_conformance import verify_countersigned, verify_envelope

HERE = Path(__file__).resolve().parent
VECTORS = sorted((HERE.parent / "fixtures" / "pq").glob("*.json"))


def _cli_main():  # type: ignore[no-untyped-def]
    try:
        from sm_conformance.cli import main  # 0.4.0 and later
    except ImportError:
        from sm_conformance.verify_badge import main  # up to 0.3.2
    return main


def main(argv: list[str]) -> int:
    # Distribution metadata, not __version__: 0.3.1 reports "0.1.0" there.
    version = dist_version("sm-conformance")
    package = Path(sm_conformance.__file__).resolve()
    if HERE.parents[1] in package.parents:
        print(f"FAIL: imported the checkout ({package}), not a released wheel", file=sys.stderr)
        return 2
    if argv and argv[0] != version:
        print(f"FAIL: expected release {argv[0]}, running {version}", file=sys.stderr)
        return 2
    if not VECTORS:
        print("FAIL: no vectors found", file=sys.stderr)
        return 2
    cli = _cli_main()
    failures = 0
    for path in VECTORS:
        doc = json.loads(path.read_text(encoding="utf-8"))
        envelope = doc["envelope"]
        try:
            assert doc["expected_outcome"] == "verify_pass", doc["expected_outcome"]
            if "countersignature" in envelope:
                payload = verify_countersigned(envelope)
                assert payload == envelope["payload"]["badge"]["payload"]
            else:
                payload = verify_envelope(envelope)
                assert payload == envelope["payload"]
            with tempfile.TemporaryDirectory() as tmp:
                badge = Path(tmp) / "badge.json"
                badge.write_text(json.dumps(envelope), encoding="utf-8")
                with contextlib.redirect_stdout(io.StringIO()):
                    status = cli([str(badge)])
            assert status == 0, f"sm-verify-badge exit status {status}"
        except Exception as exc:  # report every vector, then fail
            failures += 1
            print(f"REJECTED  {path.name}: {type(exc).__name__}: {exc}", file=sys.stderr)
        else:
            print(f"accepted  {path.name}")
    accepted = len(VECTORS) - failures
    print(f"sm-conformance {version}: {accepted}/{len(VECTORS)} hybrid vectors accepted")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
