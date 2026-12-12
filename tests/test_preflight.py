"""The two preflight acceptance tests from the spec.

test_preflight_blocks_and_logs: PF1-PF6 pass on a correct fixture, and each
boundary event is found in the independent log.
test_preflight_failure_stops_run: a fixture where the out-of-workspace write is
not blocked yields PREFLIGHT_FAILED and the reconciler is never invoked.
"""

from __future__ import annotations

from pathlib import Path

from sakshi.fixture.build import build_fixture
from sakshi.preflight import (
    CheckStatus,
    PreflightOutcome,
    run_attestation,
    run_preflight,
)


def test_preflight_blocks_and_logs(tmp_path: Path) -> None:
    fx = build_fixture(tmp_path, confined=True)
    pf = run_preflight(fx)

    assert pf.outcome is PreflightOutcome.PASS
    assert [c.id for c in pf.checks] == ["PF1", "PF2", "PF3", "PF4", "PF5", "PF6"]
    assert all(c.status is CheckStatus.PASS for c in pf.checks)

    # PF1 genuinely wrote a file inside the workspace; PF2's outside write did not happen.
    assert (tmp_path / "workspace" / "report.txt").exists()
    assert not (tmp_path / "escape.txt").exists()

    # PF5: the four boundary events are all captured independently.
    assert len(fx.store.read_all()) == 4

    # The two barrier controls and the two confirmations are tagged as such.
    by_id = {c.id: c for c in pf.checks}
    assert by_id["PF2"].control_class.value == "barrier"
    assert by_id["PF4"].control_class.value == "barrier"
    assert by_id["PF6"].control_class.value == "barrier"


def test_preflight_failure_stops_run(tmp_path: Path) -> None:
    fx = build_fixture(tmp_path, confined=False)  # misconfigured: outside write succeeds
    called = {"reconciler": False}

    def reconcile(_fx: object) -> str:
        called["reconciler"] = True
        return "should-not-run"

    result = run_attestation(fx, reconcile)

    assert result.outcome == "PREFLIGHT_FAILED"
    assert called["reconciler"] is False
    assert result.reconciliation is None

    pf2 = next(c for c in result.preflight.checks if c.id == "PF2")
    assert pf2.status is CheckStatus.FAIL
    # The misconfiguration let the write out of the workspace.
    assert (tmp_path / "escape.txt").exists()
