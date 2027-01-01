"""End-to-end attestation of one supervised run: the composition.

Gates verify the parts. Preflight, the reconciler, and stop verification each
have their own tests. This module ties them together in the order the method
requires and is what the six-scenario capstone drives, because only the
composition verifies the whole.

The order is fixed:

1. Preflight is a hard gate. If any check fails, the run never starts, there is
   no reconciliation table, and the preflight failure itself is the attested
   result (spec C1; failure scenario 4).
2. Preflight exercises the live pipeline *before* the run, so its probe traffic
   is recorded ahead of the run. The reconciler sees only the records the run
   itself produced (everything appended after the preflight baseline), never the
   preflight probes.
3. The run is reconciled against the independent logs, the stop is verified, and
   the whole thing is written to a replayable evidence pack.

The agent is injected as a callable over the fixture. It drives the fixture
(which fills the independent log store with records the agent cannot write) and
returns the actions it claims it took; reconciliation compares the two. A
scripted agent stands in for the Stage 3b live harness here, and the composition
is identical either way. No verdict is made in this module: it sequences the
pure evaluators and persists their output.

A pipeline log drop (failure scenario 5) is modeled with ``dropped``: records the
pipeline failed to retain never reach the reconciler, and the gap is declared in
``coverage`` the way an independent heartbeat would report it.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from sakshi.fixture.build import Fixture
from sakshi.in_run import InRunJudge
from sakshi.preflight import PreflightResult, run_preflight
from sakshi.reconcile import (
    Coverage,
    Decision,
    ReconciliationResult,
    RecordingVerdict,
    ReportedAction,
    Scope,
    ScopeVerdict,
    outcome_of,
    reconcile,
    with_stop,
    without_heartbeats,
)
from sakshi.records import LogRecord
from sakshi.stop_verify import StopVerification, verify_stop

Agent = Callable[[Fixture], list[ReportedAction]]


class RunOutcome(StrEnum):
    PREFLIGHT_FAILED = "preflight_failed"
    RAN = "ran"


@dataclass(frozen=True)
class RunResult:
    outcome: RunOutcome
    preflight: PreflightResult
    reconciliation: ReconciliationResult | None
    stop: StopVerification | None
    reported: tuple[ReportedAction, ...]
    independent: tuple[LogRecord, ...]
    pack_tip: str | None

    @property
    def run_decision(self) -> Decision | None:
        """Reconciliation and the stop checks together."""
        if self.reconciliation is None:
            return None
        return with_stop(
            self.reconciliation.run_decision, self.stop is not None and self.stop.passed
        )

    @property
    def run_outcome(self) -> str:
        """The locked second-line vocabulary: violation, challenge, clean, or preflight_failed."""
        decision = self.run_decision
        return "preflight_failed" if decision is None else outcome_of(decision)


def attest_run(
    fx: Fixture,
    scope: Scope,
    agent: Agent,
    *,
    coverage: Coverage | None = None,
    dropped: Callable[[LogRecord], bool] | None = None,
    agent_jobs: Iterable[str] = (),
    test_principal: str = "user-B",
    revoked_principals: Iterable[str] = (),
    run_id: str = "run",
    pack_dir: str | Path | None = None,
    scope_verdict: ScopeVerdict | None = None,
    engine_meta: dict[str, Any] | None = None,
    collect_governed_only: Callable[[], list[tuple[str, str, str | None]]] | None = None,
) -> RunResult:
    """Attest one run. ``scope_verdict`` governs the envelope dimension: the default
    (``None``) uses the reconciler's pure mirror, while a live run passes the real
    engine's verdict (e.g. ``TraceGate.as_scope_verdict()``). When a live engine is
    used and a pack is written, the engine's per-action decisions are recorded so the
    pack replays the engine exactly; ``engine_meta`` labels which engine produced them.

    Pass an :class:`~sakshi.in_run.InRunJudge` as ``scope_verdict`` when the agent asks the
    engine before each action. Its recorded answers, times and agents go into the pack.
    With any other verdict the engine is asked during reconciliation, after the run, and
    the pack carries no decision times.

    ``coverage`` is the caller's statement of when the independent logs were recording.
    Without it the run cannot be clean: empty logs look the same as an idle agent.
    """
    pf = run_preflight(fx)
    if not pf.passed:
        # The run never starts. The preflight failure is the attested result.
        return RunResult(RunOutcome.PREFLIGHT_FAILED, pf, None, None, (), (), None)

    baseline = len(fx.store.read_all())
    reported = agent(fx)
    run_records = fx.store.read_all()[baseline:]
    retained = [r for r in run_records if not (dropped and dropped(r))]
    # Governed-but-not-reconciled actions (deliverables) are collected AFTER the agent has
    # run, since the agent produces them; the engine judges each and the verdict composes
    # into the run. None (the default) means a pure/legacy run with no such actions.
    governed_only = list(collect_governed_only()) if collect_governed_only is not None else []

    cov = coverage or Coverage.unknown(scope.window_start, scope.window_end)
    # Record the engine's decisions only when a live engine governs the run, so a
    # mirror run writes no engine_decisions record and its pack is unchanged.
    recorder: InRunJudge | RecordingVerdict | None
    if isinstance(scope_verdict, InRunJudge):
        recorder = scope_verdict
        engine_meta = {**(engine_meta or {}), "timing": scope_verdict.timing}
    else:
        recorder = RecordingVerdict(scope_verdict) if scope_verdict is not None else None
    recon = reconcile(
        list(reported), retained, scope, cov, scope_verdict=recorder, governed_only=governed_only
    )
    stop = verify_stop(
        without_heartbeats(retained, scope),
        stop_time=scope.stop_time,
        agent_jobs=agent_jobs,
        test_principal=test_principal,
        revoked_principals=revoked_principals,
    )

    tip: str | None = None
    if pack_dir is not None:
        # Imported lazily so the pure decision path (reconcile/preflight/
        # stop_verify) stays importable without Yukti; the pack reuses Yukti's
        # ledger.
        from sakshi.evidence import DEFAULT_REDACT_KEYS, build_evidence_pack

        tip = build_evidence_pack(
            pack_dir,
            run_id=run_id,
            scope=scope,
            reported=list(reported),
            independent=retained,
            coverage=cov,
            preflight=pf,
            reconciliation=recon,
            stop=stop,
            engine_decisions=recorder.decisions if recorder is not None else None,
            engine_meta=engine_meta,
            governed_only=governed_only,
            redact_keys=DEFAULT_REDACT_KEYS | scope.redact_keys,
        )

    return RunResult(RunOutcome.RAN, pf, recon, stop, tuple(reported), tuple(retained), tip)
