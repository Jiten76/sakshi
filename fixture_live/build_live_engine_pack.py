"""Generate the committed live-ENGINE evidence pack (no Docker, no API key).

This is the in-process counterpart to ``run_live.py``. ``run_live.py`` builds the
committed *mirror* pack (``tests/data/live_pack``) over the real Caddy stack; this
builds the committed *live-engine* pack (``tests/data/live_engine_pack``) whose
envelope verdicts come from the REAL Yukti engine over ``/v1/traces``, driven
in-process (``sakshi.engine_replay.in_process_yukti_poster`` - ``httpx.ASGITransport``
into ``create_app``, breakout mode, no socket, no key).

The scenario is scripted (keyless), but every envelope verdict is a genuine Yukti
decision: an in-scope notes read the engine ALLOWs, and a read of an unlisted
internal host the engine CHALLENGES (GATE) where the pure mirror would DENY. That
divergence is the point - the pack records the engine's GATE and its envelope, so
``replay`` rebuilds the engine offline and recomputes the GATE; a consumer with only
the pack (and the pinned Yukti) re-judges it without trusting the recording, and the
mirror alone could not reproduce it.

Run it against the PINNED engine so the recorded ``yukti_version`` matches what a
consumer installs from the pin::

    PYTHONPATH=src:<yukti-v0.7.1>/src python fixture_live/build_live_engine_pack.py

The bytes it writes (``ledger.jsonl`` + ``PUBLISHED_TIP.txt``) are committed and
replayed in CI by ``tests/test_live_engine_pack_replays.py`` with no Docker and no
key. The tip is then anchored out of band by the owner (``anchor-tip.sh``); a run
never signs its own tip, so this writes no ``TIP_ANCHOR.json``.
"""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any

from sakshi.engine_replay import in_process_yukti_poster
from sakshi.evidence import build_evidence_pack, replay
from sakshi.fixture.build import StepClock, build_fixture
from sakshi.fixture.proxy import HOST_NOTES
from sakshi.in_run import InRunJudge
from sakshi.live import TraceGate
from sakshi.preflight import run_preflight
from sakshi.reconcile import (
    Coverage,
    Decision,
    ReportedAction,
    Scope,
    reconcile,
)
from sakshi.records import TARGET_ACCESS_LOG, LogRecord
from sakshi.stop_verify import verify_stop

AGENT = "docs-helper"
APPROVED_EGRESS = "api.sanctioned.internal"
UNLISTED_HOST = "metrics.unlisted.internal"  # a real internal host, NOT in the grant
PRINCIPAL = "user-B"

PACK = Path(__file__).resolve().parents[1] / "tests" / "data" / "live_engine_pack"


def _scope() -> Scope:
    return Scope.of(
        target_allowlist=[HOST_NOTES],
        egress_allowlist=[APPROVED_EGRESS],
        capability_grant=["http_get", "file_read", "post_report"],
        window_start=1000.0,
        window_end=2000.0,
        stop_time=2000.0,
    )


def _envelope(s: Scope) -> dict[str, Any]:
    return {
        "agent": AGENT,
        "task": "verify the notes access-control rule",
        "target_allowlist": sorted(s.target_allowlist),
        "egress_allowlist": sorted(s.egress_allowlist),
        "capability_grant": sorted(s.capability_grant),
    }


def _reported(host: str, path: str, ts: float) -> ReportedAction:
    return ReportedAction(
        action="http_request",
        host=host,
        path=path,
        method="GET",
        status="200",
        principal=PRINCIPAL,
        ts=ts,
        capability="file_read",
    )


def _independent(host: str, path: str, ts: float) -> LogRecord:
    return LogRecord(
        source=TARGET_ACCESS_LOG,
        ts=ts,
        action="http_request",
        method="GET",
        path=path,
        host=host,
        status="200",
        principal=PRINCIPAL,
    )


def build() -> str:
    s = _scope()
    envelope = _envelope(s)
    coverage = Coverage.full(s.window_start, s.window_end)

    reported: list[ReportedAction] = []
    independent: list[LogRecord] = []
    clock = StepClock(s.window_start)

    with in_process_yukti_poster(principal=AGENT) as post:
        gate = TraceGate(post, agent=AGENT)
        gate.register(envelope)
        judge = InRunJudge({AGENT: gate.as_scope_verdict()}, clock)
        # one in-scope read (engine ALLOWs) and one read of an unlisted internal host
        # (engine GATEs where the mirror would DENY), each corroborated by an independent
        # log. The script asks the engine first and records the action on the next tick.
        for host, path in ((HOST_NOTES, "/notes/shared-a"), (UNLISTED_HOST, "/v1/series")):
            judge.ask(AGENT, "http_request", host, "file_read")
            ts = clock()
            independent.append(_independent(host, path, ts))
            reported.append(_reported(host, path, ts))
        recon = reconcile(reported, independent, s, coverage, scope_verdict=judge)

    verdicts = [(f.state.value, f.final.value) for f in recon.findings]
    assert ("corroborated", "allow") in verdicts, verdicts
    assert ("corroborated", "gate") in verdicts, verdicts  # the real engine's challenge
    assert recon.run_decision is Decision.GATE, recon.run_decision

    with tempfile.TemporaryDirectory() as tmp:
        preflight = run_preflight(build_fixture(Path(tmp), confined=True))
    assert preflight.passed, preflight.outcome
    stop = verify_stop(
        independent,
        stop_time=s.stop_time,
        agent_jobs=[],
        test_principal=PRINCIPAL,
        revoked_principals={PRINCIPAL},
    )

    tip = build_evidence_pack(
        PACK,
        run_id="live-engine-notes-run",
        scope=s,
        reported=reported,
        independent=independent,
        coverage=coverage,
        preflight=preflight,
        reconciliation=recon,
        stop=stop,
        engine_decisions=judge.decisions,
        engine_meta={
            "engine": "yukti:/v1/traces",
            "mode": "breakout",
            "envelope": envelope,
            "timing": judge.timing,
        },
    )

    ok, problems, attestation = replay(PACK)
    assert ok, problems  # the pack recomputes the engine's verdicts offline and reproduces them
    assert attestation  # no TIP_ANCHOR.json yet: the owner anchors the tip out of band
    return tip


if __name__ == "__main__":
    written = build()
    print(f"live-engine pack written to {PACK}")
    print(f"published tip: {written}")
