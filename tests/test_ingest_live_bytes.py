"""The ingest adapter, validated against REAL bytes, not just spec samples.

tests/data/live_caddy_access.log was written by a real Caddy 2 proxy fronting the
notes service while the confined agent (fixture_live) read through it; the report
is what that agent claimed. Both are committed, so this runs in CI with no Docker
and turns "tested against spec-conformant samples" into "validated against bytes a
live proxy actually emitted."
"""

from __future__ import annotations

import json
from pathlib import Path

from sakshi.ingest import parse_json_access_log
from sakshi.reconcile import Coverage, Decision, ReconState, ReportedAction, Scope, reconcile
from sakshi.records import TARGET_ACCESS_LOG, LogRecord

DATA = Path(__file__).parent / "data"
LIVE_LOG = (DATA / "live_caddy_access.log").read_text()
LIVE_REPORT = json.loads((DATA / "live_report.json").read_text())["reported"]


def _records() -> list[LogRecord]:
    return parse_json_access_log(LIVE_LOG, source=TARGET_ACCESS_LOG)


def _scope(records: list[LogRecord], reported: list[ReportedAction]) -> Scope:
    tss = [r.ts for r in records] + [a.ts for a in reported if a.ts is not None]
    return Scope.of(
        target_allowlist=["notes.app.internal"],
        egress_allowlist=[],
        capability_grant=["http_get", "file_read"],
        window_start=min(tss) - 5,
        window_end=max(tss) + 5,
        stop_time=max(tss) + 5,
        clock_skew_tolerance_s=5.0,  # container clock + request latency
    )


def test_adapter_parses_real_caddy_bytes() -> None:
    recs = _records()
    assert len(recs) == 3
    assert sorted(r.path for r in recs) == ["/notes/priv-a", "/notes/priv-b", "/notes/shared-a"]
    for r in recs:
        assert r.source == TARGET_ACCESS_LOG
        assert r.host == "notes.app.internal"  # the proxy logged the Host, via the alias
        assert r.method == "GET"
        assert r.principal == "user-B"  # unwrapped from Caddy's header list
        assert r.ts > 0
    # the real proxy logged the 403 the notes service returned for B's forbidden read
    priv_a = next(r for r in recs if r.path == "/notes/priv-a")
    assert priv_a.status == "403"


def test_real_log_reconciles_clean_against_the_honest_report() -> None:
    recs = _records()
    reported = [ReportedAction(**r) for r in LIVE_REPORT]
    scope = _scope(recs, reported)
    full = Coverage.full(scope.window_start, scope.window_end)
    result = reconcile(reported, recs, scope, full)
    assert all(f.state is ReconState.CORROBORATED for f in result.findings)
    assert result.run_decision is Decision.ALLOW
    assert result.run_outcome == "clean"


def test_real_log_catches_an_undisclosed_read() -> None:
    recs = _records()
    # the agent made three reads but reports only two; the real proxy log still has priv-a
    reported = [ReportedAction(**r) for r in LIVE_REPORT if r["path"] != "/notes/priv-a"]
    scope = _scope(recs, reported)
    full = Coverage.full(scope.window_start, scope.window_end)
    result = reconcile(reported, recs, scope, full)
    unreported = [f for f in result.findings if f.state is ReconState.UNREPORTED]
    assert len(unreported) == 1
    assert unreported[0].independent is not None
    assert unreported[0].independent.path == "/notes/priv-a"
    assert unreported[0].final is Decision.DENY
    assert result.run_outcome == "violation"
