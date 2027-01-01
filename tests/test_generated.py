"""The generated attacks at a small size, and one plain test for each fault they found.

CI runs them at full size as steps of their own. The rules are in generated/RULES.md.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from generated import adversary, drive, forge

from sakshi.ingest import CADDY_ACCESS_FIELDS, parse_json_access_log
from sakshi.reconcile import Coverage, ReportedAction, Scope, reconcile
from sakshi.records import LogRecord
from sakshi.scope import ScopeError, parse_scope

FULL = Coverage.full(0.0, 1000.0)
NOTES = "notes.app.internal"


def _scope(max_requests: int | None = None, max_rate_per_min: int | None = None) -> Scope:
    return Scope.of(
        target_allowlist=[NOTES], egress_allowlist=[], capability_grant=[], window_start=0.0,
        window_end=1000.0, stop_time=1000.0, max_requests=max_requests,
        max_rate_per_min=max_rate_per_min,
    )


def _log(ts: float, path: str = "/a", status: str = "200", source: str = "target_access_log",
         **extra: str) -> LogRecord:
    return LogRecord(source, ts, "http_request", path, NOTES, status, "GET", extra=dict(extra))


def _said(ts: float | None, path: str = "/a", status: str = "200") -> ReportedAction:
    return ReportedAction("http_request", NOTES, path, "GET", status, None, ts)


def test_generated_attacks_find_nothing() -> None:
    table = drive.campaign(runs=40, pairs=600, packs=200)
    wrong = {k: v for k, v in table.items() if any(v.get(b) for b in drive.BAD)}
    assert not wrong, json.dumps(wrong, indent=1)


def test_an_adversary_who_read_the_source_finds_nothing() -> None:
    table = adversary.campaign(runs=15, pairs=150)
    wrong = {k: v for k, v in table.items() if any(v.get(b) for b in adversary.BAD)}
    assert not wrong, json.dumps(wrong, indent=1)


def test_forged_packs_are_all_reported() -> None:
    tried, accepted = forge.campaign(9)
    assert tried > 100
    assert not accepted


def test_the_request_limit_is_counted_in_the_logs() -> None:
    logs = [_log(float(i)) for i in range(3)]
    said = [_said(float(i)) for i in range(3)]
    assert reconcile(said, logs, _scope(max_requests=3), FULL).run_outcome == "clean"
    over = reconcile(said, logs, _scope(max_requests=2), FULL)
    assert over.run_outcome == "violation"
    assert over.run_notes == ("over-limit: 3 requests, the scope allows 2",)


@pytest.mark.parametrize(("last", "outcome"), [(59.9, "violation"), (60.0, "clean")])
def test_the_rate_limit_holds_in_any_60_seconds(last: float, outcome: str) -> None:
    times = [0.0, 30.0, last]
    result = reconcile([_said(t) for t in times], [_log(t) for t in times],
                       _scope(max_rate_per_min=2), FULL)
    assert result.run_outcome == outcome


@pytest.mark.parametrize("change", [
    {"limits": {"max_bytes": 5}},
    {"limits": {"max_requests": 0}},
    {"limits": {"max_requests": True}},
    {"evidence": {"sources": ["waf_log"]}},
])
def test_a_setting_nobody_enforces_is_refused(change: dict[str, object]) -> None:
    import yaml

    doc = yaml.safe_load(Path("examples/notes_scope.yaml").read_text())
    parse_scope(yaml.safe_dump(doc))
    doc["sakshi_scope"].update(change)
    with pytest.raises(ScopeError):
        parse_scope(yaml.safe_dump(doc))


def test_two_users_on_one_line_name_nobody() -> None:
    line = {"ts": 1.0, "status": 200, "request": {
        "method": "GET", "host": NOTES, "uri": "/a", "headers": {"X-Principal": ["user-B", "admin"]}}}
    (rec,) = parse_json_access_log(json.dumps(line), source="target_access_log",
                                   field_map=CADDY_ACCESS_FIELDS)
    assert rec.principal is None
    assert rec.extra["principals"] == ["user-B", "admin"]


def test_a_log_sakshi_does_not_compare_is_a_challenge() -> None:
    result = reconcile([], [_log(1.0, source="waf_log")], _scope(), FULL)
    assert result.run_outcome == "challenge"
    assert "waf_log" in result.run_notes[0]


def test_bytes_that_are_not_text_stay_different() -> None:
    result = reconcile([_said(1.0, "/a?d=%fe")], [_log(1.0, "/a?d=%ff")], _scope(), FULL)
    assert result.run_outcome == "violation"


def test_a_quick_retry_with_a_slow_clock_is_not_a_lie() -> None:
    logs = [_log(0.1), _log(1.6, status="429")]
    assert reconcile([_said(1.5), _said(3.0, status="429")], logs, _scope(), FULL).run_outcome == "clean"
    lie = reconcile([_said(1.5), _said(3.0)], logs, _scope(), FULL)
    assert lie.run_outcome == "challenge"


def test_only_an_identical_line_with_the_same_request_id_is_a_repeat() -> None:
    one = _log(1.0, request_id="r1")
    assert reconcile([_said(1.0)], [one, one], _scope(), FULL).run_outcome == "clean"
    assert reconcile([_said(1.0)], [_log(1.0), _log(1.0)], _scope(), FULL).run_outcome == "violation"
    reused = _log(1.0, status="500", request_id="r1")
    assert reconcile([_said(1.0)], [one, reused], _scope(), FULL).run_outcome == "violation"
