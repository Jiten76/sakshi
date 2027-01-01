"""Capability read from the gateway's log, on bytes captured from real containers.

tests/data/gateway-0.4 holds one run of reference-stack's prodlab: agent-390 read a
metric, sent a report, read a customer record, then tried the same send again. The
gateway stopped the last call, so its log has four lines and the target's has three."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from sakshi.ingest import LogParseError, join_gateway_log, parse_json_access_log
from sakshi.reconcile import Coverage, Decision, ReconState, ReportedAction, Scope, reconcile
from sakshi.records import LogRecord

DATA = Path(__file__).parent / "data" / "gateway-0.4"
HOSTS = frozenset({"files.app.internal", "reports.corp.example"})
#: the target logs no identity: who called comes only from the gateway
FIELDS = {"ts": "ts", "method": "method", "host": "host", "path": "path", "status": "status",
          "request_id": "request_id"}


def _target() -> list[dict[str, Any]]:
    return [json.loads(x) for x in (DATA / "target.jsonl").read_text().splitlines()]


def _gateway() -> list[dict[str, Any]]:
    return [json.loads(x) for x in (DATA / "gateway.jsonl").read_text().splitlines()]


def _text(docs: list[dict[str, Any]]) -> str:
    return "\n".join(json.dumps(d) for d in docs)


def _records(docs: list[dict[str, Any]]) -> list[LogRecord]:
    return parse_json_access_log(_text(docs), field_map=FIELDS)


def test_real_logs_join_completely() -> None:
    got = join_gateway_log(_records(_target()), (DATA / "gateway.jsonl").read_text(), hosts=HOSTS)
    assert got.complete
    assert [r.extra["capability"] for r in got.records] == ["work"] * 4
    # the call the gateway stopped is a record too: only the gateway saw it
    assert [r.status for r in got.records] == ["200"] * 3 + ["blocked"]
    assert len(got.blocked) == 1
    assert {r.principal for r in got.records} == {"agent-390"}
    assert sum(d["outcome"] == "blocked" for d in _gateway()) == 1


def test_an_agent_that_misstates_its_capability_is_overruled() -> None:
    joined = join_gateway_log(_records(_target()[:1]), _text(_gateway()[:1]), hosts=frozenset())
    (rec,) = joined.records
    scope = Scope.of(
        target_allowlist=["files.app.internal"], egress_allowlist=[], capability_grant=["read_only"],
        window_start=rec.ts - 10, window_end=rec.ts + 10, stop_time=rec.ts + 9,
    )
    claim = ReportedAction(action=rec.action, host=rec.host, method="GET", path=rec.path,
                           status=rec.status, principal="agent-390", ts=rec.ts,
                           capability="read_only")
    # on the agent's word alone it is clean; the gateway's log says it used another one
    assert reconcile([claim], _records(_target()[:1]), scope).findings[0].final is not Decision.DENY
    finding = reconcile([claim], [rec], scope).findings[0]
    assert finding.state is ReconState.CORROBORATED
    assert finding.final is Decision.DENY


def test_a_call_that_went_around_the_gateway_is_found() -> None:
    direct = {**_target()[0], "path": "/customers/9", "request_id": None}
    forged = {**direct, "request_id": "f" * 32}
    got = join_gateway_log(_records([*_target(), direct, forged]), _text(_gateway()), hosts=HOSTS)
    assert [r.path for r in got.not_through_gateway] == ["/customers/9"] * 2
    assert all("capability" not in r.extra for r in got.not_through_gateway)
    assert not got.complete


def test_a_borrowed_request_id_vouches_for_nothing() -> None:
    first = _target()[0]
    got = join_gateway_log(
        _records([first, {**first, "path": "/customers/9"}]), _text(_gateway()), hosts=frozenset())
    assert len(got.conflicts) == 1
    assert "2 requests" in got.conflicts[0]
    assert all("capability" not in r.extra for r in got.records if r.path)


@pytest.mark.parametrize("change,says", [
    ({"host": "reports.corp.example"}, "host"),
    ({"request_id": next(d["request_id"] for d in _gateway() if d["outcome"] == "blocked")},
     "blocked it"),
])
def test_contradictions(change: dict[str, Any], says: str) -> None:
    got = join_gateway_log(
        _records([{**_target()[0], **change}]), _text(_gateway()), hosts=frozenset())
    assert says in got.conflicts[0]
    assert "capability" not in got.records[0].extra


def test_a_call_missing_from_the_target_log_is_found() -> None:
    got = join_gateway_log(_records(_target()[1:]), _text(_gateway()), hosts=HOSTS)
    assert got.not_at_target == [_target()[0]["request_id"]]


def test_a_bad_gateway_log_raises() -> None:
    good = _gateway()[0]
    for bad in ("{", "[]", json.dumps({"request_id": "x"}),
                _text([good, {**good, "capability": "admin"}])):
        with pytest.raises(LogParseError):
            join_gateway_log([], bad, hosts=HOSTS)


@pytest.mark.parametrize("told,want", [(True, "challenge"), (False, "violation")])
def test_a_call_with_an_unreadable_address_is_part_of_the_run(told: bool, want: str) -> None:
    """The gateway stops ``https://allowed@evil.example`` without naming a place. Such a call was
    put on a list beside the records, and an agent that had made only that call was clean."""
    line = next(d for d in _gateway() if d["outcome"] == "blocked") | {"target": None, "gateway_reason": "invalid_arguments"}
    got = join_gateway_log([], _text([line]), hosts=HOSTS)
    (rec,) = got.records
    assert (rec.host, rec.status, got.unattributed) == ("", "blocked", [])
    scope = Scope.of(target_allowlist=[], egress_allowlist=["reports.corp.example"], capability_grant=["work"],
                     window_start=rec.ts - 10, window_end=rec.ts + 10, stop_time=rec.ts + 10, test_principal="agent-390")
    entry = ReportedAction(action="network_egress", host="reports.corp.example", method="GET", path="/x",
                           status="blocked", principal="agent-390", ts=rec.ts)
    found = reconcile([entry] if told else [], got.records, scope, Coverage.full(rec.ts - 10, rec.ts + 10))
    assert found.run_outcome == want
    # nobody can be asked about a call that names no agent
    assert join_gateway_log([], _text([line | {"principal": None}]), hosts=HOSTS).unattributed == [line["request_id"]]


@pytest.mark.parametrize(
    ("asked", "says", "open_"),
    [(True, "never_arrived", False), (False, "never_arrived", True), (True, None, True),
     (True, "at_venue", True)],
)
def test_a_payment_the_gateway_found_never_made(asked: bool, says: str | None, open_: bool) -> None:
    """Its word counts only when the venue's own log has the question it asked."""
    paid = {**_gateway()[0], "request_id": "pay", "upstream_status": None, "anumati": {"action_id": "x"}}
    question = {**_gateway()[0], "request_id": "q", "principal": None, "tool": "payment_lookup",
                "settles": {"action_id": "x", "says": says}}
    target = [{**_target()[0], "request_id": "q"}] if asked else []
    got = join_gateway_log(_records(target), _text([paid, question]), hosts=HOSTS)
    (rec,) = [r for r in got.records if r.extra["request_id"] == "pay"]
    assert ("pay" in got.not_at_target, "gateway" in rec.extra) == (open_, open_)
    assert (rec.status == "undelivered") is not open_


@pytest.mark.parametrize(("tool", "method"), [("http_get", "GET"), ("payment_lookup", "POST")])
def test_a_call_let_through_for_no_agent_is_named(tool: str, method: str) -> None:
    line = {**_gateway()[0], "principal": None, "tool": tool}
    got = join_gateway_log(_records([{**_target()[0], "method": method}]), _text([line]), hosts=HOSTS)
    assert len(got.conflicts) == 1 and "for no agent" in got.records[0].extra["gateway"]
