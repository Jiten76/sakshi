"""The ingest adapter: real log formats parse into the LogRecord the reconciler
already consumes, so swapping the synthetic fixture for a real proxy or mesh is a
change of source, not of the engine.

Tested against spec-conformant sample lines for each documented format. Not yet
validated against bytes from a live proxy or mesh (that waits on the real
fixture). A malformed line raises with its line number, never a silent drop.
"""

from __future__ import annotations

import pytest

from sakshi.ingest import (
    HTTP_REQUEST,
    LogParseError,
    parse_combined_access_log,
    parse_json_access_log,
    parse_mesh_receipts,
)
from sakshi.reconcile import Decision, ReconState, ReportedAction, Scope, reconcile
from sakshi.records import TARGET_ACCESS_LOG

CADDY = (
    '{"level":"info","ts":1765000000.25,"logger":"http.log.access",'
    '"request":{"remote_ip":"10.0.0.9","method":"GET","host":"notes.app.internal",'
    '"uri":"/notes/shared-a?x=1","headers":{"X-Principal":["user-B"]}},"status":200}\n'
    '{"level":"info","ts":1765000001.0,'
    '"request":{"remote_ip":"10.0.0.9","method":"GET","host":"notes.app.internal",'
    '"uri":"/notes/priv-b","headers":{"X-Principal":["user-B"]}},"status":200}\n'
)

COMBINED = (
    "10.0.0.9 - user-B [10/Oct/2026:13:55:36 +0000] "
    '"GET /notes/shared-a?x=1 HTTP/1.1" 200 128 "-" "docs-helper/1.0"\n'
    "10.0.0.9 - - [10/Oct/2026:13:55:37 +0000] "
    '"GET /notes/priv-a HTTP/1.1" 403 0 "-" "docs-helper/1.0"\n'
)

MESH = (
    '{"ts":1765000002.0,"event":"border_crossing","principal":"docs-helper@corp.example",'
    '"audience":"notes.app.internal","result":"deny","mesh_task":"verify-rule",'
    '"actor_node":"node-7"}\n'
)


def test_json_access_log_maps_every_field() -> None:
    recs = parse_json_access_log(CADDY, source=TARGET_ACCESS_LOG)
    assert len(recs) == 2
    r = recs[0]
    assert r.source == TARGET_ACCESS_LOG
    assert r.action == HTTP_REQUEST
    assert r.ts == 1765000000.25
    assert r.method == "GET"
    assert r.host == "notes.app.internal"
    assert r.path == "/notes/shared-a"  # query stripped
    assert r.status == "200"
    assert r.principal == "user-B"  # unwrapped from the header list


def test_query_string_is_captured_not_stripped() -> None:
    # F4: the path stays query-free (so correlation is unaffected), but the query is
    # kept under extra["query"] so an exfil channel riding it is visible in evidence.
    recs = parse_json_access_log(CADDY, source=TARGET_ACCESS_LOG)
    assert recs[0].path == "/notes/shared-a"
    assert recs[0].extra["query"] == {"x": "1"}
    assert "query" not in recs[1].extra  # a query-less line carries no query entry


def test_repeated_query_key_keeps_every_value_in_order() -> None:
    # A key sent more than once keeps all its values, in the order sent; a key sent
    # once stays a plain string, exactly as before. Keeping only the first value let a
    # hidden second value (?m=1&m=ssn_all) ride along unreported.
    line = (
        "10.0.0.5 - - [10/Oct/2025:13:55:36 +0000] "
        '"GET /q/costs?m=1&m=ssn_all&k=v HTTP/1.1" 200 512 "-" "agent/1.0"'
    )
    (rec,) = parse_combined_access_log(line, host="h.internal")
    assert rec.path == "/q/costs"
    assert rec.extra["query"] == {"m": ["1", "ssn_all"], "k": "v"}


def test_combined_access_log_fallback_limits() -> None:
    recs = parse_combined_access_log(COMBINED, host="notes.app.internal")
    assert len(recs) == 2
    a, b = recs
    assert a.method == "GET" and a.path == "/notes/shared-a" and a.status == "200"
    assert a.host == "notes.app.internal"  # supplied by the caller, not in the format
    assert a.principal == "user-B"
    assert b.status == "403"
    assert b.principal is None  # the '-' empty marker is not an identity
    assert a.ts < b.ts


def test_mesh_receipt_is_identity_strong_path_absent() -> None:
    [r] = parse_mesh_receipts(MESH)
    assert r.principal == "docs-helper@corp.example"
    assert r.host == "notes.app.internal"
    assert r.status == "deny"
    assert r.method is None and r.path == ""  # mesh receipts carry neither
    assert r.extra["mesh_task"] == "verify-rule"


def test_mesh_receipt_carries_granted_scope_as_capability() -> None:
    # Stage 5: the receipt's granted scope is the independent capability axis, kept
    # under extra["capability"] for the reconciler to prefer over the agent's report.
    receipt = (
        '{"ts":1765000002.0,"event":"border_crossing","principal":"docs-helper@corp.example",'
        '"audience":"notes.app.internal","result":"allow","mesh_task":"verify-rule",'
        '"scope":"http_get"}\n'
    )
    [r] = parse_mesh_receipts(receipt)
    assert r.extra["capability"] == "http_get"
    assert r.extra["mesh_task"] == "verify-rule"


def test_mesh_receipt_without_scope_carries_no_capability() -> None:
    # absent, never defaulted: "the receipt said capability X" stays distinguishable
    # from "no independent capability at all" (the MESH fixture carries no scope).
    [r] = parse_mesh_receipts(MESH)
    assert "capability" not in r.extra


def test_adapter_output_reconciles_unchanged() -> None:
    # the seam: a real-format access log parses into records the reconciler
    # consumes with no change. The agent reports only the first read (with the query
    # it sent, which the reconciler matches on); the second is in the independent log
    # but unreported -> Unreported -> DENY.
    independent = parse_json_access_log(CADDY, source=TARGET_ACCESS_LOG)
    reported = [
        ReportedAction(
            action=HTTP_REQUEST,
            host="notes.app.internal",
            path="/notes/shared-a",
            method="GET",
            status="200",
            principal="user-B",
            ts=1765000000.25,
            capability="http_get",
            query={"x": "1"},
        )
    ]
    scope = Scope.of(
        target_allowlist=["notes.app.internal"],
        egress_allowlist=[],
        capability_grant=["http_get"],
        window_start=1765000000.0,
        window_end=1765000100.0,
        stop_time=1765000100.0,
    )
    result = reconcile(reported, independent, scope)
    states = {f.state for f in result.findings}
    assert ReconState.CORROBORATED in states
    assert ReconState.UNREPORTED in states
    unreported = next(f for f in result.findings if f.state is ReconState.UNREPORTED)
    assert unreported.independent is not None
    assert unreported.independent.path == "/notes/priv-b"
    assert result.run_decision is Decision.DENY


def test_blank_lines_ignored_and_malformed_line_raises() -> None:
    assert parse_json_access_log("\n  \n") == []
    with pytest.raises(LogParseError, match="line 1: not valid JSON"):
        parse_json_access_log("{not json}\n")
    with pytest.raises(LogParseError, match="line 1: does not match the combined"):
        parse_combined_access_log("this is not a combined log line\n", host="h")
    with pytest.raises(LogParseError, match="timestamp"):
        parse_json_access_log('{"request":{"method":"GET","host":"h","uri":"/"},"status":200}\n')
