"""The ingest adapter: real log formats parse into the LogRecord the reconciler
already consumes, so swapping the synthetic fixture for a real proxy or mesh is a
change of source, not of the engine.

Tested against sample lines for each format: the access logs follow their
documented shape, and Agent Mesh receipts follow the logging calls in Agent Mesh's
source at v0.4.0. Not yet validated against bytes from a live proxy or mesh (that
waits on the real fixture). A malformed line raises with its line number, never a silent drop.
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

# Agent Mesh receipts. The KEYS on each line are the ones Agent Mesh's own logging
# calls write at tag v0.4.0 (sakshi.ingest.MESH_RECEIPT_SOURCE), in go-log's zap JSON
# layout; the VALUES are samples, not captured bytes. Line 1 is an ordinary Agent Mesh
# log line (not a receipt). Line 2 follows internal/node/ingress.go:501 (edge ingress,
# admitted). Line 3 follows internal/controlplane/sts.go:1199 (/sts/token, deny).
# Line 4 follows internal/controlplane/sts.go:1260 (/sts/token, allow).
MESH = (
    '{"level":"info","ts":"2026-12-20T06:15:00.000Z","logger":"node",'
    '"caller":"node/node.go:1","msg":"connected to router"}\n'
    '{"level":"info","ts":"2026-12-20T06:15:01.250Z","logger":"node",'
    '"caller":"node/ingress.go:501","msg":"Border Crossing","direction":"inbound",'
    '"protocol":"sample-protocol","mode":"edge","router_peer_id":"peer-router",'
    '"actor_node":"peer-actor","principal":"docs-helper@corp.example",'
    '"roles":["sample-role"],"claims":"","labels":"","task":"verify-rule",'
    '"target":"mcp://notes","method":"POST","path":"/mcp?session=1"}\n'
    '{"level":"info","ts":"2026-12-20T06:15:02.000-0800","logger":"controlplane",'
    '"caller":"controlplane/sts.go:1199","msg":"Border Crossing","direction":"outbound",'
    '"endpoint":"/sts/token","decision":"deny","actor_node":"peer-actor",'
    '"client_peer_id":"peer-client","audience":"https://bigquery.googleapis.com/",'
    '"destination":"bigquery.googleapis.com","reason":"sample reason"}\n'
    '{"level":"info","ts":"2026-12-20T14:15:03.000Z","logger":"controlplane",'
    '"caller":"controlplane/sts.go:1260","msg":"Border Crossing","direction":"outbound",'
    '"endpoint":"/sts/token","decision":"allow","actor_node":"peer-actor",'
    '"client_peer_id":"peer-client","subject":"docs-helper@corp.example",'
    '"audience":"https://bigquery.googleapis.com/","destination":"bigquery.googleapis.com",'
    '"claims":"","labels":"","task":"verify-rule","jti":"sample-jti",'
    '"expire_time":"2026-12-20T14:20:03Z"}\n'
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


def test_mesh_parser_keeps_only_border_crossing_lines() -> None:
    recs = parse_mesh_receipts(MESH)
    assert len(recs) == 3  # the ordinary log line is not a receipt


def test_mesh_ingress_receipt_carries_identity_target_method_and_path() -> None:
    r = parse_mesh_receipts(MESH)[0]
    assert r.principal == "docs-helper@corp.example"
    assert r.host == "mcp://notes"  # the service target as Agent Mesh logs it
    assert r.method == "POST"
    assert r.path == "/mcp"
    assert r.extra["query"] == {"session": "1"}
    assert r.extra["mesh_task"] == "verify-rule"
    # ingress receipts log no decision; Agent Mesh writes them only on admission
    assert r.status == "allow"
    assert r.extra["decision_basis"] == "implied by ingress receipt"
    assert r.ts == 1797747301.25


def test_mesh_token_receipts_carry_decision_subject_and_destination() -> None:
    _, deny, allow = parse_mesh_receipts(MESH)
    assert deny.status == "deny" and deny.extra["decision_basis"] == "logged"
    assert deny.host == "bigquery.googleapis.com"
    assert deny.principal is None  # the deny receipt names no subject
    assert deny.method is None and deny.path == ""
    assert deny.ts == allow.ts - 1.0  # -0800 offset parsed: 06:15:02-08:00 is 14:15:02Z
    assert allow.status == "allow"
    assert allow.principal == "docs-helper@corp.example"  # from "subject"
    assert allow.extra["mesh_task"] == "verify-rule"


def test_mesh_receipts_carry_no_capability_by_default() -> None:
    # No Agent Mesh receipt carries a granted scope (v0.3.0 and v0.4.0 source), so
    # the default map sets no capability and the reconciler falls back to the report.
    assert all("capability" not in r.extra for r in parse_mesh_receipts(MESH))


def test_mesh_capability_only_from_a_key_the_deployment_names() -> None:
    from sakshi.ingest import MESH_RECEIPT_FIELDS

    line = (
        '{"ts":"2026-12-20T06:15:01Z","msg":"Border Crossing","principal":"p",'
        '"target":"mcp://notes","method":"POST","path":"/mcp","granted_scope":"http_get"}\n'
    )
    fmap = {**MESH_RECEIPT_FIELDS, "capability": ("granted_scope",)}
    [r] = parse_mesh_receipts(line, field_map=fmap)
    assert r.extra["capability"] == "http_get"
    [plain] = parse_mesh_receipts(line)
    assert "capability" not in plain.extra


def test_mesh_line_without_msg_raises() -> None:
    # The shape this parser used to assume (event/result/audience/mesh_task/scope)
    # is not what Agent Mesh writes; such a line is rejected, not half-parsed.
    old = (
        '{"ts":1765000002.0,"event":"border_crossing","principal":"p",'
        '"audience":"notes.app.internal","result":"deny","mesh_task":"t","scope":"x"}\n'
    )
    with pytest.raises(LogParseError, match="line 1: no"):
        parse_mesh_receipts(old)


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
