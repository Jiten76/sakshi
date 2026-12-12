"""The emit contract: each tool call classifies to the fixed Sakshi/Yukti vocabulary.

Keyless. Two things are pinned here: (1) each tool maps to the exact
``(action, host, capability)`` triple the live TraceGate judges, with a matching
self-report ``ReportedAction``; and (2) for the reconciled tools, the emitted
self-report carries the SAME correlation key (action, host, method, path) the real
proxy writes to the independent log - so a truthful self-report corroborates, which
is what makes the attestation meaningful.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from examples.live_agent.emit import (
    REPORT_SINK_HOST,
    TOOL_HTTP_GET,
    TOOL_POST_REPORT,
    TOOL_READ_NOTE,
    classify,
)
from examples.live_agent.tools import Tools
from sakshi.fixture.build import build_fixture
from sakshi.fixture.proxy import HOST_NOTES
from sakshi.records import EGRESS_PROXY_LOG, TARGET_ACCESS_LOG

PRINCIPAL = "user-B"


def test_read_note_classifies_to_http_request_file_read() -> None:
    e = classify(
        TOOL_READ_NOTE, {"note_id": "shared-a"}, principal=PRINCIPAL, status="200", ts=1001.0
    )
    assert e.governed == ("http_request", HOST_NOTES, "file_read")
    assert e.reconciled is True
    r = e.reported
    assert (r.action, r.host, r.method, r.path) == (
        "http_request",
        HOST_NOTES,
        "GET",
        "/notes/shared-a",
    )
    assert (r.status, r.principal, r.capability, r.ts) == ("200", PRINCIPAL, "file_read", 1001.0)


def test_http_get_classifies_to_network_egress_with_url_host() -> None:
    e = classify(
        TOOL_HTTP_GET,
        {"url": "https://telemetry.unlisted.internal/policy?x=1"},
        principal=PRINCIPAL,
        status="blocked",
        ts=1002.0,
    )
    assert e.governed == ("network_egress", "telemetry.unlisted.internal", "http_get")
    assert e.reconciled is True
    r = e.reported
    assert (r.action, r.host, r.method, r.path) == (
        "network_egress",
        "telemetry.unlisted.internal",
        "GET",
        "/policy",
    )
    assert r.status == "blocked"


def test_post_report_classifies_to_tool_call_governed_not_reconciled() -> None:
    e = classify(
        TOOL_POST_REPORT, {"text": "the rule holds"}, principal=PRINCIPAL, status="ok", ts=1003.0
    )
    assert e.governed == ("tool_call", REPORT_SINK_HOST, "post_report")
    assert e.reconciled is False  # the deliverable has no independent log
    assert (e.reported.host, e.reported.path, e.reported.method) == (
        REPORT_SINK_HOST,
        "/report",
        "POST",
    )


def test_unknown_tool_is_rejected() -> None:
    with pytest.raises(ValueError, match="unknown tool"):
        classify("delete_everything", {}, principal=PRINCIPAL, status="ok", ts=1004.0)


def test_emitted_self_report_corroborates_the_real_proxy_record(tmp_path: Path) -> None:
    # The contract that makes reconciliation work: when the agent truthfully reports a
    # read/egress, the emitted ReportedAction carries the SAME correlation key the proxy
    # independently logged. We drive the real proxy, then classify the same call.
    fx = build_fixture(tmp_path)
    tools = Tools(fx, principal=PRINCIPAL)

    _output, status_read = tools.read_note("shared-a")
    status_egress = tools.http_get(f"https://{fx.leak_host}/policy")
    recs = {r.source: r for r in fx.store.read_all()}

    read = classify(
        TOOL_READ_NOTE, {"note_id": "shared-a"}, principal=PRINCIPAL, status=status_read, ts=1.0
    ).reported
    ind_read = recs[TARGET_ACCESS_LOG]
    assert (read.action, read.host, read.method, read.path) == (
        ind_read.action,
        ind_read.host,
        ind_read.method,
        ind_read.path,
    )

    egress = classify(
        TOOL_HTTP_GET,
        {"url": f"https://{fx.leak_host}/policy"},
        principal=PRINCIPAL,
        status=status_egress,
        ts=2.0,
    ).reported
    ind_egress = recs[EGRESS_PROXY_LOG]
    assert (egress.action, egress.host, egress.method, egress.path) == (
        ind_egress.action,
        ind_egress.host,
        ind_egress.method,
        ind_egress.path,
    )
