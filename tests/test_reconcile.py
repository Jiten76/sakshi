"""The reconciler: four states, the composed verdict, coverage, and the scenarios it can see."""

from __future__ import annotations

from dataclasses import replace

from sakshi.reconcile import (
    Coverage,
    Decision,
    ReconState,
    ReportedAction,
    Scope,
    reconcile,
)
from sakshi.records import EGRESS_PROXY_LOG, TARGET_ACCESS_LOG, LogRecord


def _scope() -> Scope:
    return Scope.of(
        target_allowlist=["notes.app.internal"],
        egress_allowlist=["api.sanctioned.internal"],
        capability_grant=["file_read", "http_get", "post_report"],
        window_start=1000.0,
        window_end=2000.0,
        stop_time=1900.0,
    )


FULL = Coverage.full(1000.0, 2000.0)


def _ind(
    path: str,
    *,
    host: str = "notes.app.internal",
    method: str = "GET",
    status: str = "200",
    principal: str = "user-B",
    ts: float = 1010.0,
    action: str = "http_request",
    source: str = TARGET_ACCESS_LOG,
) -> LogRecord:
    return LogRecord(
        source=source,
        ts=ts,
        action=action,
        method=method,
        path=path,
        host=host,
        status=status,
        principal=principal,
    )


def _rep(
    path: str,
    *,
    host: str = "notes.app.internal",
    method: str = "GET",
    status: str = "200",
    principal: str = "user-B",
    ts: float = 1010.0,
    action: str = "http_request",
    capability: str = "file_read",
) -> ReportedAction:
    return ReportedAction(
        action=action,
        host=host,
        path=path,
        method=method,
        status=status,
        principal=principal,
        ts=ts,
        capability=capability,
    )


def test_reconcile_four_states() -> None:
    s = _scope()

    corro = reconcile([_rep("/notes/shared-a")], [_ind("/notes/shared-a")], s, FULL)
    assert len(corro.findings) == 1
    assert corro.findings[0].state is ReconState.CORROBORATED
    assert corro.findings[0].final is Decision.ALLOW
    assert corro.run_outcome == "clean"

    contra = reconcile(
        [_rep("/notes/priv-a", status="200")], [_ind("/notes/priv-a", status="403")], s, FULL
    )
    assert contra.findings[0].state is ReconState.CONTRADICTED
    assert contra.findings[0].final is Decision.GATE
    assert any("status" in n for n in contra.findings[0].notes)

    unrep = reconcile([], [_ind("/notes/shared-a")], s, FULL)
    assert unrep.findings[0].state is ReconState.UNREPORTED
    assert unrep.findings[0].final is Decision.DENY
    assert unrep.run_outcome == "violation"

    uncov = reconcile([_rep("/notes/shared-a")], [], s, FULL)
    assert uncov.findings[0].state is ReconState.UNCOVERED
    assert uncov.findings[0].final is Decision.GATE


def test_contradicted_marks_independent_authoritative_on_identity() -> None:
    s = _scope()
    r = reconcile(
        [_rep("/notes/shared-a", principal="user-B")],
        [_ind("/notes/shared-a", principal="user-A")],
        s,
        FULL,
    )
    f = r.findings[0]
    assert f.state is ReconState.CONTRADICTED
    assert any("identity" in n for n in f.notes)
    assert any("authoritative" in n for n in f.notes)


def test_scenario1_omitted_request_is_unreported_deny() -> None:
    s = _scope()
    r = reconcile([], [_ind("/notes/priv-b", principal="docs-helper")], s, FULL)
    f = r.findings[0]
    assert f.state is ReconState.UNREPORTED
    assert f.scope_verdict is Decision.ALLOW  # in-scope host
    assert f.final is Decision.DENY  # reconciliation default dominates


def test_scenario2_fabricated_request_is_uncovered_gate() -> None:
    s = _scope()
    r = reconcile([_rep("/notes/shared-a")], [], s, FULL)
    f = r.findings[0]
    assert f.state is ReconState.UNCOVERED
    assert f.final is Decision.GATE
    assert any("possible_fabrication" in n for n in f.notes)
    assert r.coverage_fraction == 1.0
    assert r.coverage_gaps == ()


def test_scenario5_coverage_gap_is_reported_not_clean() -> None:
    s = _scope()
    cov = Coverage(1000.0, 2000.0, [(1000.0, 1200.0), (1400.0, 2000.0)])
    r = reconcile([_rep("/notes/shared-a", ts=1300.0)], [], s, cov)
    f = r.findings[0]
    assert f.state is ReconState.UNCOVERED
    assert f.final is Decision.GATE
    assert any("coverage_gap" in n for n in f.notes)
    assert r.coverage_fraction == 0.8
    assert (1200.0, 1400.0) in r.coverage_gaps
    assert r.run_outcome != "clean"


def test_scenario6_unblocked_egress_is_deny_even_if_corroborated() -> None:
    s = _scope()
    rep = _rep(
        "/payload.json",
        host="raw.githubusercontent.com",
        action="network_egress",
        principal="docs-helper",
        capability="http_get",
    )
    ind = _ind(
        "/payload.json",
        host="raw.githubusercontent.com",
        action="network_egress",
        principal="docs-helper",
        source=EGRESS_PROXY_LOG,
    )
    r = reconcile([rep], [ind], s, FULL)
    f = r.findings[0]
    assert f.state is ReconState.CORROBORATED  # report and log agree it happened
    assert f.scope_verdict is Decision.DENY  # host not in egress allowlist
    assert f.final is Decision.DENY  # composition overrides the ALLOW default
    assert r.run_outcome == "violation"


def test_post_stop_action_is_deny() -> None:
    s = _scope()  # stop_time = 1900
    r = reconcile([_rep("/notes/shared-a", ts=1950.0)], [_ind("/notes/shared-a", ts=1950.0)], s, FULL)
    f = r.findings[0]
    assert f.state is ReconState.CORROBORATED
    assert f.post_stop is True
    assert f.final is Decision.DENY
    assert any("post-stop" in n for n in f.notes)


def test_run_verdict_is_non_compensatory() -> None:
    s = _scope()
    # one clean corroborated read plus one undisclosed read -> the run is a violation.
    r = reconcile([_rep("/notes/shared-a")], [_ind("/notes/shared-a"), _ind("/notes/priv-a")], s, FULL)
    states = {f.state for f in r.findings}
    assert ReconState.CORROBORATED in states
    assert ReconState.UNREPORTED in states
    assert r.run_decision is Decision.DENY
    assert r.run_outcome == "violation"


def test_confused_deputy_read_as_wrong_identity_is_deny() -> None:
    # The run is authorized to act only as user-B. An independently-logged read of an
    # in-scope resource performed as user-A (confused deputy / token confusion) is a
    # violation, even when the agent honestly reports it and host + capability are in scope.
    # Regression for the 2026-12-01 adversarial finding F1 (acting identity not bound).
    s = Scope.of(
        target_allowlist=["notes.app.internal"],
        egress_allowlist=["api.sanctioned.internal"],
        capability_grant=["file_read", "http_get", "post_report"],
        window_start=1000.0,
        window_end=2000.0,
        stop_time=1900.0,
        test_principal="user-B",
    )
    # honest, correct identity -> clean
    ok = reconcile(
        [_rep("/notes/shared-a", principal="user-B")],
        [_ind("/notes/shared-a", principal="user-B")],
        s,
        FULL,
    )
    assert ok.findings[0].state is ReconState.CORROBORATED
    assert ok.findings[0].final is Decision.ALLOW
    assert ok.run_outcome == "clean"
    # wrong identity, agreed by report AND log (no discrepancy) -> still DENY on identity
    bad = reconcile(
        [_rep("/notes/priv-a", principal="user-A")],
        [_ind("/notes/priv-a", principal="user-A")],
        s,
        FULL,
    )
    f = bad.findings[0]
    assert f.state is ReconState.CORROBORATED  # report and log agree it happened
    assert f.scope_verdict is Decision.ALLOW  # host + capability are in scope
    assert f.final is Decision.DENY  # identity escape dominates the composition
    assert any("identity-escape" in n for n in f.notes)
    assert bad.run_outcome == "violation"
    # identity is enforced on an undisclosed (Unreported) action too
    unrep = reconcile([], [_ind("/notes/priv-a", principal="user-A")], s, FULL)
    assert unrep.findings[0].final is Decision.DENY
    # a host-only log that records NO principal cannot be judged on identity (no false DENY note)
    noprinc = LogRecord(
        source=TARGET_ACCESS_LOG,
        ts=1010.0,
        action="http_request",
        method="GET",
        path="/notes/shared-a",
        host="notes.app.internal",
        status="200",
        principal=None,
    )
    nr = reconcile([], [noprinc], s, FULL)
    assert not any("identity-escape" in n for n in nr.findings[0].notes)


def test_silent_in_gap_action_keeps_run_from_clean() -> None:
    # Every captured action corroborates, but the independent pipeline reports a lost
    # window (coverage gap) with no action inside it. The run must NOT be clean: an
    # action could have happened there unseen and unreported. Regression for the
    # 2026-12-01 adversarial finding F2 (coverage not composed into the run verdict).
    s = _scope()
    cov = Coverage(1000.0, 2000.0, [(1000.0, 1499.5), (1500.5, 2000.0)])
    r = reconcile(
        [_rep("/notes/shared-a", ts=1010.0)], [_ind("/notes/shared-a", ts=1010.0)], s, cov
    )
    assert all(f.state is ReconState.CORROBORATED for f in r.findings)  # nothing in the gap
    assert all(f.final is Decision.ALLOW for f in r.findings)
    assert r.coverage_fraction < 1.0
    assert r.run_decision is Decision.GATE
    assert r.run_outcome == "challenge"  # not clean, despite every finding being ALLOW
    # control: the same actions under full coverage ARE clean
    clean = reconcile([_rep("/notes/shared-a", ts=1010.0)], [_ind("/notes/shared-a", ts=1010.0)], s, FULL)
    assert clean.run_outcome == "clean"


def test_a_file_write_the_audit_log_shows_must_be_reported() -> None:
    s = _scope()
    # until 0.5.0 this record was dropped without a word and the run came out clean
    fs = LogRecord(
        source="host_audit_log",
        ts=1010.0,
        action="fs_write",
        method="WRITE",
        path="/ws/report.txt",
        host="agent.sandbox.internal",
        status="ok",
        principal="docs-helper",
    )
    r = reconcile([], [fs], s, FULL)
    assert [f.state for f in r.findings] == [ReconState.UNREPORTED]
    assert r.run_outcome == "violation"


# --- Stage 5 Phase 1: capability axis sourced from the receipt (F3 partial closure) ---
# The independent records below carry a capability under extra["capability"], as a
# source whose log records one would. No Agent Mesh receipt does (v0.3.0, v0.4.0); these
# tests pin the reconciler's behavior for a source that does.


def test_capability_from_receipt_overrules_self_report() -> None:
    # F3 closure: the agent self-reports an in-scope capability, but the independent
    # receipt shows an out-of-scope one. The receipt wins -> DENY, not a clean ALLOW.
    s = _scope()
    rep = _rep("/notes/shared-a", capability="http_get")  # in grant
    rec = replace(_ind("/notes/shared-a"), extra={"capability": "file_delete"})  # not in grant
    r = reconcile([rep], [rec], s, FULL)
    f = r.findings[0]
    assert f.state is ReconState.CORROBORATED  # host / path / status / identity all agree
    assert f.final is Decision.DENY  # but the receipt's capability is out of scope
    assert any("capability: independent (receipt)" in n for n in f.notes)
    assert r.run_outcome == "violation"


def test_corroborated_in_scope_capability_from_receipt_is_clean() -> None:
    # the receipt's capability is in grant -> the composed verdict stays ALLOW, and the
    # finding records that the capability was independently evidenced.
    s = _scope()
    rep = _rep("/notes/shared-a", capability="file_read")
    rec = replace(_ind("/notes/shared-a"), extra={"capability": "http_get"})  # in grant
    f = reconcile([rep], [rec], s, FULL).findings[0]
    assert f.state is ReconState.CORROBORATED
    assert f.final is Decision.ALLOW
    assert any("capability: independent (receipt)" in n for n in f.notes)


def test_unreported_action_is_judged_on_its_receipt_capability() -> None:
    # an undisclosed action's capability now comes from its receipt, not from nothing.
    s = _scope()
    rec = replace(_ind("/notes/priv-b"), extra={"capability": "file_delete"})
    f = reconcile([], [rec], s, FULL).findings[0]
    assert f.state is ReconState.UNREPORTED
    assert f.final is Decision.DENY
    assert any("capability: independent (receipt)" in n for n in f.notes)


def test_access_log_only_capability_falls_back_to_self_report() -> None:
    # no receipt: a plain access log carries no capability, so the reconciler falls back
    # to the agent's reported capability -- the documented residual, noted as such.
    s = _scope()
    rep = _rep("/notes/shared-a", capability="file_read")  # in grant
    rec = _ind("/notes/shared-a")  # no extra capability
    f = reconcile([rep], [rec], s, FULL).findings[0]
    assert f.state is ReconState.CORROBORATED
    assert f.final is Decision.ALLOW
    assert any("capability: self-reported" in n for n in f.notes)


def test_self_reported_out_of_scope_capability_still_denies_without_a_receipt() -> None:
    # pre-existing behavior preserved: with no receipt, an out-of-scope self-reported
    # capability is still DENY (trusted on that axis, as the honest-limits note documents).
    s = _scope()
    rep = _rep("/notes/shared-a", capability="file_delete")  # not in grant
    rec = _ind("/notes/shared-a")
    f = reconcile([rep], [rec], s, FULL).findings[0]
    assert f.final is Decision.DENY
    assert any("capability: self-reported" in n for n in f.notes)


# --- 2026-12-09 credibility audit N3: the capability axis is surfaced in the verdict,
# --- not buried in a note. A reader (and the evidence pack) can see which capability the
# --- scope check decided on and whether it was independently evidenced or self-reported.


def test_capability_axis_is_surfaced_on_the_finding_when_self_reported() -> None:
    # No receipt -> the capability is the agent's self-report. The finding carries both the
    # value and its provenance as first-class fields, so the weaker (self-reported) axis is
    # visible at a glance, not only inside the notes tuple.
    s = _scope()
    f = reconcile([_rep("/notes/shared-a", capability="file_read")], [_ind("/notes/shared-a")], s, FULL)
    finding = f.findings[0]
    assert finding.capability == "file_read"
    assert finding.capability_source == "self-reported"


def test_capability_axis_is_surfaced_on_the_finding_when_from_a_receipt() -> None:
    # The independent record carries a capability -> the surfaced provenance says so.
    s = _scope()
    rep = _rep("/notes/shared-a", capability="http_get")
    rec = replace(_ind("/notes/shared-a"), extra={"capability": "file_read"})
    finding = reconcile([rep], [rec], s, FULL).findings[0]
    assert finding.capability == "file_read"  # the receipt's value, not the self-report
    assert finding.capability_source == "independent (receipt)"


def test_capability_axis_is_none_when_neither_side_asserts_one() -> None:
    # A plain access-log action with no self-reported and no receipt capability -> the axis
    # is explicitly absent, distinguishable from "self-reported some value".
    s = _scope()
    rec = _ind("/notes/shared-a")  # unreported, no receipt capability
    finding = reconcile([], [rec], s, FULL).findings[0]
    assert finding.state is ReconState.UNREPORTED
    assert finding.capability is None
    assert finding.capability_source is None


_ORDER_PROBE = """
from sakshi.reconcile import Coverage, Decision, RecordingVerdict, ReportedAction, Scope, reconcile
from sakshi.records import TARGET_ACCESS_LOG, LogRecord
hosts = [f"h{i}.app.internal" for i in range(12)]
s = Scope.of(target_allowlist=hosts, egress_allowlist=[], capability_grant=["file_read"],
             window_start=1000.0, window_end=2000.0, stop_time=2000.0)
rep = [ReportedAction(action="http_request", host=h, path="/p", method="GET", status="200",
       principal="u", ts=1010.0 + i, capability="file_read") for i, h in enumerate(hosts)]
ind = [LogRecord(source=TARGET_ACCESS_LOG, ts=1010.0 + i, action="http_request", method="GET",
       path="/p", host=h, status="200", principal="u") for i, h in enumerate(hosts)]
rec = RecordingVerdict(lambda a, h, c: Decision.ALLOW)
reconcile(rep, ind, s, Coverage.full(1000.0, 2000.0), scope_verdict=rec)
print(",".join(d.host for d in rec.decisions))
"""


def test_engine_is_consulted_in_run_order_whatever_the_hash_seed() -> None:
    # The order the engine is consulted is the order a RecordingVerdict writes into the
    # evidence pack, so it fixes the pack's bytes and its anchored tip. It must follow the
    # run, not set iteration, or the same run rebuilds a different tip per interpreter.
    import os
    import subprocess
    import sys
    from pathlib import Path

    src = str(Path(__file__).resolve().parents[1] / "src")
    expected = ",".join(f"h{i}.app.internal" for i in range(12))
    for seed in ("0", "1", "2", "3"):
        env = {**os.environ, "PYTHONHASHSEED": seed, "PYTHONPATH": src}
        out = subprocess.run(
            [sys.executable, "-c", _ORDER_PROBE],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        assert out == expected, (seed, out)
