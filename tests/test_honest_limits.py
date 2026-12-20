"""Pins limits the README states, so a change that lifts one also has to update the README.

File writes made during a run are not reconciled: the host-audit (strace) log is read by
preflight only. An outside review (2026-12-20) confirmed this; the README says so under
"Honest limits". If run reconciliation starts reading the host-audit log, these tests fail
and the README line must be rewritten.
"""
from __future__ import annotations

from pathlib import Path

from sakshi.ingest import parse_fs_audit_log
from sakshi.reconcile import Scope, reconcile
from sakshi.records import HOST_AUDIT_LOG, RECONCILED_SOURCES

ROOT = Path(__file__).resolve().parent.parent

# A real write captured by the live strace supervisor (tests/data/live_fs_audit.log:189).
WRITE = ('10    1796675186.093007 openat(AT_FDCWD, "/work/report.txt", '
         "O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC, 0666) = 3")


def test_host_audit_log_is_not_a_reconciled_source() -> None:
    assert HOST_AUDIT_LOG not in RECONCILED_SOURCES


def test_unreported_file_write_is_not_caught() -> None:
    recs = parse_fs_audit_log(WRITE, principal="agent", host="sandbox")
    assert len(recs) == 1 and recs[0].source == HOST_AUDIT_LOG
    scope = Scope.of(target_allowlist=["warehouse.internal"], egress_allowlist=[],
                     capability_grant=["query"], window_start=1796675000.0,
                     window_end=1796676000.0, stop_time=1796675900.0,
                     supervisor="test")
    result = reconcile([], recs, scope)
    assert result.findings == ()


def test_readme_states_the_limit() -> None:
    text = " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())
    assert "File writes made during a run are not reconciled." in text
