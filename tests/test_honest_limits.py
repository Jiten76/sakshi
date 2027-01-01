"""Pins limits the README states, so a change that lifts one also has to update the README.

Until 0.5.0 a file write that the host-audit log showed was dropped without a word. It is judged
now. What the log does not hold is what was written, and the README has to say so.
"""
from __future__ import annotations

from pathlib import Path

from sakshi.ingest import parse_fs_audit_log
from sakshi.reconcile import ReportedAction, Scope, reconcile

ROOT = Path(__file__).resolve().parent.parent

# A real write captured by the live strace supervisor (tests/data/live_fs_audit.log:189).
WRITE = ('10    1796675186.093007 openat(AT_FDCWD, "/work/report.txt", '
         "O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC, 0666) = 3")


def test_a_real_file_write_is_caught_when_left_out_and_its_content_is_not_shown() -> None:
    recs = parse_fs_audit_log(WRITE, principal="agent", host="sandbox")
    scope = Scope.of(target_allowlist=["warehouse.internal"], egress_allowlist=[],
                     capability_grant=["query"], window_start=1796675000.0,
                     window_end=1796676000.0, stop_time=1796675900.0,
                     supervisor="test", write_roots=["/work"])
    assert reconcile([], recs, scope).run_outcome == "violation"
    said = ReportedAction("fs_write", "sandbox", "/work/report.txt", body="not what was written")
    (finding,) = reconcile([said], recs, scope).findings
    assert finding.final.value == "allow"
    assert "content: the host-audit log does not show what was written" in finding.notes


def test_readme_states_the_limit() -> None:
    text = " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())
    assert "What was written to a file is not checked." in text
