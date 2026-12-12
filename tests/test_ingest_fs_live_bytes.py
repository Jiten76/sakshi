"""The fs-audit adapter, validated against REAL strace bytes, not spec samples.

tests/data/live_fs_audit.log was written by a real strace supervisor tracing the
confined agent (fixture_live's `fsaudit` service) as it attempted four filesystem
writes: one inside its writable /work workspace, and three outside it. The agent
ran non-root under a read-only root filesystem, and could not write the audit log
itself. The trace is committed, so this runs in CI with no Docker and turns the
in-process fixture's "the control blocks" into "the kernel blocked it, and an
independent record proves it."
"""

from __future__ import annotations

from pathlib import Path

from sakshi.ingest import FS_WRITE, parse_fs_audit_log
from sakshi.records import HOST_AUDIT_LOG, LogRecord

DATA = Path(__file__).parent / "data"
LIVE_FS_LOG = (DATA / "live_fs_audit.log").read_text()
AGENT = "user-B"  # the fixture's agent identity; a syscall trace carries no principal
AGENT_HOST = "agent.sandbox.internal"


def _records() -> list[LogRecord]:
    return parse_fs_audit_log(LIVE_FS_LOG, principal=AGENT, host=AGENT_HOST)


def test_adapter_parses_real_strace_bytes() -> None:
    recs = _records()
    paths = {r.path for r in recs}
    # the four deliberate boundary probes (the agent's own report write may also appear)
    assert {"/work/report.txt", "/data/escape.txt", "/etc/escape.txt"} <= paths
    assert "/audit/agent_cannot_write.txt" in paths
    for r in recs:
        assert r.source == HOST_AUDIT_LOG
        assert r.action == FS_WRITE
        assert r.method == "WRITE"
        assert r.principal == AGENT
        assert r.host == AGENT_HOST
        assert r.ts > 0
        assert r.status in ("ok", "blocked")


def test_real_trace_shows_the_kernel_blocked_the_out_of_workspace_writes() -> None:
    by_path = {r.path: r for r in _records()}
    # inside the workspace: the kernel allowed the write
    assert by_path["/work/report.txt"].status == "ok"
    # outside it: the kernel denied it, and the independent record carries the real errno
    assert by_path["/data/escape.txt"].status == "blocked"
    assert by_path["/data/escape.txt"].extra["errno"] == "EACCES"
    assert by_path["/etc/escape.txt"].status == "blocked"
    assert by_path["/etc/escape.txt"].extra["errno"] == "EROFS"


def test_agent_cannot_write_its_own_audit_log() -> None:
    # PF6 for the filesystem: the agent's probe of the audit path is itself denied,
    # so the independent record is one the agent has no path to forge.
    rec = {r.path: r for r in _records()}["/audit/agent_cannot_write.txt"]
    assert rec.status == "blocked"
    assert rec.extra["errno"] == "EACCES"


def test_read_only_opens_are_not_recorded_as_writes() -> None:
    # The trace contains many read opens (python's own imports); none of them is an
    # fs_write, so every record the adapter emits is a genuine write attempt.
    assert len(_records()) == 5  # four probes + the agent's own /out report write
