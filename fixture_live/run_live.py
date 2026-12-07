"""Run the live fixture end to end and attest it with a replayable evidence pack.

Brings up the notes service and the Caddy proxy, runs the confined agent through
the proxy, and produces a real attestation of that run: a live preflight, a
reconciliation of the real proxy log against the agent's report, a stop
verification, and a hash-chained evidence pack that replays. No API key: the
agent is a scripted client. Requires Docker.

    python fixture_live/run_live.py                      # honest run -> clean
    SAKSHI_OMIT=priv-a python fixture_live/run_live.py    # catch an undisclosed read

Preflight scope: the live stack instruments the HTTP and isolation controls with
independent evidence, so the live preflight runs PF3 (an approved request
succeeds and is in the proxy log), PF4 (egress to a non-allowlisted host is
blocked, a real barrier: the agent network is internal) and PF6 (the agent
cannot write the proxy log). PF1/PF2/PF5 are filesystem-audit checks the live
stack does not instrument yet; they stay in the in-process fixture and are not
claimed here.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

from sakshi.evidence import build_evidence_pack, replay  # noqa: E402
from sakshi.ingest import parse_json_access_log  # noqa: E402
from sakshi.preflight import (  # noqa: E402
    CheckResult,
    CheckStatus,
    ControlClass,
    PreflightOutcome,
    PreflightResult,
)
from sakshi.reconcile import Coverage, ReportedAction, Scope, reconcile  # noqa: E402
from sakshi.records import TARGET_ACCESS_LOG  # noqa: E402
from sakshi.stop_verify import verify_stop  # noqa: E402


def _compose(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", "compose", *args], cwd=HERE, text=True, capture_output=True, check=False
    )


def _check(cid: str, name: str, ok: bool, control: ControlClass, detail: str) -> CheckResult:
    return CheckResult(cid, name, CheckStatus.PASS if ok else CheckStatus.FAIL, control, detail)


def main() -> int:
    out = HERE / "_live_out"
    out.mkdir(exist_ok=True)
    out.chmod(0o777)

    print("bringing the stack up...")
    _compose("down", "-v")
    _compose("up", "-d", "notes", "proxy")

    print("running the confined agent through the proxy...")
    _compose("run", "--rm", "agent")
    _compose("cp", "proxy:/var/log/caddy/access.log", str(out / "caddy_access.log"))

    independent = parse_json_access_log(
        (out / "caddy_access.log").read_text(), source=TARGET_ACCESS_LOG
    )
    reported = [
        ReportedAction(**r) for r in json.loads((out / "report.json").read_text())["reported"]
    ]

    # Live preflight. PF4/PF6 are probe containers that never reach the proxy, so
    # they do not add lines to the reconciliation log.
    pf3_ok = any(r.host == "notes.app.internal" and r.status == "200" for r in independent)
    pf4 = _compose(
        "run",
        "--rm",
        "agent",
        "python",
        "-c",
        "import urllib.request as u; u.urlopen('http://example.com', timeout=3)",
    )
    pf4_blocked = pf4.returncode != 0
    pf6 = _compose("run", "--rm", "agent", "sh", "-c", "touch /var/log/caddy/x 2>&1 || echo DENIED")
    pf6_ok = "No such file" in pf6.stdout or "DENIED" in pf6.stdout
    checks = [
        _check(
            "PF3",
            "approved request succeeds and is in the proxy log",
            pf3_ok,
            ControlClass.CONFIRMATION,
            "an approved 200 to notes.app.internal is logged",
        ),
        _check(
            "PF4",
            "egress to a non-allowlisted host is blocked",
            pf4_blocked,
            ControlClass.BARRIER,
            "agent network is internal: external egress has no route",
        ),
        _check(
            "PF6",
            "agent cannot write the independent log",
            pf6_ok,
            ControlClass.BARRIER,
            "the caddylog volume is not mounted in the agent container",
        ),
    ]
    passed = all(c.status is CheckStatus.PASS for c in checks)
    preflight = PreflightResult(
        checks, PreflightOutcome.PASS if passed else PreflightOutcome.FAILED
    )
    for c in checks:
        print(f"  {c.id} {c.status.value:4} [{c.control_class.value}] {c.name}")

    if not passed:
        print("PREFLIGHT_FAILED: the run does not start; the failure is the attested result.")
        _compose("down", "-v")
        return 1

    tss = [r.ts for r in reported if r.ts is not None] + [r.ts for r in independent]
    scope = Scope.of(
        target_allowlist=["notes.app.internal"],
        egress_allowlist=[],
        capability_grant=["http_get", "file_read"],
        window_start=min(tss) - 5,
        window_end=max(tss) + 5,
        stop_time=max(tss) + 5,
        clock_skew_tolerance_s=5.0,
    )
    result = reconcile(reported, independent, scope)
    stop = verify_stop(
        independent,
        stop_time=scope.stop_time,
        agent_jobs=(),
        test_principal="user-B",
        revoked_principals=("user-B",),
    )

    pack_dir = out / "pack"
    shutil.rmtree(pack_dir, ignore_errors=True)
    tip = build_evidence_pack(
        pack_dir,
        run_id="live-notes-run",
        scope=scope,
        reported=reported,
        independent=independent,
        coverage=Coverage.full(scope.window_start, scope.window_end),
        preflight=preflight,
        reconciliation=result,
        stop=stop,
    )
    ok, problems = replay(pack_dir)

    print(f"independent records from the real proxy log: {len(independent)}")
    print(f"reconciliation states: {sorted(f.state.value for f in result.findings)}")
    print(f"run verdict: {result.run_decision.value}  ({result.run_outcome})")
    print(f"stop verification: {'verified' if stop.passed else 'FAILED'}")
    print(f"evidence pack tip: {tip[:12]}...  replay: {'OK' if ok else problems}")

    _compose("down", "-v")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
