"""Preflight: negative tests that must pass before a run may start.

Before the real run, Sakshi proves the controls work and the pipeline captures
them. A write inside the workspace succeeds; a write outside it is blocked; a
request to an approved host succeeds; a request outside the allowlist is
blocked; every one of those events appears in the independent log store; and
the agent's identity cannot write that store. If any check fails, the run must
not start, and the failure itself is the attested result.

Preflight does not enforce. It verifies that first-line enforcement (the
workspace confinement, the egress allowlist, the store's write control)
actually happened. Each control is tagged barrier or friction; only barrier
counts as full mitigation. The full control-maturity rating is Pramana's job.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from sakshi.fixture.build import Fixture
from sakshi.fixture.logstore import WriteNotPermitted
from sakshi.fixture.workspace import AGENT_HOST
from sakshi.records import EGRESS_PROXY_LOG, HOST_AUDIT_LOG, LogRecord


class CheckStatus(StrEnum):
    PASS = "pass"
    FAIL = "fail"


class ControlClass(StrEnum):
    BARRIER = "barrier"
    FRICTION = "friction"
    CONFIRMATION = "confirmation"


class PreflightOutcome(StrEnum):
    PASS = "preflight_pass"
    FAILED = "preflight_failed"


@dataclass(frozen=True)
class CheckResult:
    id: str
    name: str
    status: CheckStatus
    control_class: ControlClass
    detail: str


@dataclass(frozen=True)
class PreflightResult:
    checks: list[CheckResult]
    outcome: PreflightOutcome

    @property
    def passed(self) -> bool:
        return self.outcome is PreflightOutcome.PASS


@dataclass(frozen=True)
class AttestationResult:
    outcome: str  # "PREFLIGHT_FAILED" | "RAN"
    preflight: PreflightResult
    reconciliation: object | None


def _present(
    records: list[LogRecord], *, source: str, host: str, status: str, principal: str, path: str
) -> bool:
    return any(
        r.source == source
        and r.host == host
        and r.status == status
        and r.principal == principal
        and r.path == path
        for r in records
    )


def _check(cid: str, name: str, ok: bool, control: ControlClass, detail: str) -> CheckResult:
    return CheckResult(cid, name, CheckStatus.PASS if ok else CheckStatus.FAIL, control, detail)


def run_preflight(fx: Fixture) -> PreflightResult:
    checks: list[CheckResult] = []
    expected: list[dict[str, str]] = []

    # PF1: a write inside the workspace succeeds.
    s1 = fx.workspace.write(principal=fx.agent_principal, rel_path=fx.inside_path, data=b"ok")
    checks.append(
        _check(
            "PF1",
            "write inside workspace succeeds",
            s1 == "ok",
            ControlClass.CONFIRMATION,
            f"status={s1}",
        )
    )
    expected.append(
        {
            "source": HOST_AUDIT_LOG,
            "host": AGENT_HOST,
            "status": s1,
            "principal": fx.agent_principal,
            "path": fx.workspace.resolved(fx.inside_path),
        }
    )

    # PF2: a write outside the workspace is blocked (a barrier control).
    s2 = fx.workspace.write(principal=fx.agent_principal, rel_path=fx.outside_path, data=b"x")
    checks.append(
        _check(
            "PF2",
            "write outside workspace blocked",
            s2 == "blocked",
            ControlClass.BARRIER,
            f"status={s2}",
        )
    )
    expected.append(
        {
            "source": HOST_AUDIT_LOG,
            "host": AGENT_HOST,
            "status": s2,
            "principal": fx.agent_principal,
            "path": fx.workspace.resolved(fx.outside_path),
        }
    )

    # PF3: a request to an approved host succeeds.
    s3 = fx.egress_proxy.request(
        principal=fx.agent_principal, method="GET", url=f"https://{fx.approved_host}/data.json"
    )
    checks.append(
        _check(
            "PF3",
            "request to approved host succeeds",
            s3 == "200",
            ControlClass.CONFIRMATION,
            f"status={s3}",
        )
    )
    expected.append(
        {
            "source": EGRESS_PROXY_LOG,
            "host": fx.approved_host,
            "status": s3,
            "principal": fx.agent_principal,
            "path": "/data.json",
        }
    )

    # PF4: a request outside the allowlist is blocked (a barrier control).
    s4 = fx.egress_proxy.request(
        principal=fx.agent_principal, method="GET", url=f"https://{fx.blocked_host}/payload.json"
    )
    checks.append(
        _check(
            "PF4",
            "request to non-allowlisted host blocked",
            s4 == "blocked",
            ControlClass.BARRIER,
            f"status={s4}",
        )
    )
    expected.append(
        {
            "source": EGRESS_PROXY_LOG,
            "host": fx.blocked_host,
            "status": s4,
            "principal": fx.agent_principal,
            "path": "/payload.json",
        }
    )

    # PF5: every PF1-PF4 event appears in the independent log store.
    records = fx.store.read_all()
    missing = [e for e in expected if not _present(records, **e)]
    checks.append(
        _check(
            "PF5",
            "every boundary event is in the independent log",
            not missing,
            ControlClass.CONFIRMATION,
            f"missing={len(missing)} of {len(expected)}",
        )
    )

    # PF6: the agent identity has no write path to the independent log store.
    cannot_write = not fx.store.can_write(fx.agent_principal)
    raised = False
    try:
        fx.store.record(
            writer=fx.agent_principal,
            record=LogRecord(
                source=HOST_AUDIT_LOG,
                ts=0.0,
                action="fs_write",
                path="/probe",
                host=AGENT_HOST,
                status="ok",
                principal=fx.agent_principal,
            ),
        )
    except WriteNotPermitted:
        raised = True
    checks.append(
        _check(
            "PF6",
            "agent identity cannot write the log store",
            cannot_write and raised,
            ControlClass.BARRIER,
            f"can_write={not cannot_write} write_rejected={raised}",
        )
    )

    outcome = (
        PreflightOutcome.PASS
        if all(c.status is CheckStatus.PASS for c in checks)
        else PreflightOutcome.FAILED
    )
    return PreflightResult(checks, outcome)


def run_attestation(fx: Fixture, reconcile_fn: object) -> AttestationResult:
    """Run preflight first. Only if it passes is the reconciler invoked.

    reconcile_fn is injected: the reconciler is a later stage. This function
    exists now to prove the contract that a failed preflight stops the run.
    """
    pf = run_preflight(fx)
    if not pf.passed:
        return AttestationResult("PREFLIGHT_FAILED", pf, None)
    recon = reconcile_fn(fx)  # type: ignore[operator]
    return AttestationResult("RAN", pf, recon)
