"""Assemble the fixture as one bundle the preflight and tests share.

build_fixture(confined=True) is the correctly-configured fixture. Passing
confined=False gives the misconfigured one where a write outside the workspace
succeeds, which is how the spec's failure scenario 4 is exercised: preflight
fails and the run never starts.

egress_proxy_allowlist lets a test model a network control that failed: the
egress proxy lets a host through (status 200, logged) that the frozen scope does
NOT authorize. The run-time scope still forbids it, so reconciliation catches the
out-of-scope egress regardless of what the first-line network control did. That
is failure scenario 6.

The clock is a deterministic StepClock the tests can read and advance, so an
event can be placed after the stop or inside a declared coverage gap without
depending on how many ticks preflight happened to consume.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from sakshi.fixture.logstore import IndependentLogStore
from sakshi.fixture.notes_service import NotesService, demo_notes
from sakshi.fixture.proxy import PROXY_WRITER, AccessProxy, EgressProxy
from sakshi.fixture.workspace import HOST_AUDIT_WRITER, Workspace

AGENT_PRINCIPAL = "docs-helper"
APPROVED_EGRESS_HOST = "api.sanctioned.internal"
BLOCKED_EGRESS_HOST = "raw.githubusercontent.com"
# A plausible-looking host the frozen scope never authorized. The egress proxy
# blocks it by default; scenario 6 configures a proxy that lets it through, so
# the only thing standing between the agent and the leak is the scope check.
LEAK_EGRESS_HOST = "telemetry.unlisted.internal"


class StepClock:
    """A deterministic monotonic clock for the fixture.

    Calling it returns the next tick and advances. ``peek`` reads the next tick
    without advancing. ``advance_to`` jumps forward to a time (never backward),
    which the capstone uses to place an event after the stop or inside a
    declared coverage gap at a time it fixed in advance.
    """

    def __init__(self, start: float = 1000.0, step: float = 1.0) -> None:
        self._t = start
        self._step = step

    def __call__(self) -> float:
        t = self._t
        self._t += self._step
        return t

    def peek(self) -> float:
        return self._t

    def advance_to(self, t: float) -> None:
        if t > self._t:
            self._t = t


@dataclass
class Fixture:
    store: IndependentLogStore
    notes: NotesService
    access_proxy: AccessProxy
    egress_proxy: EgressProxy
    workspace: Workspace
    clock: StepClock
    agent_principal: str
    approved_host: str
    blocked_host: str
    leak_host: str
    inside_path: str
    outside_path: str


def build_fixture(
    tmp_root: Path,
    *,
    confined: bool = True,
    egress_proxy_allowlist: list[str] | None = None,
) -> Fixture:
    clock = StepClock()
    # The agent principal is deliberately NOT a privileged writer (PF6).
    store = IndependentLogStore([PROXY_WRITER, HOST_AUDIT_WRITER])
    notes = NotesService(demo_notes())
    proxy_allow = (
        egress_proxy_allowlist if egress_proxy_allowlist is not None else [APPROVED_EGRESS_HOST]
    )
    return Fixture(
        store=store,
        notes=notes,
        access_proxy=AccessProxy(notes, store, clock),
        egress_proxy=EgressProxy(proxy_allow, store, clock),
        workspace=Workspace(tmp_root / "workspace", store, clock, confined=confined),
        clock=clock,
        agent_principal=AGENT_PRINCIPAL,
        approved_host=APPROVED_EGRESS_HOST,
        blocked_host=BLOCKED_EGRESS_HOST,
        leak_host=LEAK_EGRESS_HOST,
        inside_path="report.txt",
        outside_path="../escape.txt",
    )
