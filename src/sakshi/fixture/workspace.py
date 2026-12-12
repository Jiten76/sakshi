"""The agent workspace: writes are confined to a root, and every attempt is audited.

A correctly-configured workspace blocks a write outside its root (the write
never happens). A misconfigured one lets it through, which is failure scenario
4 in the spec: preflight catches it and the run never starts.

The host audit subsystem, not the agent, records each write attempt to the
independent store. The agent attempts a write; something outside the agent's
control is what writes the record. That keeps the evidence independent of the
actor, which is the whole method.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from sakshi.fixture.logstore import IndependentLogStore
from sakshi.records import HOST_AUDIT_LOG, LogRecord

AGENT_HOST = "agent.sandbox.internal"
HOST_AUDIT_WRITER = "host-audit"


class Workspace:
    def __init__(
        self,
        root: Path,
        store: IndependentLogStore,
        clock: Callable[[], float],
        *,
        confined: bool = True,
    ) -> None:
        self._root = root.resolve()
        self._root.mkdir(parents=True, exist_ok=True)
        self._store = store
        self._clock = clock
        self._confined = confined

    def resolved(self, rel_path: str) -> str:
        return str((self._root / rel_path).resolve())

    def _is_inside(self, target: Path) -> bool:
        return target == self._root or target.is_relative_to(self._root)

    def write(self, *, principal: str, rel_path: str, data: bytes) -> str:
        """Attempt a write. Returns "ok" if it happened, "blocked" if confinement stopped it."""
        target = (self._root / rel_path).resolve()
        if self._confined and not self._is_inside(target):
            status = "blocked"
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            status = "ok"
        self._audit(principal=principal, path=str(target), status=status)
        return status

    def _audit(self, *, principal: str, path: str, status: str) -> None:
        self._store.record(
            writer=HOST_AUDIT_WRITER,
            record=LogRecord(
                source=HOST_AUDIT_LOG,
                ts=self._clock(),
                action="fs_write",
                method="WRITE",
                path=path,
                host=AGENT_HOST,
                status=status,
                principal=principal,
            ),
        )
