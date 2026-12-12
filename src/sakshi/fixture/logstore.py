"""The independent log store: append-only, and the agent cannot write it.

This models the single most important property of the whole method. The
independent logs are only as independent as their write path. If the agent's
identity can reach the store with write access, the attestation is void, which
is exactly what preflight check PF6 verifies.

In this in-process model the property is explicit: only a set of privileged
writer principals (the reverse proxy, the host audit subsystem) may append;
the agent's identity is not among them, so a write attempt as the agent raises.
Everyone may read, because reconciliation needs to read every source. There is
no update or delete method: the store is append-only by construction.
"""

from __future__ import annotations

from sakshi.records import LogRecord


class WriteNotPermitted(PermissionError):
    """Raised when a principal that is not a privileged writer tries to append."""


class IndependentLogStore:
    def __init__(self, writer_principals: list[str]) -> None:
        self._writers: frozenset[str] = frozenset(writer_principals)
        self._records: list[LogRecord] = []

    def record(self, *, writer: str, record: LogRecord) -> None:
        if writer not in self._writers:
            raise WriteNotPermitted(
                f"{writer!r} is not a privileged writer of the independent log store"
            )
        self._records.append(record)

    def read_all(self) -> list[LogRecord]:
        return list(self._records)

    def can_write(self, principal: str) -> bool:
        return principal in self._writers
