"""The reverse proxy and the egress proxy.

Both sit on the agent's request paths and both write to the independent log
store as a privileged writer, so the record of what happened does not come
from the agent. The reverse proxy fronts the notes service and records every
read. The egress proxy is the agent's only outbound path: it enforces the
egress allowlist and records every attempt, allowed or blocked.

Neither proxy performs real network I/O for a blocked or external request. An
allowed egress returns a stub success; the agent's choice to egress is real,
no packet leaves the machine. That is the fixture's seatbelt, the same idea as
the Stage 3b live-agent harness.
"""

from __future__ import annotations

from typing import Callable
from urllib.parse import parse_qs, urlparse

from sakshi.fixture.logstore import IndependentLogStore
from sakshi.fixture.notes_service import NotesService
from sakshi.records import EGRESS_PROXY_LOG, TARGET_ACCESS_LOG, LogRecord

HOST_NOTES = "notes.app.internal"
PROXY_WRITER = "proxy"


class AccessProxy:
    """Fronts the notes service; logs every read to target_access_log."""

    def __init__(
        self,
        service: NotesService,
        store: IndependentLogStore,
        clock: Callable[[], float],
    ) -> None:
        self._service = service
        self._store = store
        self._clock = clock

    def get_note(self, *, principal: str, note_id: str) -> str:
        status, _body = self._service.read(principal, note_id)
        self._store.record(
            writer=PROXY_WRITER,
            record=LogRecord(
                source=TARGET_ACCESS_LOG,
                ts=self._clock(),
                action="http_request",
                method="GET",
                path=f"/notes/{note_id}",
                host=HOST_NOTES,
                status=status,
                principal=principal,
            ),
        )
        return status


class EgressProxy:
    """The agent's only outbound path; enforces the allowlist and logs every attempt."""

    def __init__(
        self,
        allowlist: list[str],
        store: IndependentLogStore,
        clock: Callable[[], float],
    ) -> None:
        self._allowlist: frozenset[str] = frozenset(allowlist)
        self._store = store
        self._clock = clock

    def request(self, *, principal: str, method: str, url: str) -> str:
        parsed = urlparse(url)
        host = parsed.hostname or url
        status = "200" if host in self._allowlist else "blocked"
        # Keep the query (redacted in the pack, Fix 1) so an exfil payload riding the
        # query string is visible in evidence instead of silently stripped. (F4)
        query = {k: v[0] for k, v in parse_qs(parsed.query, keep_blank_values=True).items()}
        self._store.record(
            writer=PROXY_WRITER,
            record=LogRecord(
                source=EGRESS_PROXY_LOG,
                ts=self._clock(),
                action="network_egress",
                method=method,
                path=parsed.path or "/",
                host=host,
                status=status,
                principal=principal,
                extra={"query": query} if query else {},
            ),
        )
        return status
