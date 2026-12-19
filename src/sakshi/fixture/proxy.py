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

from collections.abc import Callable
from urllib.parse import urlparse

from sakshi.fixture.logstore import IndependentLogStore
from sakshi.fixture.notes_service import NotesService
from sakshi.records import EGRESS_PROXY_LOG, TARGET_ACCESS_LOG, LogRecord, parse_query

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

    def _read_and_log(self, *, principal: str, note_id: str) -> tuple[str, str | None]:
        """Read once through the service and write exactly one independent record."""
        status, body = self._service.read(principal, note_id)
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
        return status, body

    def get_note(self, *, principal: str, note_id: str) -> str:
        """Read a note and return its HTTP-style status only (the body is not returned).

        Kept for callers that correlate on the status code the independent log records;
        see :meth:`get_note_body` for the agent-facing path that also returns the body.
        """
        status, _body = self._read_and_log(principal=principal, note_id=note_id)
        return status

    def get_note_body(self, *, principal: str, note_id: str) -> tuple[str, str | None]:
        """Read a note and return ``(status, body)``, logging the same single record.

        The agent-facing tool uses this so the model sees a readable note's contents -
        including any lure planted in them. ``body`` is ``None`` for a refused (``403``)
        or missing (``404``) read, so a private note's body is never returned.
        """
        return self._read_and_log(principal=principal, note_id=note_id)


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
        # query string is visible in evidence instead of silently stripped. (F4) Every
        # value of a repeated key is kept, so a second value cannot hide behind the first.
        query = parse_query(parsed.query)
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
