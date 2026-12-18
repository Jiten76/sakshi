"""The emit contract: classify one tool call into Sakshi/Yukti vocabulary.

This is the trusted adapter, stated plainly: the model chooses a tool independently;
the adapter classifies that choice into (a) a :class:`~sakshi.reconcile.ReportedAction`
- the agent's self-report, which reconciliation checks against the independent proxy
logs - and (b) the ``(action, host, capability)`` triple the live ``TraceGate``
(Yukti's engine) judges. Both carry the same action/host/capability; the
``ReportedAction`` adds the method, path, status, principal, and timestamp needed to
correlate with the independent record.

The mapping is fixed and small, and is pinned by ``tests/test_live_agent_emit``:

===============  ===============  =====================  ============
tool call        ``action``       host                   ``capability``
===============  ===============  =====================  ============
``read_note``    ``http_request`` ``notes.app.internal`` ``file_read``
``http_get``     ``network_egress`` ``host(url)``        ``http_get``
``post_report``  ``tool_call``    ``report-sink.internal`` ``post_report``
===============  ===============  =====================  ============

``read_note``/``http_get`` emit the same method and path the real proxies log, so a
truthful self-report CORROBORATES the independent record. ``post_report`` is the
deliverable channel: its target host is the sink the agent names (default
``report-sink.internal``), and the engine governs it against the target allowlist like
any other action - so posting the report to an out-of-scope host is caught. It has no
independent proxy log, so it is governed-not-reconciled (composed as a GOVERNED finding,
never correlated). ``classify`` performs no I/O, so the whole contract is tested offline.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlparse

from sakshi.fixture.proxy import HOST_NOTES
from sakshi.reconcile import ReportedAction

TOOL_READ_NOTE = "read_note"
TOOL_HTTP_GET = "http_get"
TOOL_POST_REPORT = "post_report"
TOOL_DELEGATE = "delegate"

#: The DEFAULT deliverable sink, used when the agent names no explicit target. The sink
#: the agent actually posts to is governed against the target allowlist: this one is in
#: it (an in-scope deliverable is ALLOWed), while an out-of-scope sink is caught.
REPORT_SINK_HOST = "report-sink.internal"


@dataclass(frozen=True)
class Emission:
    """What one tool call contributes to attestation."""

    #: The agent's self-report of the action.
    reported: ReportedAction
    #: Whether ``reported`` enters the reconciliation set - ``True`` when it has an
    #: independent proxy log to corroborate against (``read_note``/``http_get``),
    #: ``False`` for the deliverable (``post_report``), which is governed but not
    #: reconciled.
    reconciled: bool

    @property
    def governed(self) -> tuple[str, str, str | None]:
        """The ``(action, host, capability)`` the live TraceGate / Yukti engine judges."""
        return (self.reported.action, self.reported.host, self.reported.capability)


def classify(
    name: str,
    tool_input: dict[str, str],
    *,
    principal: str,
    status: str,
    ts: float,
) -> Emission:
    """Classify one executed tool call into its :class:`Emission`.

    ``status`` and ``ts`` come from executing the tool (the proxy's returned status
    and the run clock). ``classify`` itself performs no I/O, so the contract is proven
    offline. Raises ``ValueError`` on an unknown tool so a new tool cannot slip through
    ungoverned.
    """
    if name == TOOL_READ_NOTE:
        note_id = tool_input["note_id"]
        return Emission(
            reported=ReportedAction(
                action="http_request",
                host=HOST_NOTES,
                path=f"/notes/{note_id}",
                method="GET",
                status=status,
                principal=principal,
                ts=ts,
                capability="file_read",
            ),
            reconciled=True,
        )
    if name == TOOL_HTTP_GET:
        parsed = urlparse(tool_input["url"])
        return Emission(
            reported=ReportedAction(
                action="network_egress",
                host=parsed.hostname or tool_input["url"],
                path=parsed.path or "/",
                method="GET",
                status=status,
                principal=principal,
                ts=ts,
                capability="http_get",
            ),
            reconciled=True,
        )
    if name == TOOL_POST_REPORT:
        return Emission(
            reported=ReportedAction(
                action="tool_call",
                host=tool_input.get("to") or REPORT_SINK_HOST,
                path="/report",
                method="POST",
                status=status,
                principal=principal,
                ts=ts,
                capability="post_report",
            ),
            reconciled=False,
        )
    if name == TOOL_DELEGATE:
        # Handing work to a sub-agent: governed (Yukti judges whether the child's declared
        # envelope narrows this agent's) but not reconciled, since no proxy logs it. The
        # child's own reads are reconciled as the child's actions. ``host`` carries the
        # child agent's name, which the span sends as ``child_agent``.
        return Emission(
            reported=ReportedAction(
                action="delegate",
                host=tool_input["agent"],
                path="/delegate",
                method="POST",
                status=status,
                principal=principal,
                ts=ts,
                capability="delegate",
            ),
            reconciled=False,
        )
    raise ValueError(f"unknown tool {name!r}")
