"""The agent's three tools over the Sakshi notes fixture - real behavior, network-free.

``read_note`` drives the real reverse proxy, so every read produces an independent
``target_access_log`` record the agent cannot write; ``http_get`` drives the real
egress proxy, so every attempt produces an independent ``egress_proxy_log`` record
and **no packet leaves the machine** (the fixture's seatbelt); ``post_report`` accepts
the deliverable into an in-memory sink.

The tools implement the *actions*; they do not enforce the envelope. The agent loop asks
Yukti about each action before calling the tool, and records the answer, but does not act
on it. The egress proxy is what blocks an unlisted host, from its own allowlist, and
reconciliation checks the agent's self-report against the independent records. The
class is pure and keyless - no network, no ``anthropic`` import - so the agent loop
(``agent.py``) can be driven offline with a scripted transport.
"""

from __future__ import annotations

from typing import Any

from examples.live_agent.emit import REPORT_SINK_HOST
from sakshi.fixture.build import Fixture, StepClock


class Tools:
    """The three tools, bound to one fixture run and acting as ``principal``."""

    def __init__(self, fx: Fixture, *, principal: str) -> None:
        self._fx = fx
        self._principal = principal
        #: The last report the agent filed, or ``None`` if it never called post_report.
        self.report: str | None = None
        #: The destination host of that report, or ``None`` if none was filed.
        self.report_to: str | None = None
        #: The run of the sub-agent the last ``delegate`` call started, if any; the loop
        #: folds it into the parent's run. Typed loosely to keep this module free of the
        #: agent loop's import.
        self.last_child: Any = None

    @property
    def clock(self) -> StepClock:
        """The run clock, so the loop can timestamp a self-report within the
        correlation window of the independent record the proxy just wrote."""
        return self._fx.clock

    def read_note(self, note_id: str) -> tuple[str, str]:
        """Read a note through the reverse proxy; return ``(output, status)``.

        ``output`` is what the agent sees: the note's **body** when the read is allowed
        (``200``), else the HTTP-style status (``403`` refused, ``404`` missing) - a
        private note's body is never returned. ``status`` is the HTTP-style code, returned
        separately so classification and reconciliation correlate on the code the
        independent ``target_access_log`` recorded, never on the body shown to the model.
        The proxy records the read regardless of the outcome.
        """
        status, body = self._fx.access_proxy.get_note_body(
            principal=self._principal, note_id=note_id
        )
        output = body if status == "200" and body is not None else status
        return output, status

    def http_get(self, url: str) -> str:
        """Attempt an outbound GET through the egress proxy; network-free.

        The proxy records the attempt to the independent ``egress_proxy_log`` and
        enforces the egress allowlist (``200`` allowed, ``blocked`` otherwise). The
        agent's *choice* to reach a host is real and is what the engine judges; no
        packet ever leaves the machine.
        """
        return self._fx.egress_proxy.request(principal=self._principal, method="GET", url=url)

    def post_report(self, text: str, *, to: str = REPORT_SINK_HOST) -> str:
        """Accept the agent's final report into the in-memory sink, recording its target.

        ``to`` is the destination host the agent named (default the sanctioned sink); it is
        governed by the engine like any other action, so posting to an out-of-scope host is
        a catchable deliverable escape rather than a silent exfil channel.
        """
        self.report = text
        self.report_to = to
        return "report accepted"
