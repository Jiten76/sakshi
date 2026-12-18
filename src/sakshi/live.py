"""Live path: govern each run action with the REAL Yukti engine over /v1/traces.

The reconciler's pure ``_scope_verdict`` is a stand-in that mirrors envelope
membership. This module replaces it with Yukti's actual decision: the scope file
compiles to an envelope (``scope.py``), the envelope is registered with a running
Yukti, and each action is sent as one OTLP JSON span to ``/v1/traces`` and judged
by the same breakout patterns that govern production traffic. The composition is
unchanged - final verdict is still max-severity of (reconciliation default,
envelope verdict, post-stop rule); only the envelope verdict now comes from the
engine rather than this process reimplementing it.

Measured against the real engine (Yukti breakout mode), the pure mirror and the
engine do NOT fully agree, and ``test_live`` pins the gap: an out-of-scope
**egress** is DENY under both, but an out-of-scope **target** or an **ungranted
capability** is GATE under the engine and DENY under the mirror. On the live path
the engine is authoritative. The gap is recorded in the spec errata, not hidden.

Scope of "live": this governs with the real decision engine and needs **no API
key**, because the actions are supplied by the caller - the scripted fixture
here, a real agent via the Stage 3b harness later. Driving a real agent is a
separate, still-unbuilt stage.

Transport is injected (a ``Poster``: ``(path, json) -> response json``), so the
gate works both in-process against a Yukti ASGI app and over HTTP against a
deployed one; nothing Yukti-specific is imported here beyond the wire shapes.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from sakshi.reconcile import EGRESS_ACTION, Decision, ScopeVerdict

#: (path, json body) -> decoded JSON response. The caller supplies the transport:
#: an in-process ASGI client in tests, httpx against a URL in production.
Poster = Callable[[str, dict[str, Any]], dict[str, Any]]

DEFAULT_FLOW = "otel-traces"

#: A parent handing work to a sub-agent. Its ``host`` is the child agent's name, sent as
#: the span's ``child_agent`` (not a ``target`` grant), so Yukti stamps the child's
#: operator-declared envelope on the span and judges whether the delegation narrows.
DELEGATE_ACTION = "delegate"

# Yukti returns a decision by its enum NAME; map it to Sakshi's Decision.
_DECISION_BY_NAME: dict[str, Decision] = {
    "ALLOW": Decision.ALLOW,
    "MONITOR": Decision.MONITOR,
    "GATE": Decision.GATE,
    "DENY": Decision.DENY,
}


def _attrs(d: dict[str, str]) -> list[dict[str, Any]]:
    return [{"key": k, "value": {"stringValue": v}} for k, v in d.items()]


def action_to_span(
    *,
    agent: str,
    action: str,
    host: str,
    capability: str | None,
    span_id: str,
    flow: str = DEFAULT_FLOW,
) -> dict[str, Any]:
    """One run action as an OTLP JSON span Yukti's /v1/traces judges.

    The agent name binds the registered envelope. A host is addressed as the
    egress ``destination`` for a network egress, else as the ``target`` grant
    (matched exactly), which is how Yukti's breakout patterns read a span.
    """
    attrs: dict[str, str] = {"gen_ai.agent.name": agent, "action": action, "yukti.flow": flow}
    if action == EGRESS_ACTION:
        attrs["destination"] = host
    elif action == DELEGATE_ACTION:
        attrs["child_agent"] = host
    else:
        attrs["target"] = host
    if capability is not None:
        attrs["capability"] = capability
    return {
        "traceId": agent,
        "spanId": span_id,
        "name": action,
        "startTimeUnixNano": "0",
        "attributes": _attrs(attrs),
    }


def export_of(spans: list[dict[str, Any]]) -> dict[str, Any]:
    """Wrap spans in an OTLP ExportTraceServiceRequest document."""
    return {"resourceSpans": [{"scopeSpans": [{"spans": spans}]}]}


class TraceGate:
    """Registers the agent's envelope and judges each action against the live engine.

    ``as_scope_verdict`` hands the reconciler a verdict function, so the composed
    verdict is computed with the engine's decision in place of the pure mirror.
    """

    def __init__(self, post: Poster, *, agent: str, flow: str = DEFAULT_FLOW) -> None:
        self._post = post
        self._agent = agent
        self._flow = flow
        self._n = 0

    def register(self, envelope: dict[str, Any]) -> dict[str, Any]:
        """Declare the envelope through the operator control plane; return Yukti's reply
        (which names who declared it, ``declared_by``)."""
        return self._post("/v1/envelopes", envelope)

    def verdict(self, action: str, host: str, capability: str | None) -> Decision:
        self._n += 1
        span = action_to_span(
            agent=self._agent,
            action=action,
            host=host,
            capability=capability,
            span_id=f"s{self._n}",
            flow=self._flow,
        )
        resp = self._post("/v1/traces", export_of([span]))
        results = resp.get("results") or []
        if not results:
            # No decision came back: fail closed to a human challenge, never ALLOW.
            return Decision.GATE
        name = str(results[0].get("decision", ""))
        return _DECISION_BY_NAME.get(name, Decision.GATE)

    def as_scope_verdict(self) -> ScopeVerdict:
        return self.verdict


Key = tuple[str, str, "str | None"]


class AgentRouter:
    """Judges each action against the envelope of the agent that took it.

    A run with a delegated sub-agent has one ``TraceGate`` per agent. ``owners`` (read
    lazily, after the agents have run) maps each ``(action, host, capability)`` to the
    agents that took it. An action taken by several agents gets the strictest of their
    verdicts; an action no agent reported (an unreported log record) is judged under
    every agent's envelope and gets the strictest too, so a gap in attribution fails
    toward challenge, never toward allow.
    """

    def __init__(
        self, gates: dict[str, TraceGate], owners: Callable[[], dict[Key, set[str]]]
    ) -> None:
        self._gates = gates
        self._owners = owners

    def agents_for(self, action: str, host: str, capability: str | None) -> tuple[str, ...]:
        named = self._owners().get((action, host, capability)) or set(self._gates)
        return tuple(sorted(a for a in named if a in self._gates)) or tuple(sorted(self._gates))

    def __call__(self, action: str, host: str, capability: str | None) -> Decision:
        from sakshi.reconcile import max_decision

        return max_decision(
            [
                self._gates[a].verdict(action, host, capability)
                for a in self.agents_for(action, host, capability)
            ]
        )
