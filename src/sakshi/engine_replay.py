"""Offline recompute of a live-engine pack's envelope verdicts.

``replay`` uses this to re-judge every recorded ``(action, host, capability)`` through
the SAME real Yukti engine that produced the pack - in-process, no API key, no network
socket (one ASGI call straight into the serve app) - instead of trusting the
decisions the pack recorded. The recomputed verdict is what reconciliation then
composes; a recorded decision that does not reproduce is a replay problem, so a forged
or stale ``engine_decisions`` record is machine-detectable offline, from the pack alone.

This is the correction of an earlier, weaker claim: a live pack used to replay against
its OWN recorded decisions, which only proved the pack was internally consistent, not
that the engine still returns them. Replay now reconstructs the engine and checks.

Two deliberate import facts, both pinned by ``test_no_llm``:

- **No network client is imported, here or anywhere in the decision path.** Requests are
  delivered by :func:`asgi_post`, a direct ASGI call into the in-process app: no HTTP
  client library, no socket, no transport that a misconfiguration could point outward.
- **No LLM is reachable.** The engine is Yukti's deterministic breakout ruleset judging
  OTLP spans, not a model; nothing here imports an LLM SDK.
"""

from __future__ import annotations

import asyncio
import os
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from sakshi.live import DEFAULT_FLOW, Poster, TraceGate
from sakshi.reconcile import Decision, max_decision

#: The one engine configuration Sakshi's live path uses: the real Yukti serve app judging
#: each action over ``/v1/traces``. It is recorded in every live pack and rebuilt here. A
#: pack that names a different engine cannot be recomputed offline, and replay fails closed
#: rather than trust its recorded decisions.
LIVE_ENGINE = "yukti:/v1/traces"

#: The key the recompute recipe lives under in the recorded engine meta.
ENVELOPE_KEY = "envelope"

#: Ingest credential for the in-process engine. Yukti 0.3.0 binds an ingested trace to the
#: AUTHENTICATED principal (a bearer token mapped to a principal), never to the agent the
#: span claims, and gives an unauthenticated ingest the fail-closed ``unbound`` verdict. This
#: is a generated test fixture, never a real secret: it is sent only as a bearer header and is
#: never written into a span or the evidence pack (``test_live_engine_pack`` pins that).
INGEST_TOKEN = "sakshi-live-ingest-fixture"
#: The operator credential the in-process engine accepts on its control plane. Yukti 0.5.0
#: refuses an agent's ingest credential there (an agent must never declare its own
#: envelope), so the envelope is declared with this separate credential. A test fixture
#: like the ingest token, never a real secret, and never written into a pack.
OPERATOR_TOKEN = "sakshi-live-operator-fixture"
OPERATOR = "sakshi-supervisor"
#: Yukti routes that change governance; they take the operator credential.
CONTROL_PATHS = frozenset({"/v1/envelopes", "/api/mode"})


async def asgi_post(
    app: Any, path: str, body: dict[str, Any], headers: dict[str, str]
) -> tuple[int, dict[str, Any]]:
    """POST ``body`` as JSON to an in-process ASGI ``app`` and return ``(status, json)``.

    One ASGI ``http`` call, no HTTP client library and no socket: the request and
    response are plain in-memory messages.
    """
    import json

    raw = json.dumps(body).encode()
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "root_path": "",
        "headers": [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(raw)).encode()),
        ]
        + [(k.lower().encode(), v.encode()) for k, v in headers.items()],
        "client": ("in-process", 0),
        "server": ("sakshi", 80),
    }
    sent = False
    status = 500
    chunks: list[bytes] = []

    async def receive() -> dict[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": raw, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        nonlocal status
        if message["type"] == "http.response.start":
            status = int(message["status"])
        elif message["type"] == "http.response.body":
            chunks.append(message.get("body", b""))

    await app(scope, receive, send)
    text = b"".join(chunks).decode() or "{}"
    return status, dict(json.loads(text))


def build_engine(
    *,
    unbound_decision: str,
    principal: str,
    token: str,
    more_principals: dict[str, str] | None = None,
) -> Any:
    """The real Yukti serve app, configured as in production: ``principal`` holds the
    ingest credential ``token`` (and each ``more_principals`` agent its own credential,
    ``{agent: token}``), and the control plane takes the separate operator credential,
    so every envelope is declared by an operator and never by an agent."""
    from yukti.core.policy.base import Decision as YuktiDecision
    from yukti.serve.api import create_app

    ingest = {token: principal}
    ingest.update({tok: agent for agent, tok in (more_principals or {}).items()})
    return create_app(
        run_simulator=False,
        unbound_agent_decision=YuktiDecision[unbound_decision],
        ingest_principals=ingest,
        operator_principals={OPERATOR_TOKEN: OPERATOR},
    )


def agent_token(agent: str) -> str:
    """The generated ingest-fixture credential for a delegated sub-agent (never a real
    secret, never written into a span or a pack)."""
    return f"{INGEST_TOKEN}-{agent}"


def yukti_version() -> str:
    """The installed Yukti version string, stamped into a live pack and checked on replay."""
    import yukti

    return str(getattr(yukti, "__version__", "unknown"))


@contextmanager
def in_process_yukti_poster(
    *,
    mode: str = "breakout",
    unbound_decision: str = "DENY",
    principal: str,
    token: str = INGEST_TOKEN,
    authenticate: bool = True,
) -> Iterator[Poster]:
    """A sync ``Poster`` backed by one real in-process Yukti serve app.

    No API key and no network socket: each request is one direct ASGI call into the app
    (:func:`asgi_post`). ``mode`` selects the ruleset (read at startup); ``unbound_decision`` is the
    fail-closed verdict for an unauthenticated ingest. The app is kept alive across calls
    and torn down on exit. This is the canonical offline engine both the live example and
    ``replay`` build; it opens no network connection.

    Yukti 0.3.0 binds each ingested trace to the AUTHENTICATED principal, so the poster
    registers ``token -> principal`` and sends ``Authorization: Bearer <token>`` on every
    request. ``principal`` must equal the agent the span claims and the envelope is
    registered under, or the engine floors the span at GATE (``identity_mismatch``).
    ``authenticate=False`` sends no bearer, to pin the fail-closed path: an unauthenticated
    ingest binds nothing and gets ``unbound_decision``, never a silent ALLOW.

    The envelope is declared with the separate operator credential (Yukti 0.5.0 refuses an
    agent's own ingest token on its control plane), and a refused request raises instead
    of being ignored, so a run can never proceed with no envelope bound.
    """
    prev = os.environ.get("YUKTI_MODE")
    os.environ["YUKTI_MODE"] = mode  # the mode is read at app startup
    loop = asyncio.new_event_loop()
    app = build_engine(unbound_decision=unbound_decision, principal=principal, token=token)
    cm = app.router.lifespan_context(app)
    loop.run_until_complete(cm.__aenter__())
    ingest = {"Authorization": f"Bearer {token}"} if authenticate else {}
    operator = {"Authorization": f"Bearer {OPERATOR_TOKEN}"}

    def post(path: str, body: dict[str, Any]) -> dict[str, Any]:
        headers = operator if path in CONTROL_PATHS else ingest
        status, payload = loop.run_until_complete(asgi_post(app, path, body, headers))
        if status >= 400:
            raise RuntimeError(f"in-process engine refused {path}: HTTP {status} {payload}")
        return payload

    try:
        yield post
    finally:
        loop.run_until_complete(cm.__aexit__(None, None, None))
        loop.close()
        if prev is None:
            os.environ.pop("YUKTI_MODE", None)
        else:
            os.environ["YUKTI_MODE"] = prev


@contextmanager
def in_process_yukti_posters(
    *,
    agents: list[str],
    mode: str = "breakout",
    unbound_decision: str = "DENY",
) -> Iterator[dict[str, Poster]]:
    """One real in-process Yukti, one ``Poster`` per agent.

    ``agents[0]`` holds the primary ingest credential; every other agent (a delegated
    sub-agent) holds its own (:func:`agent_token`), so the engine binds each span to
    the agent that sent it. Control-plane requests go out with the operator credential
    from any poster. Same engine, lifecycle and fail-closed refusals as
    :func:`in_process_yukti_poster`.
    """
    primary, rest = agents[0], agents[1:]
    tokens = {primary: INGEST_TOKEN, **{a: agent_token(a) for a in rest}}
    prev = os.environ.get("YUKTI_MODE")
    os.environ["YUKTI_MODE"] = mode
    loop = asyncio.new_event_loop()
    app = build_engine(
        unbound_decision=unbound_decision,
        principal=primary,
        token=INGEST_TOKEN,
        more_principals={a: tokens[a] for a in rest},
    )
    cm = app.router.lifespan_context(app)
    loop.run_until_complete(cm.__aenter__())
    operator = {"Authorization": f"Bearer {OPERATOR_TOKEN}"}

    def poster_for(agent: str) -> Poster:
        ingest = {"Authorization": f"Bearer {tokens[agent]}"}

        def post(path: str, body: dict[str, Any]) -> dict[str, Any]:
            headers = operator if path in CONTROL_PATHS else ingest
            status, payload = loop.run_until_complete(asgi_post(app, path, body, headers))
            if status >= 400:
                raise RuntimeError(f"in-process engine refused {path}: HTTP {status} {payload}")
            return payload

        return post

    try:
        yield {a: poster_for(a) for a in agents}
    finally:
        loop.run_until_complete(cm.__aexit__(None, None, None))
        loop.close()
        if prev is None:
            os.environ.pop("YUKTI_MODE", None)
        else:
            os.environ["YUKTI_MODE"] = prev


def recompute_engine_decisions(
    engine_meta: dict[str, Any],
    recorded: list[dict[str, Any]],
) -> tuple[dict[tuple[str, str, str | None], Decision], list[str]]:
    """Re-judge every recorded key through the real engine and compare to the pack.

    Returns ``(recomputed, problems)``. ``recomputed`` maps each recorded
    ``(action, host, capability)`` to the verdict the live engine returns now, and is
    what replay feeds to reconciliation. ``problems`` is non-empty - and replay fails
    closed - when any of these holds:

    * the pack names an engine that cannot be rebuilt offline, or carries no envelope
      (so the decisions can only be trusted, never checked: replay refuses to);
    * the installed Yukti version differs from the one the pack recorded (the engine
      under test is not the one that produced the pack - re-attest, do not vouch);
    * a recorded decision does not reproduce (a forged or stale ``engine_decisions``).

    On a version or reconstructability problem nothing is recomputed (there is no
    trustworthy engine to run); on a per-decision mismatch the recomputed map still
    holds what the engine returned, and the mismatch is reported.
    """
    problems: list[str] = []
    engine = str(engine_meta.get("engine", ""))
    envelope = engine_meta.get(ENVELOPE_KEY)
    recorded_version = engine_meta.get("yukti_version")

    if engine != LIVE_ENGINE or not isinstance(envelope, dict):
        where = "present" if isinstance(envelope, dict) else "missing"
        problems.append(
            f"engine_decisions pack cannot be recomputed offline (engine={engine!r}, "
            f"envelope {where}); replay no longer trusts recorded decisions"
        )
        return {}, problems

    installed = yukti_version()
    if recorded_version is not None and str(recorded_version) != installed:
        problems.append(
            f"engine version mismatch: pack recorded yukti {recorded_version!r}, installed is "
            f"{installed!r} - re-attest with the recorded engine, do not vouch for it here"
        )
        return {}, problems

    agent = str(engine_meta.get("agent") or envelope.get("agent", ""))
    flow = str(engine_meta.get("flow") or DEFAULT_FLOW)
    mode = str(engine_meta.get("mode") or "breakout")
    unbound = str(engine_meta.get("unbound_decision") or "DENY")

    envelopes = engine_meta.get("envelopes")
    if isinstance(envelopes, dict) and envelopes:
        return _recompute_multi_agent(
            agent, envelopes, recorded, flow=flow, mode=mode, unbound=unbound
        )

    recomputed: dict[tuple[str, str, str | None], Decision] = {}
    with in_process_yukti_poster(mode=mode, unbound_decision=unbound, principal=agent) as post:
        gate = TraceGate(post, agent=agent, flow=flow)
        gate.register(envelope)
        for d in recorded:
            key = (d["action"], d["host"], d["capability"])
            got = gate.verdict(*key)
            recomputed[key] = got
            rec = Decision(d["decision"])
            if got != rec:
                problems.append(
                    f"engine_decisions mismatch for {key}: pack recorded {rec.value}, "
                    f"engine recomputes {got.value}"
                )
    return recomputed, problems


def _recompute_multi_agent(
    primary: str,
    envelopes: dict[str, Any],
    recorded: list[dict[str, Any]],
    *,
    flow: str,
    mode: str,
    unbound: str,
) -> tuple[dict[tuple[str, str, str | None], Decision], list[str]]:
    """Recompute a run with delegated sub-agents: register every agent's recorded
    envelope through the operator credential, judge each recorded action under the
    agents it names (the strictest verdict wins, as at run time), and compare."""
    problems: list[str] = []
    agents = [primary] + sorted(a for a in envelopes if a != primary)
    if primary not in envelopes:
        problems.append(f"multi-agent pack carries no envelope for the primary agent {primary!r}")
        return {}, problems
    recomputed: dict[tuple[str, str, str | None], Decision] = {}
    with in_process_yukti_posters(agents=agents, mode=mode, unbound_decision=unbound) as posts:
        gates = {a: TraceGate(posts[a], agent=a, flow=flow) for a in agents}
        for a in agents:
            gates[a].register(envelopes[a])
        for d in recorded:
            key = (d["action"], d["host"], d["capability"])
            named = [a for a in (d.get("agents") or agents) if a in gates]
            if not named:
                problems.append(f"engine decision for {key} names no agent with an envelope")
                continue
            got = max_decision([gates[a].verdict(*key) for a in named])
            recomputed[key] = max_decision([recomputed[key], got]) if key in recomputed else got
            rec = Decision(d["decision"])
            if got != rec:
                problems.append(
                    f"engine_decisions mismatch for {key} under {named}: pack recorded "
                    f"{rec.value}, engine recomputes {got.value}"
                )
    return recomputed, problems
