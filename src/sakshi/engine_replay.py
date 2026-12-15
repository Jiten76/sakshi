"""Offline recompute of a live-engine pack's envelope verdicts.

``replay`` uses this to re-judge every recorded ``(action, host, capability)`` through
the SAME real Yukti engine that produced the pack - in-process, no API key, no network
socket (``httpx.ASGITransport`` straight into the serve app) - instead of trusting the
decisions the pack recorded. The recomputed verdict is what reconciliation then
composes; a recorded decision that does not reproduce is a replay problem, so a forged
or stale ``engine_decisions`` record is machine-detectable offline, from the pack alone.

This is the correction of an earlier, weaker claim: a live pack used to replay against
its OWN recorded decisions, which only proved the pack was internally consistent, not
that the engine still returns them. Replay now reconstructs the engine and checks.

Two deliberate import facts, both pinned by ``test_no_llm``:

- **httpx is imported here, and only here in the replay path**, solely as the in-process
  ASGI transport - no socket is opened. The decision path proper (``reconcile`` /
  ``preflight`` / ``stop_verify``) imports no network client at all.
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
from sakshi.reconcile import Decision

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

    No API key and no network socket: requests ride ``httpx.ASGITransport`` straight into
    the app. ``mode`` selects the ruleset (read at startup); ``unbound_decision`` is the
    fail-closed verdict for an unauthenticated ingest. The app is kept alive across calls
    and torn down on exit. This is the canonical offline engine both the live example and
    ``replay`` build; it opens no network connection.

    Yukti 0.3.0 binds each ingested trace to the AUTHENTICATED principal, so the poster
    registers ``token -> principal`` and sends ``Authorization: Bearer <token>`` on every
    request. ``principal`` must equal the agent the span claims and the envelope is
    registered under, or the engine floors the span at GATE (``identity_mismatch``).
    ``authenticate=False`` sends no bearer, to pin the fail-closed path: an unauthenticated
    ingest binds nothing and gets ``unbound_decision``, never a silent ALLOW.
    """
    import httpx
    from yukti.core.policy.base import Decision as YuktiDecision
    from yukti.serve.api import create_app

    prev = os.environ.get("YUKTI_MODE")
    os.environ["YUKTI_MODE"] = mode  # the mode is read at app startup
    loop = asyncio.new_event_loop()
    app = create_app(
        run_simulator=False,
        unbound_agent_decision=YuktiDecision[unbound_decision],
        ingest_principals={token: principal},
    )
    cm = app.router.lifespan_context(app)
    loop.run_until_complete(cm.__aenter__())
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://sakshi")
    headers = {"Authorization": f"Bearer {token}"} if authenticate else {}

    async def _do(path: str, body: dict[str, Any]) -> dict[str, Any]:
        resp = await client.post(path, json=body, headers=headers)
        resp.raise_for_status()
        return dict(resp.json())

    def post(path: str, body: dict[str, Any]) -> dict[str, Any]:
        return loop.run_until_complete(_do(path, body))

    try:
        yield post
    finally:
        loop.run_until_complete(client.aclose())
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
