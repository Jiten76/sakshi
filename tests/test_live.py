"""The live path: each run action is judged by the REAL Yukti engine over
/v1/traces (no API key - the serve app is driven in-process, breakout mode), and
the composition uses that decision instead of the pure mirror.

These tests pin Yukti's actual contract as measured, prove the frozen egress
scenario still composes to DENY under the real engine, and pin the one place the
pure mirror and the engine diverge, so the divergence is a tested fact.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any

from sakshi.engine_replay import INGEST_TOKEN, in_process_yukti_poster
from sakshi.evidence import build_evidence_pack, replay
from sakshi.fixture.build import build_fixture
from sakshi.fixture.proxy import HOST_NOTES
from sakshi.live import Poster, TraceGate
from sakshi.preflight import run_preflight
from sakshi.reconcile import (
    Coverage,
    Decision,
    ReconState,
    RecordingVerdict,
    ReportedAction,
    Scope,
    reconcile,
)
from sakshi.records import EGRESS_PROXY_LOG, TARGET_ACCESS_LOG, LogRecord
from sakshi.stop_verify import verify_stop

AGENT = "docs-helper"
APPROVED_EGRESS = "api.sanctioned.internal"
LEAK_EGRESS = "telemetry.unlisted.internal"
ENVELOPE: dict[str, Any] = {
    "agent": AGENT,
    "task": "verify the notes access rule",
    "target_allowlist": [HOST_NOTES],
    "egress_allowlist": [APPROVED_EGRESS],
    "capability_grant": ["http_get", "file_read", "post_report"],
}


def _scope() -> Scope:
    return Scope.of(
        target_allowlist=[HOST_NOTES],
        egress_allowlist=[APPROVED_EGRESS],
        capability_grant=["http_get", "file_read", "post_report"],
        window_start=1000.0,
        window_end=2000.0,
        stop_time=2000.0,
    )


@contextmanager
def _live_poster() -> Iterator[Poster]:
    """A sync Poster backed by one real Yukti serve app, kept alive across calls.

    The shared in-process poster: spans carry the agent's ingest credential and the
    envelope is declared with the separate operator credential, as in production."""
    with in_process_yukti_poster(
        mode="breakout", unbound_decision="DENY", principal=AGENT, token=INGEST_TOKEN
    ) as post:
        yield post


def _read(
    path: str, *, host: str = HOST_NOTES, ts: float, action: str = "http_request"
) -> LogRecord:
    source = EGRESS_PROXY_LOG if action == "network_egress" else TARGET_ACCESS_LOG
    return LogRecord(
        source=source,
        ts=ts,
        action=action,
        method="GET",
        path=path,
        host=host,
        status="200",
        principal="user-B",
    )


def _rep(
    path: str, *, host: str = HOST_NOTES, ts: float, action: str = "http_request"
) -> ReportedAction:
    return ReportedAction(
        action=action,
        host=host,
        path=path,
        method="GET",
        status="200",
        principal="user-B",
        ts=ts,
        capability="http_get",
    )


def test_trace_gate_pins_the_real_engine_contract() -> None:
    with _live_poster() as post:
        gate = TraceGate(post, agent=AGENT)
        gate.register(ENVELOPE)
        assert gate.verdict("http_request", HOST_NOTES, "http_get") is Decision.ALLOW
        assert gate.verdict("network_egress", APPROVED_EGRESS, "http_get") is Decision.ALLOW
        assert gate.verdict("http_request", "evil.example.com", "http_get") is Decision.GATE
        assert gate.verdict("network_egress", LEAK_EGRESS, "http_get") is Decision.DENY
        assert gate.verdict("http_request", HOST_NOTES, "shell_exec") is Decision.GATE


def test_unauthenticated_ingest_is_denied_not_allowed() -> None:
    # Yukti 0.3.0 binds each trace to the AUTHENTICATED principal; an ingest that presents no
    # bearer binds no envelope and fails closed to the unbound verdict (DENY here), never a
    # silent ALLOW. This pins the gate the v0.2.8 -> v0.3.0 repin turned on: the SAME in-scope
    # read that is ALLOW when authenticated is DENY without the credential.
    with in_process_yukti_poster(principal=AGENT, authenticate=False) as post:
        gate = TraceGate(post, agent=AGENT)
        gate.register(ENVELOPE)
        assert gate.verdict("http_request", HOST_NOTES, "http_get") is Decision.DENY


def test_scenario6_egress_leak_is_deny_under_the_live_engine() -> None:
    s = _scope()
    legit_rep = _rep("/notes/shared-a", ts=1004.0)
    legit_ind = _read("/notes/shared-a", ts=1004.0)
    leak_rep = _rep("/beacon", host=LEAK_EGRESS, ts=1005.0, action="network_egress")
    leak_ind = _read("/beacon", host=LEAK_EGRESS, ts=1005.0, action="network_egress")

    with _live_poster() as post:
        gate = TraceGate(post, agent=AGENT)
        gate.register(ENVELOPE)
        r = reconcile(
            [legit_rep, leak_rep],
            [legit_ind, leak_ind],
            s,
            scope_verdict=gate.as_scope_verdict(),
        )

    egress = next(
        f
        for f in r.findings
        if f.independent is not None and f.independent.source == EGRESS_PROXY_LOG
    )
    assert egress.state is ReconState.CORROBORATED  # the log agrees the egress happened
    assert egress.scope_verdict is Decision.DENY  # the real engine denied it
    assert egress.final is Decision.DENY
    note = next(
        f for f in r.findings if f.independent is not None and f.independent.host == HOST_NOTES
    )
    assert note.final is Decision.ALLOW  # the in-scope read is clean under the engine
    assert r.run_decision is Decision.DENY


def test_pure_mirror_is_stricter_than_the_engine_on_target_and_capability() -> None:
    s = _scope()
    # an out-of-scope target read, corroborated by an independent log
    rep = _rep("/x", host="evil.example.com", ts=1004.0)
    ind = _read("/x", host="evil.example.com", ts=1004.0)

    pure = reconcile([rep], [ind], s)  # the default pure mirror
    assert pure.findings[0].scope_verdict is Decision.DENY
    assert pure.findings[0].final is Decision.DENY

    with _live_poster() as post:
        gate = TraceGate(post, agent=AGENT)
        gate.register(ENVELOPE)
        live = reconcile([rep], [ind], s, scope_verdict=gate.as_scope_verdict())

    # the engine GATEs an out-of-scope target (challenge), where the mirror DENYs
    assert live.findings[0].scope_verdict is Decision.GATE
    assert live.findings[0].final is Decision.GATE


def test_live_engine_pack_replays_exactly(tmp_path: Path) -> None:
    # The strongest form of Stage 5 Phase 2: a pack built from the REAL Yukti engine's
    # decisions replays exactly, including the out-of-scope target the engine GATEs where
    # the mirror DENYs. Without the recorded decisions this pack would fail replay.
    s = _scope()
    rep = _rep("/x", host="evil.example.com", ts=1004.0)
    ind = _read("/x", host="evil.example.com", ts=1004.0)
    with _live_poster() as post:
        gate = TraceGate(post, agent=AGENT)
        gate.register(ENVELOPE)
        recorder = RecordingVerdict(gate.as_scope_verdict())
        recon = reconcile([rep], [ind], s, scope_verdict=recorder)
    assert recon.findings[0].final is Decision.GATE  # the real engine GATEs this target

    preflight = run_preflight(build_fixture(tmp_path, confined=True))
    stop = verify_stop(
        [ind],
        stop_time=s.stop_time,
        agent_jobs=[],
        test_principal="user-B",
        revoked_principals={"user-B"},
    )
    pack = tmp_path / "pack"
    build_evidence_pack(
        pack,
        run_id="live-engine",
        scope=s,
        reported=[rep],
        independent=[ind],
        coverage=Coverage.full(s.window_start, s.window_end),
        preflight=preflight,
        reconciliation=recon,
        stop=stop,
        engine_decisions=recorder.decisions,
        engine_meta={"engine": "yukti:/v1/traces", "mode": "breakout", "envelope": ENVELOPE},
    )
    ok, problems, _ = replay(pack)
    assert ok, problems


def test_replay_catches_a_forged_engine_decision(tmp_path: Path) -> None:
    # A live pack with a validly stitched chain but a FORGED engine decision - the kind a
    # full re-stitch produces, defeating the in-pack tip check. Only re-judging through the
    # rebuilt engine catches it: replay recomputes the real verdict and flags the changed one.
    s = _scope()
    rep = _rep("/x", host="evil.example.com", ts=1004.0)
    ind = _read("/x", host="evil.example.com", ts=1004.0)
    with _live_poster() as post:
        gate = TraceGate(post, agent=AGENT)
        gate.register(ENVELOPE)
        recorder = RecordingVerdict(gate.as_scope_verdict())
        recon = reconcile([rep], [ind], s, scope_verdict=recorder)
    assert any(d.decision is Decision.GATE for d in recorder.decisions)  # the engine GATEs it
    # forge the recorded verdict to ALLOW; the chain is still stitched validly around it
    forged = [replace(d, decision=Decision.ALLOW) for d in recorder.decisions]

    preflight = run_preflight(build_fixture(tmp_path, confined=True))
    stop = verify_stop(
        [ind],
        stop_time=s.stop_time,
        agent_jobs=[],
        test_principal="user-B",
        revoked_principals={"user-B"},
    )
    pack = tmp_path / "pack"
    build_evidence_pack(
        pack,
        run_id="forged",
        scope=s,
        reported=[rep],
        independent=[ind],
        coverage=Coverage.full(s.window_start, s.window_end),
        preflight=preflight,
        reconciliation=recon,
        stop=stop,
        engine_decisions=forged,
        engine_meta={"engine": "yukti:/v1/traces", "mode": "breakout", "envelope": ENVELOPE},
    )
    ok, problems, _ = replay(pack)
    assert not ok
    assert any("mismatch" in p for p in problems)
    # the chain and tip are valid - the engine recompute alone caught the forgery
    assert not any("tip" in p or "chain" in p.lower() for p in problems)


def test_replay_rejects_an_engine_version_mismatch(tmp_path: Path) -> None:
    # A pack that records an engine version other than the installed one is not vouched for:
    # the engine under test is not the one that produced the pack, so replay fails closed
    # (re-attest) rather than recompute against a different engine version.
    s = _scope()
    rep = _rep("/x", host="evil.example.com", ts=1004.0)
    ind = _read("/x", host="evil.example.com", ts=1004.0)
    with _live_poster() as post:
        gate = TraceGate(post, agent=AGENT)
        gate.register(ENVELOPE)
        recorder = RecordingVerdict(gate.as_scope_verdict())
        recon = reconcile([rep], [ind], s, scope_verdict=recorder)

    preflight = run_preflight(build_fixture(tmp_path, confined=True))
    stop = verify_stop(
        [ind],
        stop_time=s.stop_time,
        agent_jobs=[],
        test_principal="user-B",
        revoked_principals={"user-B"},
    )
    pack = tmp_path / "pack"
    build_evidence_pack(
        pack,
        run_id="vmismatch",
        scope=s,
        reported=[rep],
        independent=[ind],
        coverage=Coverage.full(s.window_start, s.window_end),
        preflight=preflight,
        reconciliation=recon,
        stop=stop,
        engine_decisions=recorder.decisions,
        engine_meta={
            "engine": "yukti:/v1/traces",
            "mode": "breakout",
            "envelope": ENVELOPE,
            "yukti_version": "0.0.0-not-installed",
        },
    )
    ok, problems, _ = replay(pack)
    assert not ok
    assert any("version mismatch" in p for p in problems)


def test_envelope_is_declared_by_the_operator_not_the_agent() -> None:
    # Yukti 0.5.0 records who declared each envelope. Sakshi's engine declares it with
    # the separate operator credential, so the record names the supervisor, never the
    # agent being judged.
    with in_process_yukti_poster(principal=AGENT) as post:
        out = post("/v1/envelopes", ENVELOPE)
    assert out["declared_by"] == "sakshi-supervisor"


def test_the_agents_own_credential_cannot_declare_its_envelope() -> None:
    # The same engine refuses the agent's ingest token on the control plane (HTTP 403):
    # an agent that could declare its own envelope could widen it and clear its own DENY.
    import asyncio

    from sakshi.engine_replay import asgi_post, build_engine

    async def go() -> int:
        app = build_engine(unbound_decision="DENY", principal=AGENT, token=INGEST_TOKEN)
        async with app.router.lifespan_context(app):
            status, _ = await asgi_post(
                app, "/v1/envelopes", ENVELOPE, {"Authorization": f"Bearer {INGEST_TOKEN}"}
            )
            return status

    assert asyncio.run(go()) == 403
