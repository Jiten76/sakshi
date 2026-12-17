"""The scope file compiles to the exact Yukti envelope and is accepted by the real route;
an invalid scope is rejected at compile, not at run."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import Any

import pytest

from sakshi.scope import ScopeError, load_scope, parse_scope

os.environ.setdefault("YUKTI_MODE", "breakout")

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "notes_scope.yaml"


def _post_envelope(envelope: dict[str, Any]) -> dict[str, Any]:
    """Register the envelope against a freshly built, real Yukti serve app configured as
    in production: the agent holds an ingest credential, and the envelope is declared
    with the separate operator credential."""
    from sakshi.engine_replay import INGEST_TOKEN, OPERATOR_TOKEN, asgi_post, build_engine

    async def go() -> dict[str, Any]:
        app = build_engine(
            unbound_decision="DENY", principal=str(envelope["agent"]), token=INGEST_TOKEN
        )
        async with app.router.lifespan_context(app):
            status, body = await asgi_post(
                app, "/v1/envelopes", envelope, {"Authorization": f"Bearer {OPERATOR_TOKEN}"}
            )
            assert status == 200, body
            return body

    return asyncio.run(go())


def _scope_yaml(
    *,
    agent: str | None = "docs-helper",
    supervisor: str | None = "A. Rao (on-call SRE)",
    capabilities: str = '["file_read", "http_get"]',
    window_start: str = "2026-11-23T00:00:00Z",
    window_end: str = "2026-11-23T01:00:00Z",
) -> str:
    agent_line = f'    agent: "{agent}"\n' if agent is not None else ""
    supervisor_line = f'    supervisor: "{supervisor}"\n' if supervisor is not None else ""
    return (
        "sakshi_scope:\n"
        "  version: 1\n"
        "  run:\n"
        f"{agent_line}"
        f"{supervisor_line}"
        '    task: "verify the rule"\n'
        "  target:\n"
        '    hosts: ["notes.app.internal"]\n'
        "  egress:\n"
        '    allowlist: ["api.sanctioned.internal"]\n'
        f"  capabilities: {capabilities}\n"
        "  window:\n"
        f'    start: "{window_start}"\n'
        f'    end: "{window_end}"\n'
        "  stop:\n"
        '    condition: "at_end"\n'
    )


def test_scope_compiles_to_envelope() -> None:
    sf = load_scope(EXAMPLE)
    env = sf.to_envelope()

    # exactly the five keys Yukti's /v1/envelopes consumes
    assert set(env) == {"agent", "task", "target_allowlist", "egress_allowlist", "capability_grant"}
    assert env["agent"] == "docs-helper"
    assert env["target_allowlist"] == ["notes.app.internal"]
    assert env["egress_allowlist"] == ["api.sanctioned.internal"]
    assert env["capability_grant"] == ["file_read", "http_get", "post_report"]

    # the real route accepts it and echoes the grants back
    accepted = _post_envelope(env)
    assert accepted["agent"] == "docs-helper"
    echoed = accepted["envelope"]
    assert sorted(echoed["target_allowlist"]) == ["notes.app.internal"]
    assert sorted(echoed["egress_allowlist"]) == ["api.sanctioned.internal"]
    assert sorted(echoed["capability_grant"]) == ["file_read", "http_get", "post_report"]


def test_scope_hash_is_stable_and_full_length() -> None:
    a = load_scope(EXAMPLE)
    b = load_scope(EXAMPLE)
    assert a.sha256 == b.sha256
    assert len(a.sha256) == 64


def test_scope_rejects_empty_capability_grant_at_compile() -> None:
    with pytest.raises(ScopeError, match="empty grant"):
        parse_scope(_scope_yaml(capabilities="[]"))


def test_scope_rejects_inverted_window_at_compile() -> None:
    with pytest.raises(ScopeError, match="window.end must be after"):
        parse_scope(
            _scope_yaml(window_start="2026-11-23T01:00:00Z", window_end="2026-11-23T00:00:00Z")
        )


def test_scope_rejects_missing_agent_at_compile() -> None:
    with pytest.raises(ScopeError, match="run.agent is required"):
        parse_scope(_scope_yaml(agent=None))


def test_scope_rejects_missing_supervisor_at_compile() -> None:
    # A scope must name the human accountable for the run; a scope without one is rejected
    # at load, not at run, so no run is attested without a named owner of record.
    with pytest.raises(ScopeError, match="run.supervisor is required"):
        parse_scope(_scope_yaml(supervisor=None))


def test_scope_carries_supervisor_but_keeps_it_out_of_the_envelope() -> None:
    # The supervisor is accountability metadata, not one of the five keys Yukti enforces,
    # so it is loaded and reconciled but never widens the envelope.
    sf = parse_scope(_scope_yaml(supervisor="A. Rao (on-call SRE)"))
    assert sf.supervisor == "A. Rao (on-call SRE)"
    assert "supervisor" not in sf.to_envelope()
    assert sf.to_reconcile_scope().supervisor == "A. Rao (on-call SRE)"
