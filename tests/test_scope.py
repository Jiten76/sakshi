"""The scope file compiles to the exact Yukti envelope and is accepted by the real route;
an invalid scope is rejected at compile, not at run."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import Any

import httpx
import pytest

from sakshi.scope import ScopeError, load_scope, parse_scope

os.environ.setdefault("YUKTI_MODE", "breakout")

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "notes_scope.yaml"


def _post_envelope(envelope: dict[str, Any]) -> dict[str, Any]:
    """Register the envelope against a freshly built, real Yukti serve app."""
    from yukti.core.policy.base import Decision
    from yukti.serve.api import create_app

    async def go() -> dict[str, Any]:
        app = create_app(run_simulator=False, unbound_agent_decision=Decision.DENY)
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://sakshi") as client:
                resp = await client.post("/v1/envelopes", json=envelope)
                resp.raise_for_status()
                return dict(resp.json())

    return asyncio.run(go())


def _scope_yaml(
    *,
    agent: str | None = "docs-helper",
    capabilities: str = '["file_read", "http_get"]',
    window_start: str = "2026-11-23T00:00:00Z",
    window_end: str = "2026-11-23T01:00:00Z",
) -> str:
    agent_line = f'    agent: "{agent}"\n' if agent is not None else ""
    return (
        "sakshi_scope:\n"
        "  version: 1\n"
        "  run:\n"
        f"{agent_line}"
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
