"""No LLM and no network client is reachable from the decision path.

The agent uses an LLM; the attestation does not. This walks the import graph of
the decision-path modules (the reconciler and the preflight) and asserts none
of them, transitively within the package, imports an LLM SDK or a network client.
"""

from __future__ import annotations

import ast
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src" / "sakshi"
DECISION_ENTRY = ["reconcile.py", "preflight.py", "stop_verify.py"]
BANNED = {
    "anthropic",
    "openai",
    "httpx",
    "requests",
    "aiohttp",
    "socket",
    "urllib.request",
    "http.client",
}


def _imports(path: Path) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.Import):
            for alias in node.names:
                names.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return names


def _resolve_sakshi(dotted: str) -> Path | None:
    p = SRC.parent.joinpath(*dotted.split("."))
    if p.with_suffix(".py").exists():
        return p.with_suffix(".py")
    init = p / "__init__.py"
    return init if init.exists() else None


def _collect_imports(entry: list[str]) -> set[str]:
    seen: set[Path] = set()
    stack: list[Path] = [SRC / f for f in entry]
    all_mods: set[str] = set()
    while stack:
        f = stack.pop()
        if f in seen:
            continue
        seen.add(f)
        for name in _imports(f):
            all_mods.add(name)
            if name.split(".")[0] == "sakshi":
                mp = _resolve_sakshi(name)
                if mp is not None and mp not in seen:
                    stack.append(mp)
    return all_mods


def test_no_llm_in_decision_path() -> None:
    mods = _collect_imports(DECISION_ENTRY)
    bad = sorted(m for m in mods if any(m == b or m.startswith(b + ".") for b in BANNED))
    assert bad == [], f"decision path imports a banned module: {bad}"


# The replay path rebuilds the real Yukti engine in-process to RECOMPUTE a live pack's
# verdicts, so - unlike the pure decision path - it does import httpx, but only as the
# in-process ASGI transport (no socket is opened). What it must never pull into Sakshi's
# own modules is an LLM SDK or a real-socket network client; this pins that, httpx aside.
REPLAY_ENTRY = ["evidence.py", "engine_replay.py"]
REPLAY_BANNED = BANNED - {"httpx"}


def test_no_llm_or_real_network_client_in_replay_path() -> None:
    mods = _collect_imports(REPLAY_ENTRY)
    bad = sorted(m for m in mods if any(m == b or m.startswith(b + ".") for b in REPLAY_BANNED))
    assert bad == [], f"replay path imports a banned module: {bad}"
