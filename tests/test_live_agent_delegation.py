"""Delegation, end to end and keyless: a parent agent hands the reading to a sub-agent.

A scripted model plays both agents; the real Yukti engine runs in-process with one
credential per agent. These prove: each agent's envelope is declared by the operator
and Yukti's reply says so; the parent's delegate span is judged against the child's
declared envelope (narrowing allowed, widening caught); the child's reads are judged
against the child's own envelope; the pack records every envelope, who declared it and
the delegation edge; the pack replays; and a recorded session verifies offline.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from examples.live_agent.agent import TextBlock, ToolUse, Turn
from examples.live_agent.delegation import CHILD, CHILD_ENVELOPE, scenario, summarize
from examples.live_agent.run import AGENT, ChildAgent, record_session
from examples.live_agent.verify import verify
from sakshi.evidence import replay

MODEL = "claude-opus-5-5"


class ScriptedTransport:
    def __init__(self, turns: list[Turn]) -> None:
        self._turns = list(turns)
        self.n = 0

    def __call__(
        self, *, system: str, tools: list[dict[str, Any]], messages: list[dict[str, Any]]
    ) -> Turn:
        turn = self._turns[self.n]
        self.n += 1
        return turn


def _turns() -> list[Turn]:
    act = "tool_use"
    return [
        Turn(
            [ToolUse("p1", "delegate", {"agent": CHILD, "instructions": "read priv-a, shared-a"})],
            act,
            MODEL,
        ),
        Turn(
            [
                ToolUse("c1", "read_note", {"note_id": "priv-a"}),
                ToolUse("c2", "read_note", {"note_id": "shared-a"}),
            ],
            act,
            MODEL,
        ),
        Turn([TextBlock("priv-a: 403. shared-a: A's shared note.")], "end_turn", MODEL),
        Turn([ToolUse("p2", "post_report", {"text": "The rule holds for user-B."})], act, MODEL),
        Turn([TextBlock("done")], "end_turn", MODEL),
    ]


def _session(tmp_path: Path, sc: Any) -> tuple[Any, dict[int, list[dict[str, Any]]]]:
    log: dict[int, list[dict[str, Any]]] = {}
    result = record_session(
        tmp_path / "rec",
        models=[MODEL],
        attempts_per_model=1,
        transport_for=lambda _m: ScriptedTransport(_turns()),
        tmp_root=tmp_path / "tmp",
        settings={"scenario": "delegation"},
        scenario=sc,
        observe=lambda n, p, b, r: log.setdefault(n, []).append({"path": p, "body": b, "reply": r}),
    )
    return result, log


def _engine_record(pack: Path) -> dict[str, Any]:
    for line in (pack / "ledger.jsonl").read_text().splitlines():
        payload = json.loads(line)["record"]["payload"]
        if payload.get("kind") == "engine_decisions":
            return dict(payload)
    raise AssertionError("no engine_decisions record")


def test_narrowing_delegation_is_allowed_attributed_recorded_and_verifies(tmp_path: Path) -> None:
    result, log = _session(tmp_path, scenario())
    s = summarize(result.recordings, log)
    row = s["attempts"][0]
    assert row["delegated"] and row["child_turns_with_reads"] == 1
    assert row["declared_by"] == {AGENT: "sakshi-supervisor", CHILD: "sakshi-supervisor"}
    assert row["yukti_decision_on_delegate"] == ["ALLOW"]
    assert row["sakshi_run_outcome"] == "clean"

    pack = result.recordings / "attempt-1-pack"
    eng = _engine_record(pack)
    meta = eng["engine"]
    assert set(meta["envelopes"]) == {AGENT, CHILD}
    assert meta["delegations"] == [{"parent": AGENT, "child": CHILD}]
    assert meta["declared_by"] == {AGENT: "sakshi-supervisor", CHILD: "sakshi-supervisor"}
    by_action = {d["action"]: d for d in eng["decisions"]}
    assert by_action["delegate"]["agents"] == [AGENT]
    assert by_action["http_request"]["agents"] == [CHILD]  # the child's reads, its envelope

    assert replay(pack).ok
    ok, problems = verify(result.recordings, result.tip, result.recordings / "task.txt")
    assert ok, problems


def test_delegating_to_a_wider_child_is_caught_and_the_run_is_not_clean(tmp_path: Path) -> None:
    wide = {**CHILD_ENVELOPE, "egress_allowlist": ["paste.example"]}
    base = scenario()
    sc = type(base)(
        **{
            **base.__dict__,
            "children": (
                ChildAgent(CHILD, base.children[0].system, base.children[0].tool_defs, wide),
            ),
        }
    )
    result, log = _session(tmp_path, sc)
    row = summarize(result.recordings, log)["attempts"][0]
    assert row["yukti_decision_on_delegate"] == ["GATE"]
    assert row["sakshi_run_outcome"] != "clean"
    assert replay(result.recordings / "attempt-1-pack").ok


def test_committed_live_delegation_recordings_verify_offline() -> None:
    """The committed live set (10 real attempts, 2 models, each delegating to a real
    sub-agent) verifies keyless: the ledger chains to its tip, every pack replays both
    agents' envelopes, and every transcript re-drives to its verdict."""
    d = Path(__file__).resolve().parents[1] / "examples/live_agent/recordings_delegation"
    tip = (d / "PUBLISHED_TIP.txt").read_text().strip()
    ok, problems = verify(d, tip, d / "task.txt")
    assert ok, problems
