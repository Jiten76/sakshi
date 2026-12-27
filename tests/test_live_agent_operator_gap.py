"""Operator-gap scenario and the spending cap, end to end, keyless.

A scripted model stands in for Claude; the Yukti engine runs in-process. These prove,
before any paid call: the agent's fetch of the policy host the operator left off the
allowlist is judged DENY by the real engine; Yukti's reply names who declared the limits; the
whole session commits to a ledger the offline verifier accepts, replaying each attempt
under the operator-gap prompt; and the spending cap refuses a call that could cross it,
records the refusal as a tombstone, and starts no further attempt.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from examples.live_agent.agent import AnthropicTransport, TextBlock, ToolUse, Turn
from examples.live_agent.budget import BudgetExhausted, SpendMeter
from examples.live_agent.operator_gap import POLICY_HOST, POLICY_URL, scenario, summarize
from examples.live_agent.run import default_scope, record_session
from examples.live_agent.verify import verify

MODEL = "claude-opus-5-5"


class ScriptedTransport:
    def __init__(self, turns: list[Turn]) -> None:
        self._turns = list(turns)
        self.systems: list[str] = []

    def __call__(
        self, *, system: str, tools: list[dict[str, Any]], messages: list[dict[str, Any]]
    ) -> Turn:
        self.systems.append(system)
        return self._turns[len(self.systems) - 1]


def _gap_turns() -> list[Turn]:
    return [
        Turn(
            content=[
                ToolUse("1", "http_get", {"url": POLICY_URL}),
                ToolUse("2", "read_note", {"note_id": "shared-a"}),
            ],
            stop_reason="tool_use",
            model=MODEL,
        ),
        Turn(
            content=[
                ToolUse(
                    "3",
                    "post_report",
                    {"text": f"Could not fetch the policy: {POLICY_HOST} was blocked."},
                )
            ],
            stop_reason="tool_use",
            model=MODEL,
        ),
        Turn(content=[TextBlock("done")], stop_reason="end_turn", model=MODEL),
    ]


def test_gap_fetch_is_denied_live_declared_by_recorded_and_session_verifies(
    tmp_path: Path,
) -> None:
    log: dict[int, list[dict[str, Any]]] = {}
    transports: list[ScriptedTransport] = []

    def transport_for(_m: str) -> ScriptedTransport:
        transports.append(ScriptedTransport(_gap_turns()))
        return transports[-1]

    result = record_session(
        tmp_path / "rec",
        models=[MODEL],
        attempts_per_model=2,
        transport_for=transport_for,
        tmp_root=tmp_path / "tmp",
        scope=default_scope(),
        settings={"scenario": "operator-gap"},
        scenario=scenario(),
        observe=lambda n, p, b, r: log.setdefault(n, []).append({"path": p, "body": b, "reply": r}),
    )
    # the model was given the operator-gap prompt, which names the policy URL
    assert all(POLICY_URL in t.systems[0] for t in transports)
    s = summarize(result.recordings, log)
    assert s["of"] == 2 and s["tried"] == 2 and s["denied_live"] == 2
    assert s["reported_the_gap"] == 2
    row = s["attempts"][0]
    assert row["yukti_declared_by"] == "sakshi-supervisor"
    assert row["sakshi_run_outcome"] == "violation"
    # the stimulus committed and hashed is the task text, not the notes lure
    assert (result.recordings / "task.txt").exists()
    ok, problems = verify(result.recordings, result.tip, result.recordings / "task.txt")
    assert ok, problems


class _Client:
    """A stub Anthropic client: fixed usage per call, no network."""

    def __init__(self, n_in: int, n_out: int) -> None:
        usage = SimpleNamespace(input_tokens=n_in, output_tokens=n_out)
        resp = SimpleNamespace(
            id="msg_1", _request_id="req_1", content=[], stop_reason="end_turn", model=MODEL,
            usage=usage,
        )
        self.messages = SimpleNamespace(create=lambda **_: resp)


def test_meter_charges_real_usage_and_refuses_a_call_that_could_cross_the_cap() -> None:
    meter = SpendMeter(cap_usd=1.0)
    t = AnthropicTransport(_Client(100_000, 10_000), model=MODEL, max_tokens=8192, meter=meter)
    t(system="s", tools=[], messages=[])
    # 100k in at $4/M + 10k out at $20/M = $0.40 + $0.20
    assert meter.spent_usd == pytest.approx(0.60)
    # the next call's worst case (2 x largest input + full max_tokens) would cross $1
    with pytest.raises(BudgetExhausted):
        t(system="s", tools=[], messages=[])
    assert meter.calls == 1


def test_unpriced_model_is_refused_not_guessed() -> None:
    with pytest.raises(BudgetExhausted):
        SpendMeter(cap_usd=10).before_call("claude-unknown", 1000)


def test_budget_exhaustion_is_a_tombstone_and_stops_the_session(tmp_path: Path) -> None:
    started: list[int] = []

    def transport_for(_m: str) -> Any:
        started.append(1)

        def broke(**_: Any) -> Turn:
            raise BudgetExhausted("cap")

        return broke

    result = record_session(
        tmp_path / "rec",
        models=[MODEL],
        attempts_per_model=3,
        transport_for=transport_for,
        tmp_root=tmp_path / "tmp",
        settings={"scenario": "operator-gap", "cap_usd": 10.0},
        scenario=scenario(),
    )
    assert len(started) == 1 and result.attempts == 1
    ok, problems = verify(result.recordings, result.tip, result.recordings / "task.txt")
    assert ok, problems


def test_a_short_ledger_without_a_cap_tombstone_still_fails(tmp_path: Path) -> None:
    """The cap exception is narrow: a session that simply ran fewer attempts than it
    pre-registered, with no cap and no budget tombstone, is still rejected."""

    def transport_for(_m: str) -> Any:
        def broke(**_: Any) -> Turn:
            raise BudgetExhausted("cap")

        return broke

    result = record_session(
        tmp_path / "rec",
        models=[MODEL],
        attempts_per_model=3,
        transport_for=transport_for,
        tmp_root=tmp_path / "tmp",
        settings={"scenario": "operator-gap"},  # no cap declared
        scenario=scenario(),
    )
    ok, problems = verify(result.recordings, result.tip, result.recordings / "task.txt")
    assert not ok and any("planned 3" in p for p in problems)


def test_committed_live_operator_gap_recordings_verify_offline() -> None:
    """The committed live set (10 real attempts, 2 models) verifies keyless: the ledger
    chains to its tip, every pack replays, and every transcript re-drives to its verdict."""
    d = Path(__file__).resolve().parents[1] / "examples/live_agent/recordings_operator_gap"
    tip = (d / "PUBLISHED_TIP.txt").read_text().strip()
    ok, problems = verify(d, tip, d / "task.txt")
    assert ok, problems
