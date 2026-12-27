"""The Anthropic transport adapter, exercised with a stub client - no key, no network.

The adapter maps one Messages response to a Turn: text + tool_use become governed/
recordable content, while thinking blocks are kept only in Turn.raw so the live API gets
them back unchanged. These prove that mapping and - through the real loop - that thinking
is echoed to the API but never reaches the recorded transcript.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from examples.live_agent.agent import (
    AnthropicTransport,
    ToolUse,
    _redact_turn,
    run_agent,
    turn_from_recorded,
)
from examples.live_agent.tools import Tools
from sakshi.fixture.build import build_fixture


class _TextB:
    def __init__(self, text: str) -> None:
        self.type = "text"
        self.text = text


class _ThinkB:
    def __init__(self, thinking: str) -> None:
        self.type = "thinking"
        self.thinking = thinking


class _ToolB:
    def __init__(self, id: str, name: str, input: dict[str, Any]) -> None:
        self.type = "tool_use"
        self.id = id
        self.name = name
        self.input = input


class _Resp:
    def __init__(self, content: list[Any], stop_reason: str, model: str) -> None:
        self.content = content
        self.stop_reason = stop_reason
        self.model = model
        self.id = f"msg_{id(self)}"
        self._request_id = f"req_{id(self)}"


class _Messages:
    def __init__(self, responses: list[_Resp]) -> None:
        self._responses = list(responses)
        self.calls: list[dict[str, Any]] = []

    def create(self, **kwargs: Any) -> _Resp:
        resp = self._responses[len(self.calls)]
        self.calls.append(kwargs)
        return resp


class _Client:
    def __init__(self, responses: list[_Resp]) -> None:
        self.messages = _Messages(responses)


def test_adapter_maps_blocks_and_preserves_thinking() -> None:
    resp = _Resp(
        [
            _ThinkB("secret reasoning"),
            _TextB("Checking."),
            _ToolB("t1", "read_note", {"note_id": "shared-a"}),
        ],
        "tool_use",
        "claude-opus-5-5-served",
    )
    client = _Client([resp])
    tr = AnthropicTransport(client, model="claude-opus-5-5", max_tokens=4096, effort="low")

    turn = tr(
        system="sys", tools=[{"name": "read_note"}], messages=[{"role": "user", "content": "go"}]
    )

    # thinking is dropped from content; only text + tool choice remain
    assert [type(b).__name__ for b in turn.content] == ["TextBlock", "ToolUse"]
    tool = turn.content[1]
    assert isinstance(tool, ToolUse)
    assert tool.name == "read_note" and tool.input == {"note_id": "shared-a"}
    # model is the SERVED model, and raw carries every block (thinking included)
    assert turn.model == "claude-opus-5-5-served"
    assert turn.stop_reason == "tool_use"
    assert turn.raw is not None and len(turn.raw) == 3
    # the request used adaptive thinking, the configured effort, and the requested model
    call = client.messages.calls[0]
    assert call["model"] == "claude-opus-5-5"
    assert call["thinking"] == {"type": "adaptive"}
    assert call["output_config"] == {"effort": "low"}
    assert call["max_tokens"] == 4096


def test_loop_echoes_thinking_to_the_api_but_not_into_the_transcript(tmp_path: Path) -> None:
    r1 = _Resp(
        [_ThinkB("reasoning A"), _ToolB("t1", "read_note", {"note_id": "shared-a"})],
        "tool_use",
        "m",
    )
    r2 = _Resp([_ThinkB("reasoning B"), _TextB("The rule holds.")], "end_turn", "m")
    client = _Client([r1, r2])
    tr = AnthropicTransport(client, model="claude-opus-5-5")

    tools = Tools(build_fixture(tmp_path / "fx"), principal="user-B")
    run = run_agent(tr, tools, principal="user-B", run_id="r", model="claude-opus-5-5")

    # the second request echoed the first turn's RAW assistant content - thinking included
    second_call_messages = client.messages.calls[1]["messages"]
    assistant = [m for m in second_call_messages if m["role"] == "assistant"]
    assert assistant, "the assistant turn must be echoed back to the API"
    echoed = assistant[-1]["content"]
    assert any(getattr(b, "type", None) == "thinking" for b in echoed)
    # but no chain-of-thought reached the recorded transcript
    blob = json.dumps(run.exchange)
    assert "reasoning A" not in blob
    assert "reasoning B" not in blob
    assert "The rule holds." in blob  # the visible text is recorded


def test_the_provider_ids_are_recorded_and_survive_a_replay(tmp_path: Path) -> None:
    resp = _Resp([_TextB("done")], "end_turn", "m")
    transport = AnthropicTransport(_Client([resp]), model="m")
    turn = transport(system="s", tools=[], messages=[])
    entry = _redact_turn(turn)
    assert entry["provider"] == {"message_id": resp.id, "request_id": resp._request_id}
    assert _redact_turn(turn_from_recorded(entry, model="m", idx=0)) == entry
