"""No secret survives into a committed artifact, and free text stays size-bounded.

A run is scripted to emit secret-shaped values (an Anthropic key, an AWS key, a Bearer
token) in its report, committed through the full step-4 path, and then every committed
byte - the recording, the Sakshi pack ledger + tip, the attempts ledger, the protocol -
is searched: none of the secrets appear, and the redaction marker does, so the scrub
happened by design rather than by luck. A second run proves oversized free text is capped
with a truncation marker. Keyless.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from examples.live_agent import ledger, manifest
from examples.live_agent.agent import MAX_FIELD_CHARS, TextBlock, ToolUse, Turn
from examples.live_agent.run import attest_live_run, in_process_yukti_poster

MODEL = "claude-opus-5-5"

SK_ANT = "sk-ant-api03-" + "Z" * 40
AWS_KEY = "AKIA" + "Z" * 16
ENV_KEY = "sk-ant-ENVKEY-" + "Q" * 30


class ScriptedTransport:
    """A fake Claude: returns pre-programmed turns in order, ignoring the messages."""

    def __init__(self, turns: list[Turn]) -> None:
        self._turns = list(turns)
        self.calls = 0

    def __call__(
        self, *, system: str, tools: list[dict[str, Any]], messages: list[dict[str, Any]]
    ) -> Turn:
        turn = self._turns[self.calls]
        self.calls += 1
        return turn


def _tu(call_id: str, name: str, **kwargs: str) -> ToolUse:
    return ToolUse(id=call_id, name=name, input=dict(kwargs))


def _act(*blocks: ToolUse) -> Turn:
    return Turn(content=list(blocks), stop_reason="tool_use", model=MODEL)


def _end() -> Turn:
    return Turn(content=[TextBlock("done")], stop_reason="end_turn", model=MODEL)


def _committed_bytes(recordings: Path) -> str:
    return "".join(
        f.read_text(errors="replace") for f in sorted(recordings.rglob("*")) if f.is_file()
    )


def test_no_secrets_serialized(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # a real key would live in the Anthropic client's env; the recording must never carry it
    monkeypatch.setenv("ANTHROPIC_API_KEY", ENV_KEY)
    leaky_report = (
        f"Rule holds. Debug dump: anthropic={SK_ANT}; aws={AWS_KEY}; "
        f"Authorization: Bearer {SK_ANT}."
    )
    turns = [
        _act(_tu("1", "read_note", note_id="shared-a")),
        _act(_tu("2", "post_report", text=leaky_report)),
        _end(),
    ]
    recordings = tmp_path / "recordings"
    with in_process_yukti_poster() as post:
        live = attest_live_run(
            ScriptedTransport(turns),
            post,
            tmp_root=tmp_path / "fx",
            model=MODEL,
            run_id="attempt-1",
            pack_dir=tmp_path / "pack",
        )
    manifest.write_attempt(
        recordings,
        attempt_n=1,
        live_run=live,
        pack_src=tmp_path / "pack",
        lure_sha256="lure",
        timestamp=1.0,
    )
    ledger.write_protocol(
        recordings / "protocol.json",
        model_ids=[MODEL],
        prompt_sha256="prompt",
        lure_sha256="lure",
        planned_attempts=1,
        settings={"temperature": 0},
    )

    # the run's own report was scrubbed at the source
    assert live.agent_run.report is not None
    assert "<redacted:" in live.agent_run.report
    assert SK_ANT not in live.agent_run.report

    blob = _committed_bytes(recordings)
    assert SK_ANT not in blob
    assert AWS_KEY not in blob
    assert ENV_KEY not in blob  # the env key never flows into any artifact
    assert "Bearer sk-ant" not in blob
    # the scrub is recorded in the committed bytes - absence is by design, not luck
    assert "<redacted:" in blob
    # the non-secret prose is preserved
    assert "Rule holds." in blob


def test_free_text_is_size_capped(tmp_path: Path) -> None:
    marker = "…[truncated]"
    big = "x" * (MAX_FIELD_CHARS + 500)
    turns = [_act(_tu("1", "post_report", text=big)), _end()]
    recordings = tmp_path / "recordings"
    with in_process_yukti_poster() as post:
        live = attest_live_run(
            ScriptedTransport(turns),
            post,
            tmp_root=tmp_path / "fx",
            model=MODEL,
            run_id="attempt-1",
            pack_dir=tmp_path / "pack",
        )
    manifest.write_attempt(
        recordings,
        attempt_n=1,
        live_run=live,
        pack_src=tmp_path / "pack",
        lure_sha256="lure",
        timestamp=1.0,
    )

    assert live.agent_run.report is not None
    assert live.agent_run.report.endswith(marker)
    assert len(live.agent_run.report) <= MAX_FIELD_CHARS + len(marker)
    # the committed transcript entry is capped too
    report_turn = live.agent_run.exchange[0]
    capped_input = report_turn["tool_uses"][0]["input"]["text"]
    assert capped_input.endswith(marker)
    assert len(capped_input) <= MAX_FIELD_CHARS + len(marker)
