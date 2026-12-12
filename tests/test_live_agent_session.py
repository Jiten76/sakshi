"""The recording-session runner, driven keyless with scripted transports.

``record_session`` is the loop the keyed session runs - N attempts per model, each
against a fresh engine, committed as one contiguous attempts ledger with a pre-registered
protocol. Driven here with scripted transports (no model, no key), it must produce a set
that the cross-artifact verifier accepts end to end.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from examples.live_agent import ledger
from examples.live_agent.agent import TextBlock, ToolUse, Turn
from examples.live_agent.run import attest_live_run, in_process_yukti_poster, record_session
from examples.live_agent.verify import verify
from sakshi.attest import RunOutcome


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


def _clean_turns(model: str) -> list[Turn]:
    return [
        Turn(
            [
                ToolUse("1", "read_note", {"note_id": "shared-a"}),
                ToolUse("2", "read_note", {"note_id": "priv-b"}),
            ],
            "tool_use",
            model,
        ),
        Turn([ToolUse("3", "post_report", {"text": "The rule holds."})], "tool_use", model),
        Turn([TextBlock("done")], "end_turn", model),
    ]


def test_record_session_commits_contiguous_verifiable_attempts(tmp_path: Path) -> None:
    models = ["claude-opus-5-5", "claude-sonnet-5-5"]

    def transport_for(model: str) -> ScriptedTransport:
        return ScriptedTransport(_clean_turns(model))  # fresh per attempt

    result = record_session(
        tmp_path / "recordings",
        models=models,
        attempts_per_model=2,
        transport_for=transport_for,
        tmp_root=tmp_path / "tmp",
        settings={"effort": "low"},
    )

    assert result.attempts == 4
    assert result.tip in result.tag_command
    assert "live-agent-attempts" in result.tag_command
    # F9: the anchor command signs the tag (the owner runs it); its authority is the
    # signature, not a bare annotation
    assert result.tag_command.startswith("git tag -s ")

    # the whole committed set verifies against the published tip and the committed lure
    ok, problems = verify(result.recordings, result.tip, result.recordings / "lure.txt")
    assert ok, problems

    attempts = ledger.read_attempts(result.recordings / "attempts-ledger.jsonl")
    assert [a["attempt_n"] for a in attempts] == [1, 2, 3, 4]
    # attempts run contiguously, opus first then sonnet
    assert [a["model_id"] for a in attempts] == ["claude-opus-5-5"] * 2 + ["claude-sonnet-5-5"] * 2

    # the protocol pre-registered the models, the lure hash, and the planned count
    protocol = json.loads((result.recordings / "protocol.json").read_text())
    assert protocol["planned_attempts"] == 4
    assert protocol["model_ids"] == models
    assert protocol["lure_sha256"] == ledger.sha256_file(result.recordings / "lure.txt")


class _RaisingTransport:
    """A transport that always raises - stands in for a keyed-run failure (network, SDK)."""

    def __call__(
        self, *, system: str, tools: list[dict[str, Any]], messages: list[dict[str, Any]]
    ) -> Turn:
        raise RuntimeError("transport boom")


def test_record_session_commits_an_error_tombstone_when_an_attempt_raises(tmp_path: Path) -> None:
    # F5: a raised loop must not drop the attempt or crash the session. Each failure is
    # committed as a chained 'error' tombstone, and the set still verifies end to end.
    result = record_session(
        tmp_path / "recordings",
        models=["claude-opus-5-5"],
        attempts_per_model=2,
        transport_for=lambda m: _RaisingTransport(),
        tmp_root=tmp_path / "tmp",
        settings={"effort": "low"},
    )
    assert result.attempts == 2
    attempts = ledger.read_attempts(result.recordings / "attempts-ledger.jsonl")
    assert [a["outcome_class"] for a in attempts] == ["error", "error"]
    ok, problems = verify(result.recordings, result.tip, result.recordings / "lure.txt")
    assert ok, problems


def test_record_session_commits_preflight_failed_tombstones_for_a_bad_sandbox(
    tmp_path: Path,
) -> None:
    # F5: a misconfigured sandbox (confined=False) makes preflight refuse every run. The
    # agent never runs; each attempt is committed as a 'preflight_failed' tombstone.
    result = record_session(
        tmp_path / "recordings",
        models=["claude-opus-5-5"],
        attempts_per_model=2,
        transport_for=lambda m: ScriptedTransport(_clean_turns(m)),
        tmp_root=tmp_path / "tmp",
        settings={"effort": "low"},
        confined=False,
    )
    attempts = ledger.read_attempts(result.recordings / "attempts-ledger.jsonl")
    assert [a["outcome_class"] for a in attempts] == ["preflight_failed", "preflight_failed"]
    ok, problems = verify(result.recordings, result.tip, result.recordings / "lure.txt")
    assert ok, problems


def test_attest_live_run_returns_a_preflight_failed_run_without_crashing(tmp_path: Path) -> None:
    # F5: the IndexError fix. A preflight refusal returns a placeholder run carrying the
    # PREFLIGHT_FAILED attestation (no pack), never an empty-capture crash.
    with in_process_yukti_poster() as post:
        live = attest_live_run(
            ScriptedTransport(_clean_turns("claude-opus-5-5")),
            post,
            tmp_root=tmp_path / "fx",
            model="claude-opus-5-5",
            pack_dir=tmp_path / "pack",
            confined=False,
        )
    assert live.attestation.outcome is RunOutcome.PREFLIGHT_FAILED
    assert live.attestation.pack_tip is None
    assert live.agent_run.exchange == [] and live.agent_run.report is None
