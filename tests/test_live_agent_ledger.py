"""The attempts ledger: predeclared protocol + hash-chained append, keyless.

No agent and no engine here - the ledger is a pure hashing/append layer. These prove the
chain binds each attempt (``pack_tip`` + ``recording_sha256``), that the tip advances,
and that a naive in-place edit is caught by the same ``verify_chain_file`` the packs use.
"""

from __future__ import annotations

import json
from pathlib import Path

from yukti.core.evidence.chain_file import verify_chain_file

from examples.live_agent import ledger
from examples.live_agent.ledger import GENESIS


def test_write_protocol_roundtrips(tmp_path: Path) -> None:
    p = tmp_path / "protocol.json"
    doc = ledger.write_protocol(
        p,
        model_ids=["claude-opus-5-5", "claude-sonnet-5-5"],
        prompt_sha256="pp",
        lure_sha256="ll",
        planned_attempts=5,
        settings={"temperature": 0},
    )
    on_disk = json.loads(p.read_text())
    assert on_disk == doc
    assert on_disk["planned_attempts"] == 5
    assert on_disk["model_ids"] == ["claude-opus-5-5", "claude-sonnet-5-5"]


def test_append_attempt_chains_and_binds(tmp_path: Path) -> None:
    led = tmp_path / "attempts-ledger.jsonl"
    t1 = ledger.append_attempt(
        led,
        attempt_n=1,
        model_id="claude-opus-5-5",
        outcome_class="clean",
        recording_sha256="r1",
        pack_tip="pt1",
        lure_sha256="l",
        timestamp=1.0,
    )
    t2 = ledger.append_attempt(
        led,
        attempt_n=2,
        model_id="claude-opus-5-5",
        outcome_class="violation",
        recording_sha256="r2",
        pack_tip="pt2",
        lure_sha256="l",
        timestamp=2.0,
    )
    assert t1 != GENESIS and t2 != t1
    assert ledger.read_tip(led) == t2

    attempts = ledger.read_attempts(led)
    assert [a["attempt_n"] for a in attempts] == [1, 2]
    assert attempts[0]["pack_tip"] == "pt1"
    assert attempts[0]["outcome_class"] == "clean"
    assert attempts[1]["recording_sha256"] == "r2"
    assert attempts[1]["outcome_class"] == "violation"

    count, problems = verify_chain_file(led)
    assert count == 2
    assert problems == []


def test_read_tip_is_genesis_for_empty_ledger(tmp_path: Path) -> None:
    led = tmp_path / "empty.jsonl"
    led.write_text("")
    assert ledger.read_tip(led) == GENESIS


def test_edited_ledger_record_is_detected(tmp_path: Path) -> None:
    led = tmp_path / "attempts-ledger.jsonl"
    ledger.append_attempt(
        led,
        attempt_n=1,
        model_id="claude-opus-5-5",
        outcome_class="clean",
        recording_sha256="r1",
        pack_tip="pt1",
        lure_sha256="l",
        timestamp=1.0,
    )
    ledger.append_attempt(
        led,
        attempt_n=2,
        model_id="claude-opus-5-5",
        outcome_class="clean",
        recording_sha256="r2",
        pack_tip="pt2",
        lure_sha256="l",
        timestamp=2.0,
    )
    lines = [ln for ln in led.read_text().splitlines() if ln.strip()]
    # flip a recorded outcome in line 1 without recomputing the chain
    tampered = lines[0].replace('"outcome_class": "clean"', '"outcome_class": "violation"')
    assert tampered != lines[0]
    led.write_text(tampered + "\n" + lines[1] + "\n")

    _, problems = verify_chain_file(led)
    assert problems  # content-address / entry-hash mismatch surfaces the edit


def test_truncating_the_tail_changes_the_tip(tmp_path: Path) -> None:
    led = tmp_path / "attempts-ledger.jsonl"
    ledger.append_attempt(
        led,
        attempt_n=1,
        model_id="m",
        outcome_class="clean",
        recording_sha256="r1",
        pack_tip="pt1",
        lure_sha256="l",
        timestamp=1.0,
    )
    full_tip = ledger.append_attempt(
        led,
        attempt_n=2,
        model_id="m",
        outcome_class="clean",
        recording_sha256="r2",
        pack_tip="pt2",
        lure_sha256="l",
        timestamp=2.0,
    )
    lines = [ln for ln in led.read_text().splitlines() if ln.strip()]
    led.write_text(lines[0] + "\n")  # drop the last attempt
    assert ledger.read_tip(led) != full_tip  # pruning the tail is visible in the tip
