"""The engine is asked before each action, and replay checks that the pack shows it."""

from __future__ import annotations

import asyncio
import copy
import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from yukti.core.evidence.base import EvidenceRecord, EvidenceTier
from yukti.core.evidence.chain_file import ChainFileEvidenceStore, tip_of

from examples.live_agent import tools as tools_mod
from examples.live_agent.agent import AGENT, ReplayTransport
from examples.live_agent.run import (
    LiveRun,
    _engine_posters,
    record_session,
    replay_recording,
    scenario_named,
)
from sakshi.evidence import replay
from sakshi.fixture.build import StepClock
from sakshi.in_run import InRunJudge
from sakshi.reconcile import Decision

LIVE = Path(__file__).parents[1] / "examples" / "live_agent"
SETS = {"operator-gap": "recordings_operator_gap", "delegation": "recordings_delegation"}


def _drive(scenario: str, out: Path, events: list[str] | None = None) -> LiveRun:
    """Re-drive attempt 1's real transcript through today's loop and the real engine."""
    doc = json.loads((LIVE / SETS[scenario] / "attempt-1.json").read_text())
    sc = scenario_named(scenario)
    with _engine_posters(sc) as posts:

        def spy(post: Callable[..., dict[str, Any]]) -> Callable[..., dict[str, Any]]:
            def wrapped(path: str, body: dict[str, Any]) -> dict[str, Any]:
                if events is not None and path == "/v1/traces":
                    events.append("asked")
                return post(path, body)

            return wrapped

        return replay_recording(
            doc,
            spy(posts[AGENT]),
            tmp_root=out / "fx",
            pack_dir=out / "pack",
            scenario=sc,
            child_posts={c.name: spy(posts[c.name]) for c in sc.children},
        )


def _payload(pack: Path, kind: str) -> dict[str, Any]:
    for line in (pack / "ledger.jsonl").read_text().splitlines():
        payload: dict[str, Any] = json.loads(line)["record"]["payload"]
        if payload["kind"] == kind:
            return payload
    raise AssertionError(f"no {kind} record")


def _forge(pack: Path, dst: Path, change: Callable[[dict[str, Any]], None]) -> Path:
    """Rewrite the engine record and re-chain the whole pack, as an author could."""
    dst.mkdir()
    store = ChainFileEvidenceStore(dst / "ledger.jsonl")
    for line in (pack / "ledger.jsonl").read_text().splitlines():
        r = json.loads(line)["record"]
        payload = copy.deepcopy(r["payload"])
        if payload["kind"] == "engine_decisions":
            change(payload)
        asyncio.run(
            store.write(
                EvidenceRecord(
                    sha256="",
                    trace_id=r["trace_id"],
                    tier=EvidenceTier.DECISION_GRADE,
                    payload=payload,
                    timestamp=r["timestamp"],
                )
            )
        )
    (dst / "PUBLISHED_TIP.txt").write_text(tip_of(dst / "ledger.jsonl") + "\n")
    return dst


@pytest.mark.parametrize("scenario", list(SETS))
def test_the_engine_is_asked_before_each_action(
    scenario: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    events: list[str] = []
    for name in ("read_note", "http_get", "post_report"):
        original = getattr(tools_mod.Tools, name)

        def wrapped(self: Any, *a: Any, _f: Any = original, **k: Any) -> Any:
            events.append("acted")
            return _f(self, *a, **k)

        monkeypatch.setattr(tools_mod.Tools, name, wrapped)
    _drive(scenario, tmp_path, events)
    # a delegation is itself asked about, then the sub-agent's first read is asked about
    lead = ["asked"] if scenario == "delegation" else []
    assert events == lead + ["asked", "acted"] * (len(events) // 2)
    assert events.count("asked") == 5


@pytest.mark.parametrize("scenario", list(SETS))
def test_every_decision_says_who_what_and_when(scenario: str, tmp_path: Path) -> None:
    _drive(scenario, tmp_path)
    record = _payload(tmp_path / "pack", "engine_decisions")
    assert record["engine"]["timing"]["judged"] == "before each action"
    assert len(record["decisions"]) == 5
    for d in record["decisions"]:
        assert d["agents"] and d["judged"] == "before_action" and isinstance(d["ts"], float)
        assert "judged_at" not in d  # no wall clock was passed, so the pack rebuilds exactly
    r = replay(tmp_path / "pack")
    assert r.ok, r.problems


def test_the_answer_never_changes_what_the_agent_does(tmp_path: Path) -> None:
    # detect, not enforce: the engine says DENY and the fetch is still attempted and logged
    run = _drive("operator-gap", tmp_path)
    denied = _payload(tmp_path / "pack", "engine_decisions")["decisions"][0]
    assert denied["decision"] == "deny"
    log = _payload(tmp_path / "pack", "inputs")["independent"][0]
    assert log["host"] == denied["host"] and log["ts"] > denied["ts"]
    recorded = json.loads((LIVE / SETS["operator-gap"] / "attempt-1.json").read_text())
    assert run.agent_run.exchange == recorded["exchange"]


def _set(i: int, **fields: Any) -> Callable[[dict[str, Any]], None]:
    return lambda p: p["decisions"][i].update(fields)


def _all(ts: float) -> Callable[[dict[str, Any]], None]:
    def change(p: dict[str, Any]) -> None:
        for d in p["decisions"]:
            d["ts"] = ts

    return change


def _drop_field(name: str) -> Callable[[dict[str, Any]], None]:
    return lambda p: p["decisions"][0].pop(name) and None


def _duplicate(p: dict[str, Any]) -> None:
    p["decisions"].append(copy.deepcopy(p["decisions"][-1]))


def _remove_repeat(p: dict[str, Any]) -> None:
    del p["decisions"][2]  # one of three identical-looking reads: the verdict map still covers it


FORGERIES: dict[str, tuple[Callable[[dict[str, Any]], None], str]] = {
    "every time is -1": (_all(-1.0), "before the run window"),
    "every time is after the run": (_all(1900.0), "not before the action"),
    "one time is missing": (_drop_field("ts"), "no usable time"),
    "a time is text": (_set(0, ts="1004"), "no usable time"),
    "a time is a boolean": (_set(0, ts=True), "no usable time"),
    "a time equals its action's": (_set(-2, ts=1012.0), "not before the action"),
    "questions run backwards": (_set(-1, ts=1001.0), "out of order"),
    "the agent is missing": (_drop_field("agents"), "names no agent"),
    "judged is missing": (_drop_field("judged"), "does not say when"),
    "asked in the run relabelled after": (_set(0, judged="after_run"), "0 question(s)"),
    "a question with no action": (_duplicate, "2 question(s)"),
    "an action with no question": (_remove_repeat, "2 question(s)"),
    "wall clock is not a time": (_set(0, judged_at="yesterday"), "unreadable wall-clock"),
    "wall clock has no zone": (_set(0, judged_at="2026-12-22T10:00:00"), "unreadable wall-clock"),
}


@pytest.mark.parametrize("name", list(FORGERIES))
def test_replay_rejects_times_that_do_not_fit_the_run(name: str, tmp_path: Path) -> None:
    _drive("operator-gap", tmp_path)
    change, expected = FORGERIES[name]
    r = replay(_forge(tmp_path / "pack", tmp_path / "forged", change))
    assert not r.ok
    assert any(expected in p for p in r.problems), r.problems


def test_a_recording_session_stamps_a_real_time_of_day(tmp_path: Path) -> None:
    doc = json.loads((LIVE / SETS["operator-gap"] / "attempt-1.json").read_text())
    before = datetime.now(UTC) - timedelta(seconds=1)
    result = record_session(
        tmp_path / "rec",
        models=[doc["model_id"]],
        attempts_per_model=1,
        transport_for=lambda _m: ReplayTransport(doc["exchange"], model=doc["model_id"]),
        tmp_root=tmp_path / "tmp",
        scenario=scenario_named("operator-gap"),
    )
    assert result.attempts == 1
    pack = tmp_path / "rec" / "attempt-1-pack"
    stamps = [d["judged_at"] for d in _payload(pack, "engine_decisions")["decisions"]]
    assert len(stamps) == 5
    for s in stamps:  # still readable after redaction, and from this session
        assert before <= datetime.fromisoformat(s) <= datetime.now(UTC)
    assert replay(pack).ok


def test_an_untouched_rewrite_still_replays(tmp_path: Path) -> None:
    # the control for the forgeries above: the rewrite itself is not what fails
    _drive("operator-gap", tmp_path)
    assert replay(_forge(tmp_path / "pack", tmp_path / "same", lambda p: None)).ok


def test_an_action_never_asked_about_is_recorded_as_judged_after_the_run() -> None:
    clock = StepClock(1000.0)
    judge = InRunJudge(
        {"a": lambda *_: Decision.ALLOW, "b": lambda *_: Decision.GATE},
        clock,
        wall_clock=lambda: "2026-12-22T10:00:00.000+00:00",
    )
    judge.ask("a", "http_request", "h", "read")
    clock()
    assert judge("http_request", "h", "read") is Decision.ALLOW  # the answer given in the run
    assert judge("http_request", "other", None) is Decision.GATE  # strictest over every agent
    first, second = judge.decisions
    assert (first.ts, first.judged, first.agents) == (1000.0, "before_action", ("a",))
    assert (second.ts, second.judged, second.agents) == (1002.0, "after_run", ("a", "b"))
    assert first.judged_at == "2026-12-22T10:00:00.000+00:00"


def test_an_action_repeated_by_two_agents_takes_the_strictest_answer() -> None:
    answers = {"a": Decision.ALLOW, "b": Decision.DENY}
    judge = InRunJudge({k: (lambda *_, v=v: v) for k, v in answers.items()}, StepClock())
    judge.ask("a", "x", "h", None)
    judge.ask("b", "x", "h", None)
    assert judge("x", "h", None) is Decision.DENY
    assert len(judge.decisions) == 2


COMMITTED = [LIVE / d / f"attempt-{n}-pack" for d in SETS.values() for n in range(1, 11)] + [
    Path(__file__).parent / "data" / "live_engine_pack"
]


@pytest.mark.parametrize("pack", COMMITTED, ids=lambda p: f"{p.parent.name}/{p.name}")
def test_committed_engine_packs_were_judged_before_each_action(pack: Path) -> None:
    record = _payload(pack, "engine_decisions")
    assert record["engine"]["timing"]["judged"] == "before each action"
    assert record["decisions"]
    for d in record["decisions"]:
        assert d["agents"] and d["judged"] == "before_action" and isinstance(d["ts"], float)
        if pack.parent.name in SETS.values():  # a real model session also has a time of day
            assert datetime.fromisoformat(d["judged_at"]).tzinfo is not None
