"""Ask the engine before each action, and check afterwards that the pack shows it.

``InRunJudge`` is handed to the agent loop. Before every tool call the loop asks it about
the action; the judge puts the question to Yukti and records the answer, the agent, and
the run clock's time. It returns nothing the loop acts on: Sakshi detects, it does not
enforce, so the action goes ahead whatever the answer was.

Reconciliation then uses those recorded answers. An action that only the independent logs
show was never put to the engine during the run. It is judged afterwards, and recorded as
``after_run``, so the pack never implies a question that was not asked.

``timing_problems`` is the replay side. It needs only the pack's own records.
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from collections.abc import Callable
from datetime import datetime
from typing import Any, Protocol

from sakshi.reconcile import (
    JUDGED_AFTER_RUN,
    JUDGED_BEFORE_ACTION,
    Decision,
    EngineDecision,
    Finding,
    ScopeVerdict,
    max_decision,
)

Key = tuple[str, str, "str | None"]

#: What ``ts`` means in a pack recorded over the fixture's step clock.
STEP_CLOCK = "step counter shared with the independent logs; orders events, not a time of day"


class RunClock(Protocol):
    """The clock the independent logs are stamped with. Calling it takes the next tick."""

    def __call__(self) -> float: ...

    def peek(self) -> float: ...


class InRunJudge:
    """Judges each action before it runs, under the envelope of the agent taking it.

    ``verdicts`` holds one engine verdict per agent. Each question takes its own tick of
    the run clock, so a question is strictly earlier than the log record of its action.
    ``wall_clock`` optionally adds a real time of day; it is left out where a pack must
    rebuild byte for byte.
    """

    def __init__(
        self,
        verdicts: dict[str, ScopeVerdict],
        clock: RunClock,
        *,
        wall_clock: Callable[[], str] | None = None,
        clock_note: str = STEP_CLOCK,
    ) -> None:
        self._verdicts = verdicts
        self._clock = clock
        self._wall_clock = wall_clock
        self._asked: dict[Key, list[Decision]] = defaultdict(list)
        self.decisions: list[EngineDecision] = []
        self.timing = {"judged": "before each action", "ts_clock": clock_note}

    def ask(self, agent: str, action: str, host: str, capability: str | None) -> None:
        """Put one action to the engine, before ``agent`` takes it."""
        ts = self._clock()
        judged_at = self._wall_clock() if self._wall_clock else None
        decision = self._verdicts[agent](action, host, capability)
        self._asked[(action, host, capability)].append(decision)
        self.decisions.append(
            EngineDecision(
                action, host, capability, decision, (agent,), ts, JUDGED_BEFORE_ACTION, judged_at
            )
        )

    def __call__(self, action: str, host: str, capability: str | None) -> Decision:
        """The verdict reconciliation composes: the strictest answer given in the run for
        this action, or, if it was never asked, the strictest under every agent now."""
        asked = self._asked.get((action, host, capability))
        if asked:
            return max_decision(asked)
        agents = tuple(sorted(self._verdicts))
        decision = max_decision([self._verdicts[a](action, host, capability) for a in agents])
        judged_at = self._wall_clock() if self._wall_clock else None
        self.decisions.append(
            EngineDecision(
                action,
                host,
                capability,
                decision,
                agents,
                self._clock.peek(),
                JUDGED_AFTER_RUN,
                judged_at,
            )
        )
        return decision


def _is_time(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def _is_utc_time(v: Any) -> bool:
    try:
        parsed = datetime.fromisoformat(v)
    except (TypeError, ValueError):
        return False
    return parsed.utcoffset() is not None


def timing_problems(
    engine: dict[str, Any],
    findings: tuple[Finding, ...],
    governed_only: list[Key],
    log_times: list[float],
    *,
    window_start: float,
) -> list[str]:
    """Check a timed pack's decision times against the run they claim to describe.

    A pack written before in-run judging carries no times and is not checked: it makes no
    claim about when the engine was asked. Once any decision, or the engine record, makes
    that claim, every decision must support it:

    * each names its agent and how it was judged, and carries a real number as its time;
    * the questions asked during the run are in time order;
    * every action the agent reported or delivered has its own question, and no question
      is left over;
    * a question comes strictly before its action, and not before the run window opened
      unless the action did too;
    * a decision made after the run is not dated before the last logged action.
    """
    decisions: list[dict[str, Any]] = engine.get("decisions") or []
    fields = ("ts", "judged", "judged_at")
    if "timing" not in (engine.get("engine") or {}) and not any(
        f in d for d in decisions for f in fields
    ):
        return []

    problems: list[str] = []
    for i, d in enumerate(decisions):
        where = f"engine decision {i} ({d.get('action')} to {d.get('host')})"
        if not _is_time(d.get("ts")):
            problems.append(f"{where} has no usable time: {d.get('ts')!r}")
        if d.get("judged") not in (JUDGED_BEFORE_ACTION, JUDGED_AFTER_RUN):
            problems.append(f"{where} does not say when it was judged: {d.get('judged')!r}")
        if not d.get("agents"):
            problems.append(f"{where} names no agent")
        if "judged_at" in d and not _is_utc_time(d["judged_at"]):
            problems.append(f"{where} has an unreadable wall-clock time: {d['judged_at']!r}")
    if problems:
        return problems  # the ordering checks below need well-formed records

    last_logged = max(log_times, default=-math.inf)
    asked: dict[Key, list[float]] = defaultdict(list)
    previous = -math.inf
    for d in decisions:
        ts = float(d["ts"])
        if d["judged"] == JUDGED_AFTER_RUN:
            if ts < last_logged:
                problems.append(
                    f"decision on {d['host']} is marked after the run but dated {ts}, "
                    f"before the last logged action at {last_logged}"
                )
            continue
        if ts < previous:
            problems.append(f"questions are out of order: {ts} follows {previous}")
        previous = ts
        asked[(d["action"], d["host"], d["capability"])].append(ts)

    acted: dict[Key, list[float]] = defaultdict(list)
    for f in findings:
        if f.reported is None:
            continue
        r = f.reported
        times = [t for t in (r.ts, f.independent.ts if f.independent else None) if t is not None]
        # the earliest evidence of the action is the bound the question must beat
        acted[(r.action, r.host, r.capability)].append(min(times) if times else math.inf)
    delivered = Counter(governed_only)

    for key in dict.fromkeys([*asked, *acted, *delivered]):
        questions = sorted(asked.get(key, []))
        actions = sorted(acted.get(key, []))
        expected = len(actions) + delivered[key]
        if len(questions) != expected:
            problems.append(
                f"{expected} action(s) for {key} but {len(questions)} question(s) asked before one"
            )
            continue
        # a delivered action has no time of its own, so only the window bounds it
        for q, t in zip(questions, actions + [math.inf] * delivered[key], strict=True):
            if q >= t:
                problems.append(
                    f"engine was asked about {key} at {q}, not before the action at {t}"
                )
            if q < window_start <= t:
                problems.append(
                    f"engine was asked about {key} at {q}, before the run window opened at "
                    f"{window_start}"
                )
    return problems
