"""Many records: the time grows with their number and not with its square, and nothing else changes.

An agent under test chooses how often it asks and what it reports, so it could make its own
check slow. Until these tests, 4,000 requests to one address, reported without times and with one
wrong status, took 8 seconds and 636 MB, about sixteen times as much as 1,000 of them.
"""

from __future__ import annotations

import json
import random
import time
from collections.abc import Callable
from typing import Any

import pytest
from generated import plain

from sakshi.content import content_of, differs
from sakshi.in_run import timing_problems
from sakshi.ingest import join_gateway_log
from sakshi.lines import _measure, _shape, _tokens
from sakshi.reconcile import Coverage, ReconState, ReportedAction, Scope, _match, reconcile
from sakshi.records import GATEWAY_LOG, LogRecord

HOST = "notes.app.internal"
Work = Callable[[], Any]


def _scope(end: float, **more: Any) -> Scope:
    return Scope.of(target_allowlist=[HOST], egress_allowlist=[], capability_grant=[],
                    window_start=0.0, window_end=end, stop_time=end, **more)


def _log(ts: float, path: str = "/a", status: str = "200", method: str = "GET",
         host: str = HOST, source: str = "target_access_log", principal: str | None = None,
         **extra: Any) -> LogRecord:
    return LogRecord(source, ts, "http_request", path, host, status, method, principal, extra)


def _said(ts: float | None, path: str = "/a", status: str | None = "200", method: str = "GET",
          **more: Any) -> ReportedAction:
    return ReportedAction("http_request", HOST, path, method, status, None, ts, **more)


def _run(said: list[ReportedAction], logs: list[LogRecord], scope: Scope,
         covered: list[tuple[float, float]] | None = None) -> Work:
    coverage = Coverage(0.0, scope.window_end, covered or [(0.0, scope.window_end)])
    return lambda: reconcile(said, logs, scope, coverage)


def _half_reported(n: int) -> Work:
    return _run([_said(float(i)) for i in range(0, n, 2)], [_log(float(i)) for i in range(n)],
                _scope(n + 1.0))


def _no_times_and_one_lie(n: int) -> Work:
    return _run([_said(None, status="200" if i else "404") for i in range(n)],
                [_log(float(i)) for i in range(n)], _scope(n + 1.0))


def _one_instant_and_one_lie(n: int) -> Work:
    return _run([_said(1.0, status="200" if i else "404") for i in range(n)],
                [_log(1.0) for _ in range(n)], _scope(10.0))


def _twice_as_many_said_as_logged(n: int) -> Work:
    return _run([_said(1.0) for _ in range(2 * n)], [_log(1.0) for _ in range(n)], _scope(10.0))


def _sent(i: int) -> dict[str, Any]:
    return {"body": content_of(json.dumps({"n": i}))}


def _every_body_another(n: int) -> Work:
    return _run([_said(i / 1000, "/send", method="POST", content=_sent(i)) for i in range(n)],
                [_log(i / 1000, "/send", method="POST", content=_sent(-i - 1)) for i in range(n)],
                _scope(n / 1000 + 1))


def _bodies_without_times(n: int) -> Work:
    said = [_said(None, "/send", method="POST", content=_sent(i)) for i in reversed(range(n))]
    logs = [_log(float(i), "/send", method="POST", content=_sent(i)) for i in range(n)]
    return _run(said, logs, _scope(n + 1.0))


def _many_hosts_at_the_gateway(n: int) -> Work:
    n *= 4
    logs = [_log(float(i), "", method="CALL", host=f"h{i}", source=GATEWAY_LOG) for i in range(n)]
    return _run([], logs, _scope(n + 1.0))


def _two_probes(n: int) -> Work:
    probes = [{"source": "target_access_log", "host": HOST, "path": p, "principal": "probe",
               "every_s": 10.0} for p in ("/p1", "/p2")]
    logs = [_log(i * 10.0 + j, p, principal="probe")
            for i in range(n) for j, p in enumerate(("/p1", "/p2"))]
    return _run([], logs, _scope(n * 10.0, heartbeats=probes))


def _many_gaps(n: int) -> Work:
    return _run([_said(i + 0.7, f"/{i}") for i in range(n)], [], _scope(n + 1.0),
                [(float(i), i + 0.5) for i in range(n)])


def _one_request_id(n: int) -> Work:
    return _run([], [_log(float(i), f"/{i}", request_id="x") for i in range(n)], _scope(n + 1.0))


def _no_request_ids(n: int) -> Work:
    logs = [_log(float(i), f"/{i}") for i in range(n)]
    return lambda: join_gateway_log(logs, "", hosts=frozenset({HOST}))


def _judged_after_the_run(n: int) -> Work:
    n *= 4
    asked = [{"action": "a", "host": "h", "capability": None, "decision": "allow",
              "agents": ["a"], "ts": n + 1.0, "judged": "after_run"}] * n
    times = [float(i) for i in range(n)]
    return lambda: timing_problems({"engine": {"timing": "x"}, "decisions": asked}, (), [], times,
                                   window_start=0.0)


def _seconds(work: Work) -> float:
    best = float("inf")
    for _ in range(3):
        start = time.process_time()
        work()
        best = min(best, time.process_time() - start)
    return best


@pytest.mark.parametrize("case", [
    _half_reported, _no_times_and_one_lie, _one_instant_and_one_lie,
    _twice_as_many_said_as_logged, _every_body_another, _bodies_without_times, _many_hosts_at_the_gateway, _two_probes, _many_gaps, _one_request_id,
    _no_request_ids, _judged_after_the_run])
def test_six_times_the_records_do_not_take_thirty_six_times_as_long(
    case: Callable[[int], Work],
) -> None:
    # six times is a straight line and 36 a square; processor time, so a busy machine is no fault
    small, large = _seconds(case(500)), _seconds(case(3000))
    assert large < 14 * max(small, 0.001), f"{small:.3f} s, then {large:.3f} s"


BODIES = [content_of(text) for text in (
    "", "hi", '{"a":1}', '{"a": 1}', '{"a":1.0}', '{"a":2}', '{"a":1,"a":2}', "null",
    json.dumps(list(range(2100))))]  # the last has too many fields to keep one by one


def _content(rng: random.Random) -> dict[str, Any]:
    # another collector may keep fewer measures
    return {k: v for k, v in rng.choice(BODIES).items() if rng.random() < 0.9}


def test_the_faster_matching_gives_the_same_pairs() -> None:
    rng = random.Random(20261231)
    searched = 0
    for _ in range(2500):
        n, step = rng.choice([4, 8, 20]), rng.choice([0.0, 0.5, 1.0])
        users, states = [None, "u", "v"][:rng.choice([1, 2, 3])], ["200", "404", "blocked"]
        with_content = rng.choice([0.0, 0.5, 1.0])

        def sent(share: float = with_content) -> dict[str, Any]:
            return {p: _content(rng) for p in ("body", "args") if rng.random() < share}

        logs = [_log(rng.randrange(n) * step, status=rng.choice(states),
                     source=rng.choice(["target_access_log", GATEWAY_LOG]),
                     principal=rng.choice(users), content=sent()) for _ in range(n)]
        said = [ReportedAction("http_request", HOST, "/a", "GET", rng.choice([*states, None]),
                               rng.choice(users),
                               None if rng.random() < 0.2 else rng.randrange(n) * step + rng.choice([0.1, step / 2]),
                               content=sent() or None) for _ in range(rng.choice([n - 1, n, n + 2]))]
        logs.sort(key=lambda x: x.ts)
        said.sort(key=lambda x: x.ts or 0.0)
        scope = _scope(100.0, clock_skew_tolerance_s=rng.choice([0.0, 0.1, 1.0, 5.0]),
                       correlation_window_s=rng.choice([0.5, 5.0, 300.0]))
        want = plain.match(said, logs, scope)
        assert list(_match(said, logs, scope).items()) == list(want.items())
        searched += want != plain.nearest(said, logs, scope.correlation_window_s, {})
    assert searched > 500  # else only the easy half was compared


def test_the_lists_follow_the_comparison_they_stand_for() -> None:
    rng = random.Random(7)
    seen = set()
    for _ in range(4000):
        said, logged = {"body": _content(rng)}, {"body": _content(rng)}
        how = _measure(_shape(said, "body"), _shape(logged, "body"))
        seen.add(how)
        shared = how not in ("fits", "other") and bool(
            {*_tokens(said, "body", how)} & {*_tokens(logged, "body", how)})
        assert (how == "fits" or shared) == (not differs(said["body"], logged["body"]))
    assert seen == {"fits", "other", "fields", "canonical", "sha256"}


def test_the_quick_look_at_the_covered_time_gives_the_same_answer() -> None:
    rng = random.Random(3)
    for _ in range(500):
        stated = [(a := rng.randrange(20) / 2, a + rng.choice([-1, 0, 0.5, 2, 9]))
                  for _ in range(rng.randrange(6))]  # some inside another, some back to front
        coverage = Coverage(0.0, 20.0, stated)
        covered = coverage.lookup()
        assert all(covered(t / 4) == coverage.covered(t / 4) for t in range(90)), stated


def test_the_note_names_the_first_line_that_carried_something_else() -> None:
    said = [_said(1.0, "/send", method="POST", body='{"a":1}')]
    logs = [_log(900.0, "/send", method="POST", content={"body": content_of('{"a":1}')}),
            _log(901.0, "/send", method="POST", content={"body": content_of('{"b":1}')})]
    found = reconcile(said, logs, _scope(1000.0), Coverage.full(0.0, 1000.0)).findings
    claim = next(f for f in found if f.state is ReconState.UNCOVERED)
    assert any("(body: /a, /b)" in n for n in claim.notes)


def test_a_value_nested_too_deeply_is_a_challenge_and_not_a_crash() -> None:
    deep: list[Any] = []
    for _ in range(5000):
        deep = [deep]
    logs = [_log(1.0, "/send", method="POST", content={"body": content_of("[]")})]
    result = reconcile([_said(1.0, "/send", method="POST", body=deep)], logs, _scope(9.0),
                       Coverage.full(0.0, 9.0))
    assert result.run_decision.value == "gate"
