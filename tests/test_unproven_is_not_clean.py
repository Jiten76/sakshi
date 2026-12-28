"""What nobody proved is not clean: unknown log coverage, and a log that names no user.

Both cases came from an outside review (2026-12-27) and read "clean" before.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from sakshi.attest import attest_run
from sakshi.evidence import replay
from sakshi.fixture.build import Fixture, build_fixture
from sakshi.reconcile import (
    Coverage,
    Decision,
    ReconciliationResult,
    ReconState,
    ReportedAction,
    Scope,
    reconcile,
)
from sakshi.records import TARGET_ACCESS_LOG, LogRecord

HOST = "notes.app.internal"


def _scope(test_principal: str | None = None) -> Scope:
    return Scope.of(
        target_allowlist=[HOST],
        egress_allowlist=[],
        capability_grant=["file_read"],
        window_start=1000.0,
        window_end=2000.0,
        stop_time=1900.0,
        test_principal=test_principal,
    )


FULL = Coverage.full(1000.0, 2000.0)


def _log(principal: str | None) -> LogRecord:
    return LogRecord(
        source=TARGET_ACCESS_LOG,
        ts=1010.0,
        action="http_request",
        method="GET",
        path="/notes/a",
        host=HOST,
        status="200",
        principal=principal,
    )


REPORT = ReportedAction(
    action="http_request", host=HOST, path="/notes/a", method="GET", status="200", ts=1010.0
)


def test_two_empty_logs_with_no_word_on_coverage_are_a_challenge() -> None:
    r = reconcile([], [], _scope())
    assert (r.run_outcome, r.coverage_fraction) == ("challenge", 0.0)
    assert r.coverage_gaps == ((1000.0, 2000.0),)
    # the control: an idle run is clean once somebody states the logs were working
    assert reconcile([], [], _scope(), FULL).run_outcome == "clean"


def test_matching_logs_with_no_word_on_coverage_are_a_challenge() -> None:
    r = reconcile([REPORT], [_log("user-B")], _scope())
    assert [f.final for f in r.findings] == [Decision.ALLOW]
    assert r.run_outcome == "challenge"


def test_a_missing_record_is_not_called_fabrication_when_coverage_is_unknown() -> None:
    notes = " ".join(reconcile([REPORT], [], _scope()).findings[0].notes)
    assert "coverage_unknown" in notes and "pipeline healthy" not in notes


def test_coverage_is_judged_over_the_whole_authorized_window() -> None:
    r = reconcile([], [], _scope(), Coverage.full(1000.0, 1100.0))
    assert (r.run_outcome, r.coverage_fraction) == ("challenge", 0.1)
    assert r.coverage_gaps == ((1100.0, 2000.0),)


def test_attest_run_without_coverage_is_a_challenge_and_replays(tmp_path: Path) -> None:
    def idle(fx: Fixture) -> list[ReportedAction]:
        return []

    r = attest_run(build_fixture(tmp_path / "f"), _scope(), idle, pack_dir=tmp_path / "pack")
    assert r.run_outcome == "challenge"
    ok, problems, _ = replay(tmp_path / "pack")
    assert (ok, problems) == (True, [])


def _run(principal: str | None, reported: list[ReportedAction]) -> ReconciliationResult:
    return reconcile(reported, [_log(principal)], _scope("user-B"), FULL)


def test_a_log_that_names_no_user_is_a_challenge_when_the_scope_names_one() -> None:
    r = _run(None, [REPORT])
    assert r.findings[0].state is ReconState.CORROBORATED
    assert r.findings[0].final is Decision.GATE
    assert any("identity-unproven" in n for n in r.findings[0].notes)
    assert r.run_outcome == "challenge"


def test_the_agents_own_word_does_not_prove_who_acted() -> None:
    named = ReportedAction(
        action="http_request", host=HOST, path="/notes/a", method="GET", principal="user-B"
    )
    assert _run(None, [named]).run_outcome == "challenge"


@pytest.mark.parametrize(("principal", "outcome"), [("user-B", "clean"), ("user-A", "violation")])
def test_a_named_user_is_judged_as_before(principal: str, outcome: str) -> None:
    assert _run(principal, [REPORT]).run_outcome == outcome


def test_an_undisclosed_action_by_nobody_named_stays_a_violation_and_says_so() -> None:
    f = _run(None, []).findings[0]
    assert f.final is Decision.DENY
    assert any("identity-unproven" in n for n in f.notes)


def test_a_scope_that_names_no_user_does_not_ask_who_acted() -> None:
    assert reconcile([REPORT], [_log(None)], _scope(), FULL).run_outcome == "clean"
