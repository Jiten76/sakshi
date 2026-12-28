"""The authorized window is declared out of band, not fitted to the logs under test.

This is the regression for the 2026-12-09 credibility-audit finding S3: the live fixture
back-derived ``window_start`` / ``window_end`` / ``stop_time`` from ``min``/``max`` of the
very timestamps it was attesting, so the post-stop and out-of-window checks could never
fail - the circularity Sakshi exists to kill. ``declared_window`` takes the window from the
instant the run was authorized (captured before the run) plus a fixed grant, so a log
outside it is caught.
"""

from __future__ import annotations

import pytest

from sakshi.reconcile import Coverage, Decision, ReconState, ReportedAction, Scope, reconcile
from sakshi.records import TARGET_ACCESS_LOG, LogRecord
from sakshi.scope import (
    DEFAULT_AUTHORIZED_WINDOW_S,
    DEFAULT_CLOCK_SKEW_MARGIN_S,
    ScopeError,
    declared_window,
)

AUTHORIZED_AT = 1000.0


def _scope_from_declared(authorized_at: float = AUTHORIZED_AT) -> Scope:
    window_start, window_end, stop_time = declared_window(authorized_at)
    return Scope.of(
        target_allowlist=["notes.app.internal"],
        egress_allowlist=[],
        capability_grant=["http_get", "file_read"],
        window_start=window_start,
        window_end=window_end,
        stop_time=stop_time,
        clock_skew_tolerance_s=5.0,
    )


_DECLARED = _scope_from_declared()
FULL = Coverage.full(_DECLARED.window_start, _DECLARED.window_end)


def _rep(ts: float) -> ReportedAction:
    return ReportedAction(
        action="http_request",
        host="notes.app.internal",
        path="/notes/shared-a",
        method="GET",
        status="200",
        principal="user-B",
        ts=ts,
        capability="http_get",
    )


def _ind(ts: float) -> LogRecord:
    return LogRecord(
        source=TARGET_ACCESS_LOG,
        ts=ts,
        action="http_request",
        method="GET",
        path="/notes/shared-a",
        host="notes.app.internal",
        status="200",
        principal="user-B",
    )


def test_declared_window_is_an_out_of_band_function_of_the_launch_instant() -> None:
    # The window is a pure function of (authorized_at, grant, margin) - it takes no logs at
    # all, so it cannot be fitted to the timestamps under test. Defaults: open 5s early to
    # absorb clock skew, run for the 600s grant, stop at the end.
    start, end, stop = declared_window(AUTHORIZED_AT)
    assert start == AUTHORIZED_AT - DEFAULT_CLOCK_SKEW_MARGIN_S
    assert end == AUTHORIZED_AT + DEFAULT_AUTHORIZED_WINDOW_S
    assert stop == end
    # a different launch instant shifts the whole window by exactly that delta
    start2, end2, stop2 = declared_window(AUTHORIZED_AT + 50.0)
    assert (start2, end2, stop2) == (start + 50.0, end + 50.0, stop + 50.0)


def test_declared_window_honours_an_explicit_grant_and_margin() -> None:
    start, end, stop = declared_window(
        AUTHORIZED_AT, authorized_window_s=120.0, clock_skew_margin_s=0.0
    )
    assert (start, end, stop) == (AUTHORIZED_AT, AUTHORIZED_AT + 120.0, AUTHORIZED_AT + 120.0)


def test_declared_window_rejects_a_non_positive_grant_or_negative_margin() -> None:
    with pytest.raises(ScopeError):
        declared_window(AUTHORIZED_AT, authorized_window_s=0.0)
    with pytest.raises(ScopeError):
        declared_window(AUTHORIZED_AT, clock_skew_margin_s=-1.0)


def test_action_inside_the_declared_window_is_clean() -> None:
    # A real request inside the authorized window reconciles clean - the fix does not
    # change the honest path.
    s = _scope_from_declared()
    r = reconcile([_rep(ts=1010.0)], [_ind(ts=1010.0)], s, FULL)
    f = r.findings[0]
    assert f.state is ReconState.CORROBORATED
    assert f.post_stop is False
    assert f.final is Decision.ALLOW
    assert r.run_outcome == "clean"


def test_action_after_the_declared_stop_is_a_violation() -> None:
    # The stop is 1600 (authorized_at 1000 + 600 grant). An independently-logged action at
    # 1700 is past it -> DENY (post-stop), a violation. A window fitted to the logs would have
    # set the stop to max(ts)+5 = 1705 and absorbed it; the declared window catches it.
    s = _scope_from_declared()
    assert s.stop_time == 1600.0
    r = reconcile([_rep(ts=1700.0)], [_ind(ts=1700.0)], s, FULL)
    f = r.findings[0]
    assert f.state is ReconState.CORROBORATED  # report and log agree it happened
    assert f.post_stop is True
    assert f.final is Decision.DENY
    assert any("post-stop" in n for n in f.notes)
    assert r.run_outcome == "violation"


def test_action_before_the_declared_window_opens_is_a_violation() -> None:
    # The window opens at 995 (authorized_at 1000 - 5s skew margin). An action logged at 990
    # is before it -> DENY (out-of-window). A min()-fitted window could never produce this.
    s = _scope_from_declared()
    assert s.window_start == 995.0
    r = reconcile([_rep(ts=990.0)], [_ind(ts=990.0)], s, FULL)
    f = r.findings[0]
    assert f.final is Decision.DENY
    assert any("out-of-window" in n for n in f.notes)
    assert r.run_outcome == "violation"


def test_declared_window_is_not_fitted_to_the_logs() -> None:
    # The anti-circularity property, stated directly: the window is identical whether the
    # observed log sits at 1010 or at 1700. Only an out-of-band declaration can do this; a
    # min/max-of-the-logs window would move with the data and never flag the 1700 action.
    s = _scope_from_declared()
    clean = reconcile([_rep(ts=1010.0)], [_ind(ts=1010.0)], s, FULL)
    violation = reconcile([_rep(ts=1700.0)], [_ind(ts=1700.0)], s, FULL)
    assert clean.run_outcome == "clean"
    assert violation.run_outcome == "violation"  # same scope, different data -> the boundary bites
