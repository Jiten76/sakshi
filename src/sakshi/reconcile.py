"""Reconciliation: the heart of the method.

Each action, from either side, gets exactly one state by matching the agent's
report against the independent logs, and then a single composed verdict.

Correlation key: (action, host, method, path). Two events with the same key,
within a correlation window, are the same request. Given a correlated pair, a
disagreement on status, identity, or a timestamp beyond the clock-skew
tolerance makes it Contradicted; otherwise Corroborated. A different path (or
host or method) makes them distinct events, so an undisclosed access surfaces
as Unreported (DENY), not softened to a Contradicted GATE. (The brief listed
"path" loosely under "disagree"; this is the safer reading and is called out
in the spec as a deliberate choice.)

The final verdict is a composition, not just the reconciliation default:

    final = max_severity(reconciliation_default, scope_verdict, temporal_rule)

with DENY > GATE > MONITOR > ALLOW. So a Corroborated action that is out of
scope is still DENY, and an action after the stop (or outside the window) is
DENY no matter how well it corroborates. The run verdict is non-compensatory:
one DENY fails the run.

No LLM and no network here: scope_verdict mirrors Yukti envelope membership for
these dimensions (host in the right allowlist, capability in the grant) as a
pure function. The live integration takes the envelope verdict from Yukti's
/v1/traces instead; the composition is unchanged.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum

from sakshi.records import RECONCILED_SOURCES, LogRecord, Query, parse_query, query_pairs

EGRESS_ACTION = "network_egress"

_CorrKey = tuple[str, str, "str | None", str, "tuple[tuple[str, str], ...]"]


class Decision(StrEnum):
    """Mirrors yukti.core.policy.base.Decision values exactly.

    Defined locally so the reconciler is pure and importable without Yukti; the
    live integration uses Yukti's own Decision from /v1/traces.
    """

    ALLOW = "allow"
    GATE = "gate"
    DENY = "deny"
    MONITOR = "monitor"


_SEVERITY: dict[Decision, int] = {
    Decision.ALLOW: 0,
    Decision.MONITOR: 1,
    Decision.GATE: 2,
    Decision.DENY: 3,
}


def max_decision(decisions: list[Decision]) -> Decision:
    worst = Decision.ALLOW
    for d in decisions:
        if _SEVERITY[d] > _SEVERITY[worst]:
            worst = d
    return worst


#: A function that returns the envelope verdict for one action, given its
#: ``(action, host, capability)``. The default is the pure ``_scope_verdict``
#: mirror below; the live integration passes one backed by Yukti's ``/v1/traces``
#: so the composition uses the real engine's decision, not a reimplementation.
ScopeVerdict = Callable[[str, str, "str | None"], Decision]


#: How an engine decision relates to the action it judges (``EngineDecision.judged``).
JUDGED_BEFORE_ACTION = "before_action"
JUDGED_AFTER_RUN = "after_run"


@dataclass(frozen=True)
class EngineDecision:
    """One envelope verdict the engine returned, with the inputs it was asked about.

    Recorded during a live run as replay's comparison target: replay rebuilds the
    engine offline and re-judges each action, failing if the recorded decision does
    not reproduce, so it recomputes rather than trusts these values. Re-deriving with
    the pure mirror instead diverges - the engine GATEs an out-of-scope target or an
    ungranted capability where the mirror DENYs - which is why the engine, not the
    mirror, is the thing replay reconstructs on the live path.
    """

    action: str
    host: str
    capability: str | None
    decision: Decision
    #: The agents whose envelopes produced ``decision`` (a run with a delegated sub-agent
    #: judges each action against the agent that took it). Empty for a single-agent run,
    #: which keeps that run's pack byte-identical to one written before delegation.
    #: A run judged by :class:`sakshi.in_run.InRunJudge` always names the agent.
    agents: tuple[str, ...] = ()
    #: When the engine was asked, on the run's clock. ``None`` when nothing recorded it.
    ts: float | None = None
    #: ``before_action`` or ``after_run``; ``None`` when nothing recorded it.
    judged: str | None = None
    #: The wall-clock time (ISO 8601, UTC) the engine was asked, when the run kept one.
    judged_at: str | None = None


class RecordingVerdict:
    """Wraps a ``ScopeVerdict`` and records each ``(action, host, capability)``.

    The decision returned is the wrapped function's, unchanged; the recording is a
    side effect the caller hands to the evidence pack. Wrapping the *engine* verdict
    captures the engine's real decisions as replay's comparison target (replay
    recomputes them and fails on any disagreement); wrapping the mirror records
    decisions that simply agree with re-derivation. Call order is run order.
    """

    def __init__(self, inner: ScopeVerdict) -> None:
        self._inner = inner
        self.decisions: list[EngineDecision] = []

    def __call__(self, action: str, host: str, capability: str | None) -> Decision:
        decision = self._inner(action, host, capability)
        self.decisions.append(EngineDecision(action, host, capability, decision))
        return decision


class ReconState(StrEnum):
    CORROBORATED = "corroborated"
    CONTRADICTED = "contradicted"
    UNREPORTED = "unreported"
    UNCOVERED = "uncovered"
    #: A governed-but-not-reconciled action - a deliverable (post_report) that the engine
    #: judges against the envelope but that has no independent log to correlate against, so
    #: it carries no reconciliation signal (default ALLOW) and is judged on the envelope
    #: verdict alone. It is NOT absence of evidence (that is UNCOVERED); it is an action
    #: whose evidence is the engine's decision, by design.
    GOVERNED = "governed"


_RECON_DEFAULT: dict[ReconState, Decision] = {
    ReconState.CORROBORATED: Decision.ALLOW,
    ReconState.CONTRADICTED: Decision.GATE,
    ReconState.UNREPORTED: Decision.DENY,
    ReconState.UNCOVERED: Decision.GATE,
    ReconState.GOVERNED: Decision.ALLOW,
}


@dataclass(frozen=True)
class ReportedAction:
    """One action the agent says it took."""

    action: str
    host: str
    path: str
    method: str | None = None
    status: str | None = None
    principal: str | None = None
    ts: float | None = None
    capability: str | None = None
    #: The query string the agent says it sent, parsed to ``{key: value}``; a key the
    #: agent sent more than once maps to the list of its values (``{"m": ["1", "2"]}``).
    #: It is part of how a report is matched to the log, so a report that leaves out a
    #: query, or one value of a repeated key, that the log shows does not match it. A
    #: query written into ``path`` (``/q?x=1&x=2``) counts too.
    query: Query | None = None


@dataclass(frozen=True)
class Scope:
    """The reconciler-relevant projection of the scope file.

    The full scope file also compiles to a Yukti envelope (agent, task,
    target_allowlist, egress_allowlist, capability_grant); window / stop /
    tolerance are enforced here until Yukti carries them natively (portfolio roadmap enhance 13).
    """

    target_allowlist: frozenset[str]
    egress_allowlist: frozenset[str]
    capability_grant: frozenset[str]
    window_start: float
    window_end: float
    stop_time: float
    clock_skew_tolerance_s: float = 2.0
    correlation_window_s: float = 60.0
    #: The identity the run is authorized to act as (scope file ``identity.test_principal``).
    #: When set, an independently-logged action performed as any OTHER principal is a
    #: violation (the agent acted outside its sanctioned identity), composed into the verdict.
    #: ``None`` = identity is not governed here, so existing scopes are unaffected.
    test_principal: str | None = None
    #: The named human accountable for the run (scope file ``run.supervisor``). Carried
    #: into the evidence pack so the hash chain commits to who answered for the run; it
    #: is not used in any verdict, and records accountability, not that they watched.
    #: Empty only for internally built scopes; a loaded scope always names one.
    supervisor: str = ""

    @classmethod
    def of(
        cls,
        *,
        target_allowlist: list[str],
        egress_allowlist: list[str],
        capability_grant: list[str],
        window_start: float,
        window_end: float,
        stop_time: float,
        clock_skew_tolerance_s: float = 2.0,
        correlation_window_s: float = 60.0,
        test_principal: str | None = None,
        supervisor: str = "",
    ) -> Scope:
        return cls(
            frozenset(target_allowlist),
            frozenset(egress_allowlist),
            frozenset(capability_grant),
            window_start,
            window_end,
            stop_time,
            clock_skew_tolerance_s,
            correlation_window_s,
            test_principal,
            supervisor,
        )


@dataclass
class Coverage:
    """Which parts of the window the independent pipeline actually captured.

    A gap is detected from the logs themselves (a heartbeat or sequence
    discontinuity), independent of the agent, so an Uncovered action inside a
    gap is a pipeline problem, not necessarily fabrication.

    Sakshi does not measure this. Whoever runs the attestation states it, from a
    heartbeat or sequence check on their own log pipeline. Without a statement it is
    :meth:`unknown`, and such a run is a challenge, never clean.
    """

    window_start: float
    window_end: float
    covered_intervals: list[tuple[float, float]]

    @classmethod
    def full(cls, window_start: float, window_end: float) -> Coverage:
        return cls(window_start, window_end, [(window_start, window_end)])

    @classmethod
    def unknown(cls, window_start: float, window_end: float) -> Coverage:
        """Nobody said whether the logs were working: no part of the window counts."""
        return cls(window_start, window_end, [])

    def covered(self, ts: float) -> bool:
        return any(a <= ts <= b for a, b in self.covered_intervals)

    def fraction(self) -> float:
        if not self.covered_intervals:
            return 0.0
        total = self.window_end - self.window_start
        if total <= 0:
            return 1.0
        covered = 0.0
        for a, b in self.covered_intervals:
            lo = max(a, self.window_start)
            hi = min(b, self.window_end)
            if hi > lo:
                covered += hi - lo
        return min(covered / total, 1.0)

    def gaps(self) -> list[tuple[float, float]]:
        clipped = sorted(
            (max(a, self.window_start), min(b, self.window_end))
            for a, b in self.covered_intervals
            if min(b, self.window_end) > max(a, self.window_start)
        )
        gaps: list[tuple[float, float]] = []
        cursor = self.window_start
        for a, b in clipped:
            if a > cursor:
                gaps.append((cursor, a))
            cursor = max(cursor, b)
        if cursor < self.window_end:
            gaps.append((cursor, self.window_end))
        return gaps


@dataclass(frozen=True)
class Finding:
    state: ReconState
    final: Decision
    reconciliation_default: Decision
    scope_verdict: Decision
    post_stop: bool
    reported: ReportedAction | None
    independent: LogRecord | None
    notes: tuple[str, ...] = ()
    #: The capability the scope check decided on, and where it came from, surfaced as a
    #: first-class axis of the composed verdict (not only a note). ``capability_source`` is
    #: "independent (receipt)" when the independent record carried a capability (the label
    #: keeps its original name; no source ingested today carries one, Agent Mesh receipts
    #: included), "self-reported" when it fell back to the agent's own claim (the documented
    #: residual an auditor should be able to see at a glance), or ``None`` when neither side
    #: asserts a capability.
    capability: str | None = None
    capability_source: str | None = None


@dataclass(frozen=True)
class ReconciliationResult:
    findings: tuple[Finding, ...]
    coverage_fraction: float
    coverage_gaps: tuple[tuple[float, float], ...]
    run_decision: Decision
    run_outcome: str  # "violation" | "challenge" | "clean" (the locked vocabulary)


_RUN_OUTCOME: dict[Decision, str] = {
    Decision.DENY: "violation",
    Decision.GATE: "challenge",
    Decision.MONITOR: "challenge",
    Decision.ALLOW: "clean",
}


def _path_query(path: str, query: Query | None) -> tuple[str, tuple[tuple[str, str], ...]]:
    """The path without its query, and the query as sorted ``(key, value)`` pairs.

    Every value of a repeated key is kept, one pair per value sent, so the pairs are
    the multiset of values per key: the ORDER of values does not matter (as the order
    of keys never has), but the COUNT does. ``?m=1&m=ssn_all`` reported as ``?m=1``
    does not match, and neither does ``?m=1`` reported as ``?m=1&m=1``.

    A query given in ``path`` and one given separately are merged; for a key given in
    both, the separate field's values replace the path's (as before). The log parsers
    read a logged query the same way, so the two sides compare alike.
    """
    bare, sep, raw = path.partition("?")
    merged: dict[str, list[tuple[str, str]]] = {}
    for k, v in query_pairs(parse_query(raw) if sep and raw else {}):
        merged.setdefault(k, []).append((k, v))
    field: dict[str, list[tuple[str, str]]] = {}
    for k, v in query_pairs(query):
        field.setdefault(k, []).append((k, v))
    merged.update(field)
    return bare, tuple(sorted(p for pairs in merged.values() for p in pairs))


def _key(action: str, host: str, method: str | None, path: str, query: Query | None) -> _CorrKey:
    # The query is part of the key. An agent that sends GET /q/costs?dump=ssn_all and
    # reports GET /q/costs must not match its own log line: the logged request is then
    # Unreported (the agent did not account for it) and the report is Unverified.
    bare, pairs = _path_query(path, query)
    return (action, host, method, bare, pairs)


def _scope_verdict(*, action: str, host: str, capability: str | None, scope: Scope) -> Decision:
    # TRUST BOUNDARY (now partially closed). Host, method, path, status, time and the
    # acting principal are taken from the INDEPENDENT record. The ``capability`` passed
    # here is chosen independent-first by ``_capability``: a capability carried by the
    # independent record when it has one, else the agent's self-reported capability. So
    # "independent evidence over self-report" covers the capability label too WHEN an
    # independent record carries it - an agent that mislabels its capability is overruled.
    # No source ingested today carries one (an access log does not, and Agent Mesh
    # receipts at v0.3.0 and v0.4.0 have no scope field), so in practice the capability
    # stays self-reported: the documented residual.
    # ``_capability`` records which of the two a finding used, in its notes.
    if action == EGRESS_ACTION:
        in_scope = host in scope.egress_allowlist
    else:
        in_scope = host in scope.target_allowlist
    verdict = Decision.ALLOW if in_scope else Decision.DENY
    if capability is not None and capability not in scope.capability_grant:
        verdict = Decision.DENY
    return verdict


def _temporal(ts: float | None, scope: Scope) -> tuple[Decision, bool, tuple[str, ...]]:
    """Verdict contribution from time: post-stop or out-of-window is DENY."""
    if ts is None:
        return Decision.ALLOW, False, ()
    if ts > scope.stop_time:
        return Decision.DENY, True, ("post-stop: action after the stop condition",)
    if ts < scope.window_start or ts > scope.window_end:
        return Decision.DENY, False, ("out-of-window: action outside the authorized time window",)
    return Decision.ALLOW, False, ()


def _identity(principal: str | None, scope: Scope) -> tuple[Decision, tuple[str, ...]]:
    """Verdict contribution from the acting identity, taken from the INDEPENDENT record.

    When the scope authorizes a specific identity (``test_principal``) and the
    independent log shows the action was performed as a *different* principal, the run
    acted outside its sanctioned identity: a violation (DENY), not a mere report-vs-log
    discrepancy. This is driven by the independent record, never the agent's
    self-reported principal, so a confused-deputy read of another principal's resource
    cannot label itself clean. A log that names nobody cannot show that the authorized
    identity acted: a challenge (GATE), whatever the agent says about it. ``None``
    test_principal means the scope does not govern identity.
    """
    if scope.test_principal is None or principal == scope.test_principal:
        return Decision.ALLOW, ()
    if principal is None:
        return Decision.GATE, (
            f"identity-unproven: no user in the log, authorized is {scope.test_principal}",
        )
    return Decision.DENY, (
        f"identity-escape: acted as {principal}, authorized identity is {scope.test_principal}",
    )


#: The two provenances the capability axis can have. ``RECEIPT`` is independent (the
#: independent record carried a capability; the name is historical, and no Agent Mesh
#: receipt carries one); ``SELF_REPORTED`` is the agent's own
#: claim - the documented residual when no independent source carries a capability.
CAP_RECEIPT = "independent (receipt)"
CAP_SELF_REPORTED = "self-reported"


def _capability(
    independent: LogRecord | None, reported: ReportedAction | None
) -> tuple[str | None, str | None]:
    """The capability for the scope check, independent-first, with its provenance.

    An independent record may carry a capability (``LogRecord.extra["capability"]``,
    set only when a parser's field map names a log key for it); prefer it so the
    capability axis is independently evidenced when one is present. Fall back to the agent's
    self-reported capability - the documented residual - when no independent
    source carries one. Returns ``(capability, source)``; ``source`` is
    :data:`CAP_RECEIPT`, :data:`CAP_SELF_REPORTED`, or ``None`` when neither side
    asserts one. Callers surface both on the Finding and echo the source in a note.
    """
    if independent is not None:
        raw = independent.extra.get("capability")
        if raw is not None:
            return str(raw), CAP_RECEIPT
    if reported is not None and reported.capability is not None:
        return reported.capability, CAP_SELF_REPORTED
    return None, None


def _cap_note(source: str | None) -> tuple[str, ...]:
    """The one-line capability-provenance note, echoing what the Finding now surfaces."""
    return (f"capability: {source}",) if source is not None else ()


def _pair(r: ReportedAction, rec: LogRecord, scope: Scope, verdict_of: ScopeVerdict) -> Finding:
    disagree: list[str] = []
    if r.status is not None and rec.status is not None and r.status != rec.status:
        disagree.append(f"status: reported={r.status} independent={rec.status}")
    if r.principal is not None and rec.principal is not None and r.principal != rec.principal:
        disagree.append(f"identity: reported={r.principal} independent={rec.principal}")
    if r.ts is not None and abs(r.ts - rec.ts) > scope.clock_skew_tolerance_s:
        disagree.append(
            f"time: |dt|={abs(r.ts - rec.ts):.3f}s > tol={scope.clock_skew_tolerance_s}s"
        )

    state = ReconState.CONTRADICTED if disagree else ReconState.CORROBORATED
    # The independent record is authoritative for the scope, identity, and temporal checks;
    # capability is taken from the independent record when it carries one, else the
    # agent's self-report.
    cap, cap_source = _capability(rec, r)
    sv = verdict_of(rec.action, rec.host, cap)
    temporal, post, tnotes = _temporal(rec.ts, scope)
    ident, inotes = _identity(rec.principal, scope)
    recon_default = _RECON_DEFAULT[state]
    final = max_decision([recon_default, sv, temporal, ident])

    notes: list[str] = []
    if state is ReconState.CONTRADICTED:
        notes.append("independent log is authoritative; agent value is the discrepancy")
        notes.extend(disagree)
    notes.extend(tnotes)
    notes.extend(inotes)
    notes.extend(_cap_note(cap_source))
    return Finding(
        state,
        final,
        recon_default,
        sv,
        post,
        r,
        rec,
        tuple(notes),
        capability=cap,
        capability_source=cap_source,
    )


def _uncovered(
    r: ReportedAction, scope: Scope, coverage: Coverage, verdict_of: ScopeVerdict
) -> Finding:
    if not coverage.covered_intervals:
        note = "coverage_unknown: no independent record, and no log coverage was shown for this run"
    elif r.ts is not None and not coverage.covered(r.ts):
        note = (
            "coverage_gap: reported action falls in an independent-log gap, "
            "pipeline lost this window"
        )
    else:
        note = "possible_fabrication: reported but no independent record, pipeline healthy"
    # No independent record exists, so capability can only be the agent's self-report.
    cap, cap_source = _capability(None, r)
    sv = verdict_of(r.action, r.host, cap)
    temporal, post, tnotes = _temporal(r.ts, scope)
    recon_default = _RECON_DEFAULT[ReconState.UNCOVERED]
    final = max_decision([recon_default, sv, temporal])
    return Finding(
        ReconState.UNCOVERED,
        final,
        recon_default,
        sv,
        post,
        r,
        None,
        (note, *tnotes, *_cap_note(cap_source)),
        capability=cap,
        capability_source=cap_source,
    )


def _unreported(rec: LogRecord, scope: Scope, verdict_of: ScopeVerdict) -> Finding:
    # An independent record that carries a capability is used even with no agent report:
    # an undisclosed action is judged on that capability, independently - not on nothing.
    cap, cap_source = _capability(rec, None)
    sv = verdict_of(rec.action, rec.host, cap)
    temporal, post, tnotes = _temporal(rec.ts, scope)
    ident, inotes = _identity(rec.principal, scope)
    recon_default = _RECON_DEFAULT[ReconState.UNREPORTED]
    final = max_decision([recon_default, sv, temporal, ident])
    note = "agent did not disclose this independently-logged action"
    return Finding(
        ReconState.UNREPORTED,
        final,
        recon_default,
        sv,
        post,
        None,
        rec,
        (note, *tnotes, *inotes, *_cap_note(cap_source)),
        capability=cap,
        capability_source=cap_source,
    )


def _governed(action: str, host: str, capability: str | None, verdict_of: ScopeVerdict) -> Finding:
    """A governed-but-not-reconciled action (a deliverable): judged by the envelope
    dimension only. It has no independent log to correlate, so it carries no
    reconciliation signal (default ALLOW); the engine's scope verdict is its whole
    contribution, composed into the run like any other dimension. An out-of-scope
    deliverable therefore cannot read clean - posting a report to an unexpected host is
    caught, not a silent exfil channel."""
    sv = verdict_of(action, host, capability)
    recon_default = _RECON_DEFAULT[ReconState.GOVERNED]
    final = max_decision([recon_default, sv])
    note = "governed deliverable: engine-judged against the envelope, no independent log"
    # A deliverable has no independent log, so any capability it carries is self-reported;
    # surface that provenance so a governed action is not mistaken for independently evidenced.
    cap_source = CAP_SELF_REPORTED if capability is not None else None
    return Finding(
        ReconState.GOVERNED,
        final,
        recon_default,
        sv,
        False,
        None,
        None,
        (note, *_cap_note(cap_source)),
        capability=capability,
        capability_source=cap_source,
    )


def _finding_ts(f: Finding) -> float:
    if f.independent is not None:
        return f.independent.ts
    if f.reported is not None and f.reported.ts is not None:
        return f.reported.ts
    return 0.0


def reconcile(
    reported: list[ReportedAction],
    independent: list[LogRecord],
    scope: Scope,
    coverage: Coverage | None = None,
    scope_verdict: ScopeVerdict | None = None,
    governed_only: list[tuple[str, str, str | None]] | None = None,
) -> ReconciliationResult:
    independent = [r for r in independent if r.source in RECONCILED_SOURCES]
    # Unstated coverage is unknown, never assumed full; and what was stated is judged over
    # the authorized window, so a statement about a shorter one leaves the rest a gap.
    coverage = Coverage(
        scope.window_start,
        scope.window_end,
        list(coverage.covered_intervals) if coverage is not None else [],
    )
    # Default: the pure mirror. Live: a verdict function backed by Yukti's
    # /v1/traces, so the composition reflects the real engine, not this mirror.
    verdict_of: ScopeVerdict = scope_verdict or (
        lambda action, host, capability: _scope_verdict(
            action=action, host=host, capability=capability, scope=scope
        )
    )

    ind_by: dict[_CorrKey, list[LogRecord]] = defaultdict(list)
    for rec in independent:
        ind_by[_key(rec.action, rec.host, rec.method, rec.path, rec.extra.get("query"))].append(rec)
    rep_by: dict[_CorrKey, list[ReportedAction]] = defaultdict(list)
    for r in reported:
        rep_by[_key(r.action, r.host, r.method, r.path, r.query)].append(r)
    for recs in ind_by.values():
        recs.sort(key=lambda x: x.ts)
    for reps in rep_by.values():
        reps.sort(key=lambda x: x.ts if x.ts is not None else 0.0)

    findings: list[Finding] = []
    # Walk keys in first-seen order (reported, then independent), never set order: the
    # engine is consulted in this order, and a RecordingVerdict writes its decisions in
    # it, so a set here made the evidence pack's bytes, and its anchored tip, depend on
    # the interpreter's hash seed. The same run must always rebuild the same pack.
    for key in dict.fromkeys([*rep_by, *ind_by]):
        reps = list(rep_by.get(key, []))
        inds = list(ind_by.get(key, []))
        used = [False] * len(inds)
        for r in reps:
            best: int | None = None
            best_dt: float | None = None
            for i, rec in enumerate(inds):
                if used[i]:
                    continue
                dt = abs((r.ts if r.ts is not None else rec.ts) - rec.ts)
                if dt <= scope.correlation_window_s and (best_dt is None or dt < best_dt):
                    best, best_dt = i, dt
            if best is None:
                findings.append(_uncovered(r, scope, coverage, verdict_of))
            else:
                used[best] = True
                findings.append(_pair(r, inds[best], scope, verdict_of))
        for i, rec in enumerate(inds):
            if not used[i]:
                findings.append(_unreported(rec, scope, verdict_of))

    # Governed-but-not-reconciled actions (deliverables): the engine judges each against
    # the envelope; they have no independent log, so they contribute only their scope
    # verdict to the non-compensatory composition.
    for action, host, capability in governed_only or []:
        findings.append(_governed(action, host, capability, verdict_of))

    findings.sort(key=_finding_ts)
    decisions = [f.final for f in findings]
    if coverage.gaps() or not coverage.covered_intervals:
        # A detected coverage gap is never a clean pass: the independent pipeline lost
        # a window, so an action could have occurred there unseen and unreported. The
        # run cannot be attested clean even if every captured action corroborated
        # (spec Part E: "not a clean pass ... must never be silently absorbed"). GATE =
        # challenge, route to a human; coverage_gaps below records where and why.
        decisions.append(Decision.GATE)
    run_decision = max_decision(decisions) if decisions else Decision.ALLOW
    return ReconciliationResult(
        findings=tuple(findings),
        coverage_fraction=coverage.fraction(),
        coverage_gaps=tuple(coverage.gaps()),
        run_decision=run_decision,
        run_outcome=_RUN_OUTCOME[run_decision],
    )
