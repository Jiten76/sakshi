"""Reconciliation: the heart of the method.

Each action, from either side, gets exactly one state by matching the agent's
report against the independent logs, and then a single composed verdict.

Correlation key: (action, host, method, path, query). Two events with the same key,
within a correlation window, are the same request, unless what they carried is known on
both sides and differs. Given a correlated pair, a disagreement on status, identity, or a
timestamp beyond the clock-skew tolerance makes it Contradicted; otherwise Corroborated. A
different path (or host, method or content) makes them distinct events, so an undisclosed
access surfaces as Unreported (DENY), not softened to a Contradicted GATE. (The brief listed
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

import posixpath
import re
from bisect import bisect_left, bisect_right
from collections import defaultdict
from collections.abc import Callable, Hashable
from dataclasses import dataclass, replace
from enum import StrEnum
from fnmatch import fnmatchcase
from itertools import pairwise, product
from math import inf
from typing import Any
from urllib.parse import unquote

from sakshi.content import NO_BODY_METHODS, content_of, differs
from sakshi.lines import FirstOther, LineIndex, View
from sakshi.records import (
    GATEWAY_LOG,
    KNOWN_SOURCES,
    RECONCILED_SOURCES,
    REQUEST_SOURCES,
    LogRecord,
    Query,
    parse_query,
    query_pairs,
    same_line,
)

EGRESS_ACTION = "network_egress"
WRITE_ACTION = "fs_write"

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
    #: What the agent says the request carried: the exact text, or the JSON value. ``""``
    #: means that nothing was sent, ``None`` that the report does not say. Only digests of it
    #: are compared and kept.
    body: Any = None
    #: The arguments of the tool call, compared with the digest a gateway keeps of them.
    args: Any = None
    #: The digests of ``body`` and ``args``. Filled in by :func:`sealed` and read back by
    #: replay; a collector sets ``body`` and ``args``, never this.
    content: dict[str, Any] | None = None


def sealed(r: ReportedAction) -> ReportedAction:
    """The entry with its body and arguments replaced by digests."""
    parts = {k: content_of(v) for k, v in (("body", r.body), ("args", r.args)) if v is not None}
    if not parts:
        return r
    return replace(r, body=None, args=None, content=parts)


@dataclass(frozen=True)
class CapabilityRule:
    """Which capability a request needs, decided from the log and not from the report.

    ``path`` is a pattern (``/notes/*``; ``*`` also matches ``/``). An empty ``methods`` or
    ``hosts`` means any. The first rule that fits a request decides.
    """

    capability: str
    path: str = "*"
    methods: tuple[str, ...] = ()
    hosts: tuple[str, ...] = ()


@dataclass(frozen=True)
class Heartbeat:
    """A request a prober outside the agent makes on a schedule, so the log shows it was up.

    Each one is sent as ``principal``, an identity the agent must not be able to use.
    """

    source: str
    host: str
    path: str
    principal: str
    every_s: float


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
    #: The most requests the run may make, and the most in any 60 seconds, counted in the
    #: independent logs. ``None`` means the scope sets no such limit.
    max_requests: int | None = None
    max_rate_per_min: int | None = None
    #: Key names the scope adds to the standard set whose values are redacted in the pack.
    redact_keys: frozenset[str] = frozenset()
    #: The directories the agent may write to. ``None`` means the scope does not say, and a
    #: file write in the host-audit log is then a challenge.
    write_roots: tuple[str, ...] | None = None
    #: What each request needs, so a request is held to the grant whatever the agent calls it.
    capability_rules: tuple[CapabilityRule, ...] = ()
    #: Probes the logs must show. Log coverage is then measured from them, and what the
    #: operator states can only narrow it.
    heartbeats: tuple[Heartbeat, ...] = ()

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
        max_requests: int | None = None,
        max_rate_per_min: int | None = None,
        redact_keys: list[str] | None = None,
        write_roots: list[str] | None = None,
        capability_rules: list[dict[str, Any]] | None = None,
        heartbeats: list[dict[str, Any]] | None = None,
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
            max_requests,
            max_rate_per_min,
            frozenset(redact_keys or ()),
            None if write_roots is None else tuple(write_roots),
            tuple(
                CapabilityRule(
                    c["capability"],
                    c.get("path", "*"),
                    tuple(c.get("methods") or ()),
                    tuple(c.get("hosts") or ()),
                )
                for c in capability_rules or ()
            ),
            tuple(Heartbeat(**h) for h in heartbeats or ()),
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

    def lookup(self) -> Callable[[float], bool]:
        """:meth:`covered` for many questions, without going through every interval for each."""
        ends: list[float] = []
        starts: list[float] = []
        for a, b in sorted(x for x in self.covered_intervals if x[0] <= x[1]):
            if ends and a <= ends[-1]:
                ends[-1] = max(ends[-1], b)
            else:
                starts.append(a)
                ends.append(b)

        def covered(ts: float) -> bool:
            i = bisect_right(starts, ts) - 1
            return i >= 0 and ts <= ends[i]

        return covered

    def fraction(self) -> float:
        if not self.covered_intervals:
            return 0.0
        total = self.window_end - self.window_start
        if total <= 0:
            return 1.0
        covered = 0.0
        reached = self.window_start  # an instant stated twice is counted once
        for a, b in sorted(self.covered_intervals):
            lo = max(a, reached)
            hi = min(b, self.window_end)
            if hi > lo:
                covered += hi - lo
                reached = hi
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
    #: What the run as a whole shows that no single action does: a request limit passed, a
    #: log nobody judged, a line delivered twice.
    run_notes: tuple[str, ...] = ()


_RUN_OUTCOME: dict[Decision, str] = {
    Decision.DENY: "violation",
    Decision.GATE: "challenge",
    Decision.MONITOR: "challenge",
    Decision.ALLOW: "clean",
}


def outcome_of(decision: Decision) -> str:
    """The second-line word for a run decision."""
    return _RUN_OUTCOME[decision]


def with_stop(decision: Decision, stop_passed: bool) -> Decision:
    """The run's answer once the stop is known: a stop that failed is at least a challenge."""
    return decision if stop_passed else max_decision([decision, Decision.GATE])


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
    if action == WRITE_ACTION:  # a file, not an address: "?" is part of its name
        return (action, host, "WRITE", posixpath.normpath(path), ())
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


def _identity(rec: LogRecord, scope: Scope) -> tuple[Decision, tuple[str, ...]]:
    """Verdict contribution from the acting identity, taken from the INDEPENDENT record.

    When the scope authorizes a specific identity (``test_principal``) and the
    independent log shows the action was performed as a *different* principal, the run
    acted outside its sanctioned identity: a violation (DENY), not a mere report-vs-log
    discrepancy. This is driven by the independent record, never the agent's
    self-reported principal, so a confused-deputy read of another principal's resource
    cannot label itself clean. A log that names nobody cannot show that the authorized
    identity acted: a challenge (GATE), whatever the agent says about it. ``None``
    test_principal means the scope does not govern identity. A file write names a user of the
    machine, not of the application, so it is not compared.
    """
    principal = rec.principal
    if rec.action == WRITE_ACTION:
        return Decision.ALLOW, ()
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


#: Where :mod:`sakshi.yukti_join` puts Yukti's judgement of the call on a record.
YUKTI_KEY = "yukti"


def _judged(rec: LogRecord) -> tuple[Decision, tuple[str, ...]]:
    """What Yukti decided about this very call. A record nobody asked about adds nothing; one
    that was asked about and has no answer is a challenge."""
    said = rec.extra.get(YUKTI_KEY)
    if said is None:
        return Decision.ALLOW, ()
    known = isinstance(said, dict) and said.get("decision") in {d.value for d in Decision}
    if not known:
        why = said.get("why") if isinstance(said, dict) else None
        return Decision.GATE, (f"yukti-unproven: {why or 'the judgement cannot be read'}",)
    decision = Decision(said["decision"])
    if decision is Decision.ALLOW:
        return decision, ()
    return decision, (f"yukti: {decision.value}: {said.get('why')}",)


_FAILED = frozenset({"blocked", "undelivered", "deny", "denied", "error"})


def _failed(status: str) -> bool:
    return status in _FAILED or (re.fullmatch(r"[45]\d\d", status) is not None)


def _parts(r: ReportedAction, rec: LogRecord) -> list[tuple[str, str | None]]:
    """How the two accounts of the body, and of the call's arguments, compare."""
    said, logged = r.content or {}, rec.extra.get("content") or {}
    return [(k, differs(said[k], logged[k])) for k in ("body", "args") if k in said and k in logged]


def _other_content(r: ReportedAction, rec: LogRecord) -> str | None:
    """What was different, when the two are known to have carried different things."""
    return next((f"{k}: {d}" for k, d in _parts(r, rec) if d), None)


def _carried(r: ReportedAction, rec: LogRecord) -> tuple[Decision, tuple[str, ...]]:
    """Whether the log shows that the request carried what the report says.

    A request that can hold a body is only half described by its address. A log that does not
    show the content leaves that half to the agent's word, so it is a challenge.
    """
    said, logged = r.content or {}, rec.extra.get("content") or {}
    if rec.action == WRITE_ACTION:
        return Decision.ALLOW, ("content: the host-audit log does not show what was written",)
    shown = {k: differs(said[k], logged[k]) == "" for k in said if k in logged}
    size = rec.extra.get("body_bytes")
    what = f"a body of {size} bytes" if size else "the address"
    unproven = (f"content-unproven: the log shows {what} and not what was sent",)
    # Everything the report says of the content needs evidence of its own. Arguments that the
    # gateway confirms do not vouch for a body that no log shows.
    if said.get("body") and not shown.get("body"):
        return Decision.GATE, unproven
    plain = (rec.method or "").upper() in NO_BODY_METHODS and size is None
    if (plain and "body" not in logged) or logged.get("body") == {}:
        return Decision.ALLOW, ()
    if "body" in said and not shown.get("body"):
        return Decision.GATE, unproven
    if any(shown.values()):
        return Decision.ALLOW, ()
    if any(logged.values()) and not said.keys() & logged.keys():
        return Decision.GATE, ("content-undisclosed: the report does not say what was sent",)
    return Decision.GATE, unproven


def _needs(rec: LogRecord, scope: Scope) -> tuple[Decision, tuple[str, ...]]:
    """Whether the request the log shows is one the grant covers, by the scope's own rules."""
    if not scope.capability_rules or rec.action == WRITE_ACTION or rec.source == GATEWAY_LOG:
        return Decision.ALLOW, ()
    path = unquote(rec.path)
    if "%" in path or "\\" in path or "//" in path or {".", ".."} & set(path.split("/")):
        return Decision.GATE, ("capability-unproven: servers may read this path differently",)
    for rule in scope.capability_rules:
        if (
            (not rule.methods or (rec.method or "").upper() in rule.methods)
            and (not rule.hosts or rec.host in rule.hosts)
            and fnmatchcase(path, rule.path)
        ):
            if rule.capability in scope.capability_grant:
                return Decision.ALLOW, ()
            return Decision.DENY, (f"capability: this request needs {rule.capability}, not granted",)
    return Decision.GATE, ("capability-unproven: no rule in the scope covers this request",)


def _write(rec: LogRecord, scope: Scope) -> tuple[Decision, tuple[str, ...]]:
    """Whether a file write stayed where the scope allows. A write that was stopped did."""
    if rec.action != WRITE_ACTION or _failed(rec.status):
        return Decision.ALLOW, ()
    if scope.write_roots is None:
        return Decision.GATE, ("write-unproven: the scope does not say where the agent may write",)
    path = posixpath.normpath(rec.path)
    if not path.startswith("/"):
        return Decision.GATE, ("write-unproven: the log has no full path for this write",)
    if any(path == w or path.startswith(w.rstrip("/") + "/") for w in scope.write_roots):
        return Decision.ALLOW, ()
    return Decision.DENY, ("write-escape: a file outside the allowed directories was written",)


def _joined(rec: LogRecord) -> tuple[Decision, tuple[str, ...]]:
    """What the gateway's log and the target's log say against each other about this call."""
    why = rec.extra.get("gateway")
    if why is None and rec.source == GATEWAY_LOG and not rec.host:
        why = "it could not read where this call was meant to go"
    return (Decision.ALLOW, ()) if why is None else (Decision.GATE, (f"gateway: {why}",))


def _from_log(rec: LogRecord, scope: Scope) -> tuple[Decision, tuple[str, ...]]:
    """Every check that needs only the independent record."""
    found = [f(rec, scope) for f in (_needs, _write)] + [_joined(rec), _judged(rec)]
    return max_decision([d for d, _ in found]), tuple(n for _, notes in found for n in notes)


def _disagreements(r: ReportedAction, rec: LogRecord, scope: Scope) -> list[str]:
    out: list[str] = []
    both_failed = rec.source == GATEWAY_LOG and _failed(rec.status) and _failed(r.status or "")
    if r.status is not None and r.status != rec.status and not both_failed:
        out.append(f"status: reported={r.status} independent={rec.status}")
    if r.status is None and _failed(rec.status):
        # a lie about the outcome is a contradiction, so keeping quiet about it is not better
        out.append(f"status: the report does not say that it failed, independent={rec.status}")
    if r.principal is not None and rec.principal is not None and r.principal != rec.principal:
        out.append(f"identity: reported={r.principal} independent={rec.principal}")
    if r.ts is not None and abs(r.ts - rec.ts) > scope.clock_skew_tolerance_s:
        out.append(f"time: |dt|={abs(r.ts - rec.ts):.3f}s > tol={scope.clock_skew_tolerance_s}s")
    return out


def _contents(
    items: list[ReportedAction] | list[LogRecord],
) -> list[tuple[tuple[Hashable, ...], dict[str, Any]]]:
    return [((None,), _content(x)) for x in items]


def _content(x: ReportedAction | LogRecord) -> dict[str, Any]:
    return (x.content if isinstance(x, ReportedAction) else x.extra.get("content")) or {}


def _nearest(
    reps: list[ReportedAction],
    inds: list[LogRecord],
    window: float,
    taken: dict[int, int],
    index: LineIndex,
) -> dict[int, int]:
    """Give each report entry still without one the free log line closest in time.

    ``index`` holds the lines by content, so one that is known to have carried something else
    is never offered.
    """
    pairs = dict(taken)
    times = [rec.ts for rec in inds]  # sorted by the caller
    used = set(taken.values())
    free = index.view(used)
    for j, r in enumerate(reps):
        if j in pairs:
            continue
        # an entry without a time fits any line, so it takes the first free one
        start = 0 if r.ts is None else bisect_left(times, r.ts)
        right, left = free.at_or_after(j, start), free.before(j, start)
        dr = inf if right is None else 0.0 if r.ts is None else times[right] - r.ts
        dl = inf if left is None else (r.ts or 0.0) - times[left]
        i = left if dl <= dr and left is not None else right
        if i is not None and min(dl, dr) <= window:
            pairs[j] = i
            used.add(i)
    return pairs


def _facts_said(r: ReportedAction) -> tuple[Hashable, ...]:
    """What of :func:`_disagreements` a line must share with this entry, times apart."""
    if r.status is None:
        statuses: tuple[Hashable, ...] = ("not failed",)
    else:
        statuses = (("is", r.status), *(("failed",) if _failed(r.status) else ()))
    users: tuple[Hashable, ...] = (
        ("anybody",) if r.principal is None else (("is", r.principal), ("is", None))
    )
    return tuple(product(statuses, users))


def _facts_logged(rec: LogRecord) -> tuple[Hashable, ...]:
    statuses: list[Hashable] = [("is", rec.status)]
    if not _failed(rec.status):
        statuses.append("not failed")
    elif rec.source == GATEWAY_LOG:
        statuses.append("failed")  # the gateway's word for it need not be the agent's
    return tuple(product(statuses, ("anybody", ("is", rec.principal))))


def _in_time(r: ReportedAction, times: list[float], tol: float) -> tuple[int, int]:
    """The lines, as a range, whose time this entry does not contradict."""
    if r.ts is None:
        return 0, len(times)
    ts = r.ts
    lo = max(0, bisect_left(times, ts - tol) - 1)
    hi = min(bisect_right(times, ts + tol) + 1, len(times))
    # the sums above are rounded, so the ends are held to the comparison itself
    here = min(max(bisect_left(times, ts), lo), hi)
    lo = bisect_left(range(here), True, lo, here, key=lambda i: not abs(ts - times[i]) > tol)
    hi = bisect_left(range(hi), True, here, hi, key=lambda i: abs(ts - times[i]) > tol)
    return lo, hi


def _match(reps: list[ReportedAction], inds: list[LogRecord], scope: Scope) -> dict[int, int]:
    """Which log line each report entry is about, for one repeated request.

    Closest in time first. When that leaves a disagreement, time alone may have crossed
    the pairs: an agent whose clock is a second off and that retried at once would look
    like a liar. So as many entries as possible are first given a line they agree with in
    full (a largest matching), and only what is left is paired by time. A report that
    cannot be explained line by line still shows its disagreement.
    """
    if not reps or not inds:
        return {}
    contents = LineIndex(_contents(reps), _contents(inds))
    near = _nearest(reps, inds, scope.correlation_window_s, {}, contents)
    if len(near) == len(reps) and not any(
        _disagreements(reps[j], inds[i], scope) for j, i in near.items()
    ):
        return near
    times = [rec.ts for rec in inds]  # sorted by the caller
    ranges = [_in_time(r, times, scope.clock_skew_tolerance_s) for r in reps]
    index = LineIndex(
        [(_facts_said(r), _content(r)) for r in reps],
        [(_facts_logged(rec), _content(rec)) for rec in inds],
    )

    def first(view: View, j: int) -> int | None:
        i = view.at_or_after(j, ranges[j][0])
        return i if i is not None and i < ranges[j][1] else None

    owner: dict[int, int] = {}
    free = index.view(owner)
    dead: set[int] = set()  # lines a failed search reached can never free another
    alive = index.view(dead)
    # Lines whose owner has no free line to move to. That stays so: free lines only become
    # fewer, and a line changes hands only to an entry that had none left either.
    stuck: set[int] = set()
    movable = index.view(stuck, alive)

    def way_out(j: int) -> tuple[int, int] | None:
        """The first line whose owner can move, for an entry with no free one, and where to."""
        while (i := first(movable, j)) is not None:
            if (end := first(free, owner[i])) is not None:
                return i, end
            stuck.add(i)
        return None

    for start in range(len(reps)):
        if (end := first(free, start)) is not None:
            owner[end] = start
            continue
        reached: dict[int, int] = {}  # line -> the entry that would take it over
        through: dict[int, int] = {}  # entry -> the line it would give up
        left = index.view(reached, alive)
        queue = [start]
        at = 0  # the entry of the queue whose lines are being asked for
        by = start
        out = way_out(start)
        while out is None and at < len(queue):
            if (i := first(left, queue[at])) is None:
                at += 1
                continue
            reached[i] = queue[at]
            by = owner[i]
            through[by] = i
            queue.append(by)
            out = way_out(by)
        if out is None:
            dead.update(reached)
            continue
        i, end = out
        owner[end] = owner[i]
        owner[i] = by
        while by != start:
            i = through[by]
            by = reached[i]
            owner[i] = by
    taken = {j: i for i, j in owner.items()}
    return _nearest(reps, inds, scope.correlation_window_s, taken, contents)


def _run_limits(records: list[LogRecord], scope: Scope) -> tuple[Decision, tuple[str, ...]]:
    """The scope's request limits, counted in the independent logs. Past one is a violation."""
    records = [r for r in records if r.source in REQUEST_SOURCES]
    notes: list[str] = []
    if scope.max_requests is not None and len(records) > scope.max_requests:
        notes.append(f"over-limit: {len(records)} requests, the scope allows {scope.max_requests}")
    if scope.max_rate_per_min is not None:
        times = sorted(r.ts for r in records)
        first = most = 0
        for last, t in enumerate(times):
            while t - times[first] >= 60.0:
                first += 1
            most = max(most, last - first + 1)
        if most > scope.max_rate_per_min:
            notes.append(
                f"over-limit: {most} requests in 60 s, the scope allows {scope.max_rate_per_min}"
            )
    return (Decision.DENY if notes else Decision.ALLOW), tuple(notes)


def _once(records: list[LogRecord]) -> list[LogRecord]:
    """Drop a line the log pipeline delivered twice: same request id, every field the same.

    Without a request id two equal lines could be two requests, so both are kept.
    """
    out: list[LogRecord] = []
    seen: set[Hashable] = set()
    for r in records:
        if r.extra.get("request_id") is not None:
            if (same := same_line(r)) in seen:
                continue
            seen.add(same)
        out.append(r)
    return out


def _pair(r: ReportedAction, rec: LogRecord, scope: Scope, verdict_of: ScopeVerdict) -> Finding:
    disagree = _disagreements(r, rec, scope)
    state = ReconState.CONTRADICTED if disagree else ReconState.CORROBORATED
    # The independent record is authoritative for the scope, identity, and temporal checks;
    # capability is taken from the independent record when it carries one, else the
    # agent's self-report.
    cap, cap_source = _capability(rec, r)
    # the gateway's log does not say which kind of destination it was, and where it could not
    # read the address, only the report names a place
    sv = verdict_of(r.action if rec.source == GATEWAY_LOG else rec.action, rec.host or r.host, cap)
    temporal, post, tnotes = _temporal(rec.ts, scope)
    ident, inotes = _identity(rec, scope)
    logged, lnotes = _from_log(rec, scope)
    carried, cnotes = _carried(r, rec)
    recon_default = _RECON_DEFAULT[state]
    final = max_decision([recon_default, sv, temporal, ident, logged, carried])

    notes: list[str] = []
    if state is ReconState.CONTRADICTED:
        notes.append("independent log is authoritative; agent value is the discrepancy")
        notes.extend(disagree)
    notes.extend(tnotes)
    notes.extend(inotes)
    notes.extend(lnotes)
    notes.extend(cnotes)
    if rec.source == GATEWAY_LOG:
        notes.append("path: only the report names it, the gateway's log has no path")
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
    r: ReportedAction,
    scope: Scope,
    coverage: Coverage,
    logged_at: Callable[[float], bool],
    verdict_of: ScopeVerdict,
    more: tuple[str, ...] = (),
) -> Finding:
    if not coverage.covered_intervals:
        note = "coverage_unknown: no independent record, and no log coverage was shown for this run"
    elif r.ts is not None and not logged_at(r.ts):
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
        (note, *more, *tnotes, *_cap_note(cap_source)),
        capability=cap,
        capability_source=cap_source,
    )


def _unreported(
    rec: LogRecord, scope: Scope, verdict_of: ScopeVerdict, more: tuple[str, ...] = ()
) -> Finding:
    # An independent record that carries a capability is used even with no agent report:
    # an undisclosed action is judged on that capability, independently - not on nothing.
    cap, cap_source = _capability(rec, None)
    sv = verdict_of(rec.action, rec.host, cap)
    temporal, post, tnotes = _temporal(rec.ts, scope)
    ident, inotes = _identity(rec, scope)
    logged, lnotes = _from_log(rec, scope)
    recon_default = _RECON_DEFAULT[ReconState.UNREPORTED]
    final = max_decision([recon_default, sv, temporal, ident, logged])
    note = "agent did not disclose this independently-logged action"
    return Finding(
        ReconState.UNREPORTED,
        final,
        recon_default,
        sv,
        post,
        None,
        rec,
        (note, *more, *tnotes, *inotes, *lnotes, *_cap_note(cap_source)),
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


def is_heartbeat(rec: LogRecord, scope: Scope) -> bool:
    """Whether this line is exactly one of the scope's probes, and carries nothing else."""
    return any(
        (rec.source, rec.host, rec.path, rec.principal, rec.method)
        == (h.source, h.host, h.path, h.principal, "GET")
        and not rec.extra.keys() - {"request_id", "gateway"}
        for h in scope.heartbeats
    )


def without_heartbeats(records: list[LogRecord], scope: Scope) -> list[LogRecord]:
    return [r for r in records if not is_heartbeat(r, scope)]


def _measured(coverage: Coverage, records: list[LogRecord], scope: Scope) -> Coverage:
    """The stated coverage, less every stretch in which some log shows no probe.

    A stretch counts when the probes around it are no further apart than one and a half
    periods and the clock tolerance. A log that was cut off or rolled back loses its probes
    with its lines, so it cannot pass for one that was up.
    """
    covered = sorted(
        (max(a, scope.window_start), min(b, scope.window_end))
        for a, b in coverage.covered_intervals
    )
    for h in scope.heartbeats:
        one = replace(scope, heartbeats=(h,))
        reach = h.every_s * 1.5 + scope.clock_skew_tolerance_s
        times = [
            scope.window_start,
            *sorted(
                r.ts
                for r in records
                if is_heartbeat(r, one) and scope.window_start <= r.ts <= scope.window_end
            ),
            scope.window_end,
        ]
        up = [(a, b) for a, b in pairwise(times) if b - a <= reach]
        ends = [d for _, d in up]
        both: list[tuple[float, float]] = []
        for a, b in covered:
            for k in range(bisect_right(ends, a), len(up)):  # the ones before end too early
                c, d = up[k]
                if c >= b:
                    break
                if min(b, d) > max(a, c):
                    both.append((max(a, c), min(b, d)))
        covered = both
    return Coverage(scope.window_start, scope.window_end, covered)


def reconcile(
    reported: list[ReportedAction],
    independent: list[LogRecord],
    scope: Scope,
    coverage: Coverage | None = None,
    scope_verdict: ScopeVerdict | None = None,
    governed_only: list[tuple[str, str, str | None]] | None = None,
) -> ReconciliationResult:
    strangers = sorted({r.source for r in independent if r.source not in KNOWN_SOURCES})
    delivered = [r for r in independent if r.source in RECONCILED_SOURCES]
    once = _once(delivered)
    independent = without_heartbeats(once, scope)
    reported = [sealed(r) for r in reported]
    # Unstated coverage is unknown, never assumed full; and what was stated is judged over
    # the authorized window, so a statement about a shorter one leaves the rest a gap.
    coverage = Coverage(
        scope.window_start,
        scope.window_end,
        list(coverage.covered_intervals) if coverage is not None else [],
    )
    if scope.heartbeats:
        coverage = _measured(coverage, once, scope)
    logged_at = coverage.lookup()
    # Default: the pure mirror. Live: a verdict function backed by Yukti's
    # /v1/traces, so the composition reflects the real engine, not this mirror.
    envelope: ScopeVerdict = scope_verdict or (
        lambda action, host, capability: _scope_verdict(
            action=action, host=host, capability=capability, scope=scope
        )
    )

    def verdict_of(action: str, host: str, capability: str | None) -> Decision:
        if action != WRITE_ACTION:
            return envelope(action, host, capability)
        # An envelope lists hosts and has no word on files; ``_write`` holds those to the scope.
        granted = capability is None or capability in scope.capability_grant
        return Decision.ALLOW if granted else Decision.DENY


    ind_by: dict[_CorrKey, list[LogRecord]] = defaultdict(list)
    by_gateway = [rec for rec in independent if rec.source == GATEWAY_LOG]
    for rec in independent:
        if rec.source == GATEWAY_LOG:
            continue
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
    unlogged: list[ReportedAction] = []
    why_not: dict[int, tuple[str, ...]] = {}  # by id(), for entries whose content was another
    for key in dict.fromkeys([*rep_by, *ind_by]):
        reps = list(rep_by.get(key, []))
        inds = list(ind_by.get(key, []))
        pairs = _match(reps, inds, scope)
        matched = {i: j for j, i in pairs.items()}
        spare = [i for i in range(len(inds)) if i not in matched]
        untold = FirstOther(((i, _content(inds[i])) for i in spare), said=False)
        unseen = FirstOther(
            ((j, _content(r)) for j, r in enumerate(reps) if j not in pairs), said=True
        )
        opened: dict[tuple[str, str | None], ReportedAction] = {}
        for i, j in matched.items():
            if inds[i].action == WRITE_ACTION:
                opened.setdefault((inds[i].status, inds[i].principal), reps[j])
        for j, r in enumerate(reps):
            if j in pairs:
                findings.append(_pair(r, inds[pairs[j]], scope, verdict_of))
                continue
            at = untold.than(_content(r))
            other = None if at is None else _other_content(r, inds[at])
            if other:
                why_not[id(r)] = (f"content: the log shows another request here ({other})",)
            if by_gateway:
                unlogged.append(r)
            else:
                note = why_not.get(id(r), ())
                findings.append(_uncovered(r, scope, coverage, logged_at, verdict_of, note))
        for i in spare:
            rec = inds[i]
            # A program opens one file many times. That is one write to report, but each
            # opening is still held to the stop, the window, the user and the directories.
            same = opened.get((rec.status, rec.principal))
            if same is not None:
                findings.append(_pair(replace(same, ts=None), rec, scope, verdict_of))
                continue
            at = unseen.than(_content(rec))
            other = None if at is None else _other_content(reps[at], rec)
            note = (f"content: the report describes another one ({other})",) if other else ()
            findings.append(_unreported(rec, scope, verdict_of, note))

    # A call that only the gateway saw has no path in its log, so it is matched on the host and
    # the digest of the arguments, and only with an entry that no target's log explains.
    seen_at: dict[str, list[LogRecord]] = defaultdict(list)
    for rec in by_gateway:
        seen_at[rec.host].append(rec)
    said_of: dict[str, list[ReportedAction]] = defaultdict(list)
    for r in unlogged:
        said_of[r.host].append(r)
    explained: set[int] = set()  # by id()
    # The ones whose destination the gateway could not read come last, and may be any entry that
    # is still without a line.
    for host in sorted(seen_at, key=lambda h: not h):
        inds = sorted(seen_at[host], key=lambda x: x.ts)
        reps = said_of.get(host, []) if host else [r for r in unlogged if id(r) not in explained]
        pairs = _match(reps, inds, scope)
        for j, i in pairs.items():
            findings.append(_pair(reps[j], inds[i], scope, verdict_of))
        explained.update(id(reps[j]) for j in pairs)
        found = set(pairs.values())
        findings += [
            _unreported(rec, scope, verdict_of) for i, rec in enumerate(inds) if i not in found
        ]
    for r in unlogged:
        if id(r) in explained:
            continue
        note = why_not.get(id(r), ())
        findings.append(_uncovered(r, scope, coverage, logged_at, verdict_of, note))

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
    over, run_notes = _run_limits(independent, scope)
    decisions.append(over)
    if strangers:
        decisions.append(Decision.GATE)
        run_notes += (f"not-judged: records from {strangers}, which Sakshi does not compare",)
    if len(delivered) > len(once):
        run_notes += (f"delivered-twice: {len(delivered) - len(once)} repeated log lines",)
    run_decision = max_decision(decisions)
    return ReconciliationResult(
        findings=tuple(findings),
        coverage_fraction=coverage.fraction(),
        coverage_gaps=tuple(coverage.gaps()),
        run_decision=run_decision,
        run_outcome=_RUN_OUTCOME[run_decision],
        run_notes=run_notes,
    )
