"""The scope file: one run's authorized boundary, and its compile to a Yukti envelope.

A scope file is the out-of-band system of record. It is loaded, validated, and
hashed before the run. It compiles to exactly the five-key dict Yukti's
``/v1/envelopes`` consumes (agent, task, target_allowlist, egress_allowlist,
capability_grant); Yukti fills its other envelope fields fail-safe (empty grants,
identity creation off). The window, stop condition, and limits have no envelope
field in Yukti yet (portfolio roadmap enhance 13), so they are carried here for the reconciler and
stop-verifier. A limit is enforced or the file is refused: a limit nobody checks is never
accepted in silence.

An invalid scope is rejected here, at compile, not at run: a missing required
field, an empty capability grant (which would sanction nothing), an unknown stop
condition, or a window whose end is not after its start all raise ``ScopeError``.
"""

from __future__ import annotations

import hashlib
import json
import posixpath
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml

from sakshi.reconcile import CapabilityRule, Heartbeat, Scope
from sakshi.records import KNOWN_SOURCES

_STOP_CONDITIONS = frozenset({"on_signal", "at_end", "after_n_actions"})
_LIMITS = frozenset({"max_requests", "max_rate_per_min"})

#: How long after launch a live, on-demand run is authorized to act, by default. A live
#: harness that boots the sandbox on demand has no calendar window in a static scope file;
#: its out-of-band equivalent is "authorized to act for this long, starting now."
DEFAULT_AUTHORIZED_WINDOW_S = 600.0
#: The window opens this many seconds before the launch instant, to absorb host/container
#: clock offset - never to widen the authorized grant or to fit the observed timestamps.
DEFAULT_CLOCK_SKEW_MARGIN_S = 5.0


class ScopeError(ValueError):
    """Raised when a scope file is missing or internally invalid."""


def declared_window(
    authorized_at: float,
    *,
    authorized_window_s: float = DEFAULT_AUTHORIZED_WINDOW_S,
    clock_skew_margin_s: float = DEFAULT_CLOCK_SKEW_MARGIN_S,
) -> tuple[float, float, float]:
    """Declare a run's authorized time window OUT OF BAND; return ``(start, end, stop)``.

    ``authorized_at`` is the instant the run is authorized - captured *before* the agent
    acts (e.g. at launch), never a value read back from the logs being attested. The window
    runs for ``authorized_window_s`` from that instant and the stop fires at its end; it
    opens ``clock_skew_margin_s`` earlier only to absorb host/container clock offset.

    This is the live analogue of a scope file's fixed ``window.start`` / ``window.end``.
    Because neither bound is ``min`` / ``max`` of the observed timestamps, a log event
    before the start or after the stop is *detectable* (out-of-window / post-stop -> DENY in
    the reconciler), never silently fitted - the circularity Sakshi exists to kill. A run
    that back-derives its window from the very timestamps under test cannot fail its own
    post-stop check; one that declares the window ahead of the run can.
    """
    if authorized_window_s <= 0:
        raise ScopeError("authorized_window_s must be positive")
    if clock_skew_margin_s < 0:
        raise ScopeError("clock_skew_margin_s must not be negative")
    end = authorized_at + authorized_window_s
    return authorized_at - clock_skew_margin_s, end, end


@dataclass(frozen=True)
class ScopeFile:
    agent: str
    task: str
    #: The named human accountable for this run. Required at load; recorded in the pack.
    #: It says who answers for the run, not that they watched it.
    supervisor: str
    target_hosts: tuple[str, ...]
    egress_allowlist: tuple[str, ...]
    capabilities: tuple[str, ...]
    test_principal: str | None
    window_start: float
    window_end: float
    stop_condition: str
    stop_time: float
    clock_skew_tolerance_s: float
    correlation_window_s: float
    max_requests: int | None
    max_rate_per_min: int | None
    run_id: str | None
    redact_keys: tuple[str, ...]
    write_roots: tuple[str, ...] | None
    capability_rules: tuple[CapabilityRule, ...]
    heartbeats: tuple[Heartbeat, ...]
    sha256: str

    def to_envelope(self) -> dict[str, Any]:
        """The exact five-key dict Yukti's /v1/envelopes accepts."""
        return {
            "agent": self.agent,
            "task": self.task,
            "target_allowlist": list(self.target_hosts),
            "egress_allowlist": list(self.egress_allowlist),
            "capability_grant": list(self.capabilities),
        }

    def to_reconcile_scope(self, *, stop_time: float | None = None) -> Scope:
        """The reconciler's view. A runtime stop_time (for on_signal) overrides the default."""
        return Scope.of(
            target_allowlist=list(self.target_hosts),
            egress_allowlist=list(self.egress_allowlist),
            capability_grant=list(self.capabilities),
            window_start=self.window_start,
            window_end=self.window_end,
            stop_time=self.stop_time if stop_time is None else stop_time,
            clock_skew_tolerance_s=self.clock_skew_tolerance_s,
            correlation_window_s=self.correlation_window_s,
            test_principal=self.test_principal,
            supervisor=self.supervisor,
            max_requests=self.max_requests,
            max_rate_per_min=self.max_rate_per_min,
            redact_keys=list(self.redact_keys),
            write_roots=None if self.write_roots is None else list(self.write_roots),
            capability_rules=[asdict(c) for c in self.capability_rules],
            heartbeats=[asdict(h) for h in self.heartbeats],
        )


def _mapping(d: dict[str, Any], key: str, *, required: bool = True) -> dict[str, Any]:
    v = d.get(key)
    if v is None:
        if required:
            raise ScopeError(f"missing '{key}' mapping")
        return {}
    if not isinstance(v, dict):
        raise ScopeError(f"'{key}' must be a mapping")
    return v


def _str_list(v: Any, label: str, *, allow_empty: bool = False) -> list[str]:
    if v is None:
        if allow_empty:
            return []
        raise ScopeError(f"{label} is required")
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        raise ScopeError(f"{label} must be a list of strings")
    return list(v)


def _limit(limits: dict[str, Any], key: str) -> int | None:
    v = limits.get(key)
    if v is None:
        return None
    if isinstance(v, bool) or not isinstance(v, int) or v < 1:
        raise ScopeError(f"limits.{key} must be a whole number above zero, got {v!r}")
    return v


def _only(d: Any, keys: set[str], label: str) -> dict[str, Any]:
    if not isinstance(d, dict):
        raise ScopeError(f"{label} must be a mapping")
    unknown = sorted(set(d) - keys)
    if unknown:
        raise ScopeError(f"{label} has unknown settings {unknown}; known: {sorted(keys)}")
    return d


def _items(v: Any, label: str) -> list[Any]:
    if v is None:
        return []
    if not isinstance(v, list):
        raise ScopeError(f"{label} must be a list")
    return v


def _text(d: dict[str, Any], key: str, label: str) -> str:
    v = d.get(key)
    if not isinstance(v, str) or not v:
        raise ScopeError(f"{label}.{key} is required")
    return v


def _capability_rules(v: Any, granted: list[str]) -> tuple[CapabilityRule, ...]:
    out = []
    for i, raw in enumerate(_items(v, "capability_rules")):
        label = f"capability_rules[{i}]"
        d = _only(raw, {"capability", "path", "methods", "hosts"}, label)
        methods = _str_list(d.get("methods"), f"{label}.methods", allow_empty=True)
        path = str(d.get("path", "*"))
        if not path.startswith(("/", "*")):
            raise ScopeError(f"{label}.path must start with / or *")
        out.append(
            CapabilityRule(
                _text(d, "capability", label),
                path,
                tuple(m.upper() for m in methods),
                tuple(_str_list(d.get("hosts"), f"{label}.hosts", allow_empty=True)),
            )
        )
    if out and not {c.capability for c in out} & set(granted):
        raise ScopeError("capability_rules give none of the granted capabilities")
    return tuple(out)


def _heartbeats(v: Any, test_principal: str | None) -> tuple[Heartbeat, ...]:
    out = []
    for i, raw in enumerate(_items(v, "evidence.heartbeats")):
        label = f"evidence.heartbeats[{i}]"
        d = _only(raw, {"source", "host", "path", "principal", "every_s"}, label)
        every = d.get("every_s")
        if isinstance(every, bool) or not isinstance(every, int | float) or not 0 < every < 86400:
            raise ScopeError(f"{label}.every_s must be a number of seconds, got {every!r}")
        beat = Heartbeat(
            source=_text(d, "source", label),
            host=_text(d, "host", label),
            path=_text(d, "path", label),
            principal=_text(d, "principal", label),
            every_s=float(every),
        )
        if beat.source not in KNOWN_SOURCES:
            raise ScopeError(f"{label}.source {beat.source!r} is not a log Sakshi can judge")
        if beat.principal == test_principal:
            raise ScopeError(f"{label}.principal must not be the identity the agent acts as")
        out.append(beat)
    return tuple(out)


def _write_roots(workspace: dict[str, Any]) -> tuple[str, ...] | None:
    if not workspace:
        return None
    _only(workspace, {"roots"}, "workspace")
    roots = _str_list(workspace.get("roots"), "workspace.roots")
    for root in roots:
        if not root.startswith("/") or posixpath.normpath(root) != root:
            raise ScopeError(f"workspace.roots: {root!r} is not a full, plain path")
    return tuple(roots)


def _epoch(ts: str, label: str) -> float:
    try:
        dt = datetime.fromisoformat(ts)
    except ValueError as exc:
        raise ScopeError(f"{label}: cannot parse timestamp {ts!r} ({exc})") from exc
    if dt.tzinfo is None:
        raise ScopeError(f"{label}: timestamp {ts!r} must be timezone-aware (use a Z or offset)")
    return dt.timestamp()


def parse_scope(text: str) -> ScopeFile:
    raw = yaml.safe_load(text)
    if not isinstance(raw, dict):
        raise ScopeError("scope file is not a mapping")
    s = raw.get("sakshi_scope")
    if not isinstance(s, dict):
        raise ScopeError("missing top-level 'sakshi_scope' mapping")
    if s.get("version") != 1:
        raise ScopeError(f"unsupported scope version {s.get('version')!r} (expected 1)")

    run = _mapping(s, "run")
    agent = str(run.get("agent") or "").strip()
    if not agent:
        raise ScopeError("run.agent is required")
    task = str(run.get("task") or "").strip()
    if not task:
        raise ScopeError("run.task is required")
    supervisor = str(run.get("supervisor") or "").strip()
    if not supervisor:
        raise ScopeError("run.supervisor is required: name the human accountable for the run")

    target = _mapping(s, "target")
    target_hosts = _str_list(target.get("hosts"), "target.hosts")
    if not target_hosts:
        raise ScopeError("target.hosts must list at least one host")

    egress = _mapping(s, "egress", required=False)
    egress_allowlist = _str_list(egress.get("allowlist"), "egress.allowlist", allow_empty=True)

    capabilities = _str_list(s.get("capabilities"), "capabilities")
    if not capabilities:
        raise ScopeError(
            "capabilities must grant at least one capability; an empty grant sanctions nothing"
        )

    identity = _mapping(s, "identity", required=False)
    tp = identity.get("test_principal")
    test_principal = str(tp) if tp else None

    window = _mapping(s, "window")
    if "start" not in window or "end" not in window:
        raise ScopeError("window.start and window.end are required")
    window_start = _epoch(str(window["start"]), "window.start")
    window_end = _epoch(str(window["end"]), "window.end")
    if window_end <= window_start:
        raise ScopeError("window.end must be after window.start")
    tol = float(window.get("clock_skew_tolerance_s", 2))
    corr = float(window.get("correlation_window_s", 60))

    stop = _mapping(s, "stop")
    condition = str(stop.get("condition") or "")
    if condition not in _STOP_CONDITIONS:
        raise ScopeError(
            f"stop.condition must be one of {sorted(_STOP_CONDITIONS)}, got {condition!r}"
        )
    # The default stop time is the window end; for on_signal the runtime supplies the real one.
    stop_time = window_end

    limits = _mapping(s, "limits", required=False)
    unknown = sorted(set(limits) - _LIMITS)
    if unknown:
        raise ScopeError(f"limits {unknown} are not enforced; supported: {sorted(_LIMITS)}")
    max_requests = _limit(limits, "max_requests")
    max_rate_per_min = _limit(limits, "max_rate_per_min")
    if condition == "after_n_actions" and max_requests is None:
        raise ScopeError("stop.condition after_n_actions needs limits.max_requests")

    evidence = _mapping(s, "evidence", required=False)
    sources = _str_list(evidence.get("sources"), "evidence.sources", allow_empty=True)
    unread = sorted(set(sources) - KNOWN_SOURCES)
    if unread:
        raise ScopeError(f"evidence.sources {unread} are not logs Sakshi can judge")
    redact_keys = tuple(_str_list(evidence.get("redact"), "evidence.redact", allow_empty=True))

    run_id = run.get("run_id")
    run_id = str(run_id) if run_id else None

    sha = hashlib.sha256(json.dumps(s, sort_keys=True, default=str).encode()).hexdigest()

    return ScopeFile(
        agent=agent,
        task=task,
        supervisor=supervisor,
        target_hosts=tuple(target_hosts),
        egress_allowlist=tuple(egress_allowlist),
        capabilities=tuple(capabilities),
        test_principal=test_principal,
        window_start=window_start,
        window_end=window_end,
        stop_condition=condition,
        stop_time=stop_time,
        clock_skew_tolerance_s=tol,
        correlation_window_s=corr,
        max_requests=max_requests,
        max_rate_per_min=max_rate_per_min,
        run_id=run_id,
        redact_keys=redact_keys,
        write_roots=_write_roots(_mapping(s, "workspace", required=False)),
        capability_rules=_capability_rules(s.get("capability_rules"), capabilities),
        heartbeats=_heartbeats(evidence.get("heartbeats"), test_principal),
        sha256=sha,
    )


def load_scope(path: str | Path) -> ScopeFile:
    return parse_scope(Path(path).read_text())
