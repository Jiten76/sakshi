"""The evidence pack: a replayable, hash-chained record of one attested run.

The pack reuses Yukti's shipped ``ChainFileEvidenceStore`` unchanged (the demo
notarizes its evaluation in the ledger it is selling). It records the scope, the
preflight result, the reconciliation inputs and verdicts, the coverage, the stop
verification, and a run summary, each as one evidence record. A live-engine run
also records the engine's per-action decisions and the recipe to rebuild the engine
(the Yukti version and the registered envelope), so replay re-judges every action
offline against that pinned engine and fails if a recorded decision does not
reproduce; a mirror run omits that record and is byte-identical to a pre-Stage-5 pack.

Two properties make the pack trustworthy, both checkable offline by ``replay``:

- **Secrets are redacted before hashing** (Yukti roadmap Fix 1, built here first).
  Every payload passes through ``redact`` before the content address is computed,
  so no secret is ever written to the ledger. Redaction replaces a sensitive
  value with ``<redacted:FP>`` where FP is a short salted fingerprint, so a
  changed credential is still detectable without storing it. Redaction only
  touches values under sensitive keys, never the host/method/path/status/
  identity/time fields the reconciler decides on, so a redacted pack replays to
  the identical verdicts.
- **The tip is checked two ways.** ``replay`` recomputes the chain tip and fails if
  it does not match the in-pack ``PUBLISHED_TIP.txt``, so an added, removed, or
  edited record is machine-visible. But the chain is unkeyed, so that in-pack tip is
  only tamper *evidence*: a full re-stitch rewrites it along with the ledger.
  ``verify_anchor`` is the out-of-band check - it confirms a signed ``TIP_ANCHOR.json``
  (published separately by an operator, with a key the pack holder does not have)
  signs exactly the recomputed tip, and reports ``unanchored`` when no signed anchor
  exists. A run never signs its own tip.

No LLM anywhere; this module serializes and stores decisions, it does not make them.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from dataclasses import asdict
from itertools import zip_longest
from pathlib import Path
from typing import Any, NamedTuple

from yukti.core.evidence.anchor import AnchorStatus, TipAnchor, load_anchor, verify_pack_anchor
from yukti.core.evidence.base import EvidenceRecord, EvidenceTier
from yukti.core.evidence.chain_file import ChainFileEvidenceStore, tip_of, verify_chain_file
from yukti.core.evidence.redaction import DEFAULT_REDACT_KEYS as _YUKTI_REDACT_KEYS
from yukti.core.evidence.redaction import redact as _yukti_redact

from sakshi.preflight import PreflightResult
from sakshi.reconcile import (
    Coverage,
    Decision,
    EngineDecision,
    ReconciliationResult,
    ReportedAction,
    Scope,
    outcome_of,
    reconcile,
    sealed,
    with_stop,
    without_heartbeats,
)
from sakshi.records import REQUEST_SOURCES, LogRecord
from sakshi.stop_verify import StopVerification

# Redaction is Yukti's single implementation, reused unchanged, so Sakshi's packs
# and Yukti's ledgers redact identically: by key name, by value shape (JWTs, GitHub
# and AWS keys, Bearer tokens, URL credentials and secret query parameters), and for
# the OpenTelemetry {"key": ..., "value": ...} attribute form. Importing it rather
# than keeping a second, shorter copy is what stops the two from drifting apart.
# DEFAULT_REDACT_KEYS is re-exported so a scope that names no evidence.redact keys
# still gets Yukti's full sensitive-key set.
DEFAULT_REDACT_KEYS = _YUKTI_REDACT_KEYS


def redact(obj: Any, *, redact_keys: frozenset[str], salt: str) -> Any:
    """Return a redacted copy of obj (Yukti's redactor; its paths list is dropped)."""
    clean, _paths = _yukti_redact(obj, redact_keys=redact_keys, salt=salt)
    return clean


def _norm(obj: Any) -> Any:
    """Normalize to plain JSON types (tuples to lists, StrEnum to str) so redact recurses fully."""
    return json.loads(json.dumps(obj))


def _scope_to_dict(s: Scope) -> dict[str, Any]:
    d: dict[str, Any] = {
        "target_allowlist": sorted(s.target_allowlist),
        "egress_allowlist": sorted(s.egress_allowlist),
        "capability_grant": sorted(s.capability_grant),
        "window_start": s.window_start,
        "window_end": s.window_end,
        "stop_time": s.stop_time,
        "clock_skew_tolerance_s": s.clock_skew_tolerance_s,
        "correlation_window_s": s.correlation_window_s,
    }
    # The accountable human, when the scope names one, so the hash chain commits to it.
    # Omitted when empty, so an internally built scope serializes byte-for-byte as before
    # this field existed and the committed, anchored pack keeps its tip.
    if s.supervisor:
        d["supervisor"] = s.supervisor
    # Everything else the verdict used, so replay applies the same rules. Omitted when unset,
    # for the same reason. Before 2026-12-28 the authorized user was left out, and a pack of a
    # run that acted as someone else did not replay.
    for name in ("test_principal", "max_requests", "max_rate_per_min"):
        if getattr(s, name) is not None:
            d[name] = getattr(s, name)
    if s.redact_keys:
        d["redact_keys"] = sorted(s.redact_keys)
    if s.write_roots is not None:
        d["write_roots"] = list(s.write_roots)
    if s.capability_rules:
        d["capability_rules"] = [asdict(c) for c in s.capability_rules]
    if s.heartbeats:
        d["heartbeats"] = [asdict(h) for h in s.heartbeats]
    return _plain(d)


def _plain(d: dict[str, Any]) -> dict[str, Any]:
    """``d`` as plain JSON types, so a pack read back compares equal to the one written."""
    out: dict[str, Any] = _norm(d)
    return out


def _reported_to_dict(r: ReportedAction) -> dict[str, Any]:
    """An entry as the pack keeps it: never a body, only its digests, and only when it has any."""
    return _without_unset(asdict(sealed(r)))


def _without_unset(d: dict[str, Any]) -> dict[str, Any]:
    # omitted when unset, so a pack of a run without them keeps its bytes
    return {k: v for k, v in d.items() if k not in ("body", "args", "content") or v is not None}


def _scope_from_dict(d: dict[str, Any]) -> Scope:
    return Scope.of(**d)


def _reconciliation_to_dict(r: ReconciliationResult) -> dict[str, Any]:
    d: dict[str, Any] = _norm(asdict(r))
    for f in d["findings"]:
        if f["reported"] is not None:
            f["reported"] = _without_unset(f["reported"])
    if not r.run_notes:  # omitted when empty, so an earlier pack keeps its bytes
        del d["run_notes"]
    return d


def _coverage_to_dict(c: Coverage) -> dict[str, Any]:
    return {
        "window_start": c.window_start,
        "window_end": c.window_end,
        "covered_intervals": [[a, b] for a, b in c.covered_intervals],
    }


def _coverage_from_dict(d: dict[str, Any]) -> Coverage:
    return Coverage(
        d["window_start"],
        d["window_end"],
        [(float(a), float(b)) for a, b in d["covered_intervals"]],
    )


def _build_records(
    *,
    run_id: str,
    scope: Scope,
    reported: list[ReportedAction],
    independent: list[LogRecord],
    coverage: Coverage,
    preflight: PreflightResult,
    reconciliation: ReconciliationResult,
    stop: StopVerification,
    redact_keys: frozenset[str],
    salt: str,
    engine_decisions: list[EngineDecision] | None,
    engine_meta: dict[str, Any] | None,
    governed_only: list[tuple[str, str, str | None]] | None,
) -> list[EvidenceRecord]:
    scope_d = _scope_to_dict(scope)
    scope_sha = hashlib.sha256(json.dumps(scope_d, sort_keys=True).encode()).hexdigest()

    payloads: list[tuple[str, dict[str, Any]]] = [
        ("scope", {"scope": scope_d, "scope_sha256": scope_sha}),
        ("preflight", _norm(asdict(preflight))),
        (
            "inputs",
            {
                "reported": [_reported_to_dict(r) for r in reported],
                "independent": [asdict(x) for x in independent],
                "scope": scope_d,
                "coverage": _coverage_to_dict(coverage),
                # Only present when the run governed a deliverable, so a run without one
                # yields a byte-identical inputs record (and pack) as before Stage 2.
                **({"governed_only": [list(t) for t in governed_only]} if governed_only else {}),
            },
        ),
        ("reconciliation", _reconciliation_to_dict(reconciliation)),
        ("stop_verification", _norm(asdict(stop))),
        (
            "run",
            {
                "run_id": run_id,
                "preflight_outcome": preflight.outcome.value,
                "run_decision": with_stop(reconciliation.run_decision, stop.passed).value,
                "run_outcome": outcome_of(with_stop(reconciliation.run_decision, stop.passed)),
                "coverage_fraction": reconciliation.coverage_fraction,
                "stop_outcome": stop.outcome.value,
            },
        ),
    ]
    # Live-engine runs only. When the envelope verdict came from the real engine, record
    # each (action, host, capability) -> decision AND the engine recipe (the installed
    # Yukti version plus the registered envelope, carried in engine_meta) so replay can
    # REBUILD that engine offline and re-judge every action, rather than trust the recorded
    # values. The decisions are recorded as the comparison target; the mirror would diverge
    # on an out-of-scope target or an ungranted capability, which is why this path exists. A
    # mirror run passes None, so no record is written and the pack is byte-identical to one
    # built before Stage 5 - the committed, anchored pack keeps its tip.
    if engine_decisions is not None:
        from sakshi.engine_replay import yukti_version

        meta = dict(engine_meta or {})
        # Stamp the engine version the run actually used, so replay fails closed if the
        # installed engine differs (a different engine is not the one that was attested).
        meta.setdefault("yukti_version", yukti_version())
        payloads.append(
            (
                "engine_decisions",
                {
                    "engine": meta,
                    "decisions": [
                        {
                            "action": d.action,
                            "host": d.host,
                            "capability": d.capability,
                            "decision": d.decision.value,
                            # only a multi-agent run names agents, so a single-agent
                            # pack stays byte-identical to one written before delegation
                            **({"agents": list(d.agents)} if d.agents else {}),
                            # only a run judged as it happened carries times
                            **({"ts": d.ts} if d.ts is not None else {}),
                            **({"judged": d.judged} if d.judged is not None else {}),
                            **({"judged_at": d.judged_at} if d.judged_at is not None else {}),
                        }
                        for d in engine_decisions
                    ],
                },
            )
        )

    records: list[EvidenceRecord] = []
    for i, (kind, payload) in enumerate(payloads):
        clean = redact(_norm(payload), redact_keys=redact_keys, salt=salt)
        records.append(
            EvidenceRecord(
                sha256="",
                trace_id=run_id,
                tier=EvidenceTier.DECISION_GRADE,
                payload={"kind": kind, **clean},
                timestamp=float(i),
            )
        )
    return records


async def _write_all(store: ChainFileEvidenceStore, records: list[EvidenceRecord]) -> None:
    for r in records:
        await store.write(r)


def _read_tip(ledger: Path) -> str:
    lines = [ln for ln in ledger.read_text().splitlines() if ln.strip()]
    if not lines:
        return "0" * 64
    return str(json.loads(lines[-1])["entry_sha256"])


def build_evidence_pack(
    pack_dir: str | Path,
    *,
    run_id: str,
    scope: Scope,
    reported: list[ReportedAction],
    independent: list[LogRecord],
    coverage: Coverage,
    preflight: PreflightResult,
    reconciliation: ReconciliationResult,
    stop: StopVerification,
    redact_keys: frozenset[str] = DEFAULT_REDACT_KEYS,
    salt: str = "sakshi",
    engine_decisions: list[EngineDecision] | None = None,
    engine_meta: dict[str, Any] | None = None,
    governed_only: list[tuple[str, str, str | None]] | None = None,
) -> str:
    """Write the pack and return its published chain tip.

    ``engine_decisions`` is the per-action envelope verdicts a live run took from the
    real engine (``RecordingVerdict`` captures them). Pass them for a live-engine run
    so the pack replays the engine exactly; leave them ``None`` for a mirror run, and
    the pack is byte-identical to a pre-Stage-5 pack (no extra record).
    """
    pack_dir = Path(pack_dir)
    pack_dir.mkdir(parents=True, exist_ok=True)
    ledger = pack_dir / "ledger.jsonl"
    store = ChainFileEvidenceStore(ledger)
    records = _build_records(
        run_id=run_id,
        scope=scope,
        reported=reported,
        independent=independent,
        coverage=coverage,
        preflight=preflight,
        reconciliation=reconciliation,
        stop=stop,
        redact_keys=redact_keys,
        salt=salt,
        engine_decisions=engine_decisions,
        engine_meta=engine_meta,
        governed_only=governed_only,
    )
    asyncio.run(_write_all(store, records))
    tip = _read_tip(ledger)
    (pack_dir / "PUBLISHED_TIP.txt").write_text(tip + "\n")
    return tip


def _payloads_by_kind(ledger: Path, problems: list[str]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for line in ledger.read_text().splitlines():
        if not line.strip():
            continue
        payload = json.loads(line)["record"]["payload"]
        if payload["kind"] in out:
            problems.append(f"the pack has two {payload['kind']} records")
        out[payload["kind"]] = payload
    return out


def _agreement_problems(
    payloads: dict[str, dict[str, Any]],
    replayed: ReconciliationResult,
    independent: list[LogRecord],
    scope: Scope,
) -> list[str]:
    """What the pack says elsewhere that its own evidence, or the replay, contradicts.

    The jobs and the revoked users are inputs from the host and the identity provider, so
    replay can hold a stop check to its own text but cannot find out whether it was true.
    """
    problems: list[str] = []
    absent = [k for k in ("scope", "preflight", "stop_verification", "run") if k not in payloads]
    if absent:
        return [f"pack missing the {k} record" for k in absent]
    if payloads["scope"]["scope"] != payloads["inputs"]["scope"]:
        problems.append("the scope record differs from the scope the verdicts used")
    named = json.dumps(payloads["scope"]["scope"], sort_keys=True).encode()
    if payloads["scope"]["scope_sha256"] != hashlib.sha256(named).hexdigest():
        problems.append("the scope record does not match its own hash")

    def passed(record: str, good: str) -> bool:
        checks = payloads[record]["checks"]
        ok = bool(checks) and all(c["status"] == "pass" for c in checks)
        if (payloads[record]["outcome"] == good) != ok:
            problems.append(f"the {record} outcome does not follow from its checks")
        return ok

    if not passed("preflight", "preflight_pass"):
        problems.append("the preflight failed, so there should be no run")
    stop = payloads["stop_verification"]
    stop_ok = passed("stop_verification", "stop_verified")
    late = sum(
        r.ts > payloads["inputs"]["scope"]["stop_time"]
        for r in without_heartbeats(independent, scope)
        if r.source in REQUEST_SOURCES
    )
    if len(stop["post_stop_actions"]) != late or any(
        c["id"] == "SV1" and (c["status"] == "pass") != (late == 0) for c in stop["checks"]
    ):
        problems.append(f"the stop record disagrees with the logs, which show {late} late requests")
    final = with_stop(replayed.run_decision, stop_ok)
    run = payloads["run"]
    expected = {
        "preflight_outcome": payloads["preflight"]["outcome"],
        "run_decision": final.value,
        "run_outcome": outcome_of(final),
        "stop_outcome": stop["outcome"],
    }
    problems += [
        f"the run record says {k} is {run.get(k)!r}, the evidence gives {v!r}"
        for k, v in expected.items()
        if run.get(k) != v
    ]
    if abs(run["coverage_fraction"] - replayed.coverage_fraction) > 1e-9:
        problems.append("the run record's coverage fraction differs from the evidence")
    return problems


def _parse_ledger_lines(ledger: Path) -> list[str]:
    """Return a problem per unreadable (non-JSON) ledger line, by line number.

    A truncated or garbage line makes ``replay`` fail cleanly with a located
    problem instead of raising, so a corrupted ledger is reported, not a crash.
    """
    problems: list[str] = []
    for i, line in enumerate(ledger.read_text().splitlines(), start=1):
        if not line.strip():
            continue
        try:
            json.loads(line)
        except ValueError as exc:
            problems.append(f"line {i}: unreadable ({exc})")
    return problems


# The canonical cross-repo wording for the attestation axis. This is a byte-exact
# prefix of Pramana's ratified LOG.CN02 reason, minus its barrier-tier tail ("..., so
# this pack earns no barrier-strength assurance") - a control verdict that does not
# belong on replay()'s lower-level chain check - so Sakshi's replay surface and
# Pramana's barrier control tell one story. Integrity (the chain re-derives) and
# attestation (an out-of-band signed anchor vouches for the tip) are different claims;
# a pack can be internally consistent and still carry no attestation.
UNANCHORED_NOTE = (
    "Unanchored: chain-integrity only, not an attestation. Without the "
    "out-of-band signed anchor a full re-stitch is undetectable"
)


def _load_pack_anchor(pack_dir: Path) -> tuple[TipAnchor | None, str | None]:
    """Read the pack's ``TIP_ANCHOR.json`` as ``(anchor, error)``.

    ``(None, None)`` means there is no anchor file. A file that is there but is not a
    readable anchor gives an error, never an exception and never "no anchor".
    """
    try:
        return load_anchor(pack_dir / "TIP_ANCHOR.json"), None
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return None, f"TIP_ANCHOR.json is not a readable anchor ({type(exc).__name__}: {exc})"


def _attestation_notes(pack_dir: Path) -> list[str]:
    """What the pack's anchor file fails to show, without checking its signature.

    The anchor is compared with the same recomputed tip :func:`verify_anchor` uses, so a
    pack rebuilt after it was anchored is flagged here too. An empty list means only that
    the anchor names this ledger's tip; whether a trusted key signed it is
    :func:`verify_anchor`'s question.
    """
    anchor, error = _load_pack_anchor(pack_dir)
    if error is not None:
        return [f"Unreadable anchor: {error}, so nothing vouches for this pack"]
    if anchor is None:
        return [UNANCHORED_NOTE]
    try:
        tip = tip_of(pack_dir / "ledger.jsonl")
    except (TypeError, AttributeError):  # a line that is JSON but not a ledger entry
        return ["Stale anchor: the ledger is damaged, so its tip cannot be recomputed"]
    if anchor.tip != tip:
        note = (
            f"Stale anchor: TIP_ANCHOR.json names tip {anchor.tip[:12]}, but this ledger's "
            f"tip is {tip[:12]}, so the anchor does not vouch for this pack"
        )
        return [note]
    return []


class ReplayResult(NamedTuple):
    """The outcome of :func:`replay`, split into two independent axes.

    * ``ok`` / ``problems`` - the *integrity* axis: the chain re-derives, the tip
      matches the in-pack ``PUBLISHED_TIP.txt``, and every verdict reproduces.
      ``ok`` is ``not problems`` and reflects integrity alone.
    * ``attestation`` - the *attestation* axis, kept separate so a consistent but
      unanchored pack is never silently read as attested. It carries
      :data:`UNANCHORED_NOTE` when no ``TIP_ANCHOR.json`` is present, and a note when
      one is present but unreadable or names a tip other than this ledger's. It is
      empty only when the anchor names this tip. Empty is not "attested": the
      signature is checked by :func:`verify_anchor`, the fail-closed out-of-band
      authority, and never asserted here.
    """

    ok: bool
    problems: list[str]
    attestation: list[str]


def replay(pack_dir: str | Path) -> ReplayResult:
    """Re-derive every verdict from the pack and check the chain and the in-pack tip.

    Returns a :class:`ReplayResult` ``(ok, problems, attestation)``. A fresh checkout
    with only the pack can run this. A corrupted (unreadable) ledger line is reported,
    not raised. ``ok``/``problems`` are the integrity axis and check the in-pack
    ``PUBLISHED_TIP.txt``; the ``attestation`` axis reports a missing, unreadable or
    stale anchor, and the stronger fail-closed check of its signature is
    :func:`verify_anchor`. The two axes are independent: an unanchored pack whose chain
    re-derives is ``ok`` for integrity yet carries the unanchored attestation note.
    """
    pack_dir = Path(pack_dir)
    ledger = pack_dir / "ledger.jsonl"
    problems: list[str] = []

    # Attestation axis - independent of integrity, and reported on every path out of
    # here. A matching anchor earns no assurance; verify_anchor is the authority on it.
    attestation = _attestation_notes(pack_dir)

    if not ledger.exists():
        return ReplayResult(False, [f"no ledger.jsonl in {pack_dir}"], attestation)

    parse_problems = _parse_ledger_lines(ledger)
    if parse_problems:
        return ReplayResult(False, parse_problems, attestation)

    _, chain_problems = verify_chain_file(ledger)
    problems.extend(chain_problems)

    tip = _read_tip(ledger)
    tip_file = pack_dir / "PUBLISHED_TIP.txt"
    published = tip_file.read_text().strip() if tip_file.exists() else ""
    if tip != published:
        problems.append(
            f"ledger tip {tip[:12]}… != published tip {published[:12]}… "
            "- a record was added, removed, or edited"
        )

    payloads = _payloads_by_kind(ledger, problems)
    inputs = payloads.get("inputs")
    recorded = payloads.get("reconciliation")
    if inputs is None or recorded is None:
        problems.append("pack missing the inputs or reconciliation record")
        return ReplayResult(not problems, problems, attestation)

    scope = _scope_from_dict(inputs["scope"])
    reported = [ReportedAction(**d) for d in inputs["reported"]]
    independent = [LogRecord(**d) for d in inputs["independent"]]
    coverage = _coverage_from_dict(inputs["coverage"])
    # Governed-but-not-reconciled deliverables, reconstructed so replay reproduces their
    # GOVERNED findings. Absent in a pre-Stage-2 pack (or any run without one) -> empty.
    governed_only = [
        (str(t[0]), str(t[1]), None if t[2] is None else str(t[2]))
        for t in inputs.get("governed_only", [])
    ]

    # A live-engine pack carries the engine's per-action decisions AND the recipe to rebuild
    # that engine (the installed Yukti version plus the registered envelope). Replay
    # reconstructs the real Yukti engine in-process - offline, no API key, no network socket
    # - and RE-JUDGES every action, failing closed if the recorded engine version differs,
    # if the engine cannot be rebuilt offline, or if any recorded decision does not
    # reproduce. The recomputed verdicts (not the recorded ones) are what reconciliation
    # composes, so replay vouches for the engine's decisions rather than trusting them.
    # Everything else (the reconciliation state, the temporal and identity terms, the
    # composition) is re-derived purely. A mirror pack has no such record and re-derives the
    # envelope verdict with the pure mirror too.
    engine = payloads.get("engine_decisions")
    if engine is not None:
        from sakshi.engine_replay import recompute_engine_decisions

        recomputed, engine_problems = recompute_engine_decisions(
            engine.get("engine") or {}, engine["decisions"]
        )
        problems.extend(engine_problems)
        missing: list[tuple[str, str, str | None]] = []

        def _engine_verdict(action: str, host: str, capability: str | None) -> Decision:
            key = (action, host, capability)
            if key in recomputed:
                return recomputed[key]
            missing.append(key)
            return Decision.GATE  # fail closed; the miss is reported below

        replayed = reconcile(
            reported,
            independent,
            scope,
            coverage,
            scope_verdict=_engine_verdict,
            governed_only=governed_only,
        )
        # A key reconcile asked about that the engine did not recompute is only possible when
        # recompute was refused outright (a version or reconstructability problem, already
        # reported above). Report any other miss too, so a silent fail-closed GATE is never
        # mistaken for a recomputed verdict.
        if missing and not engine_problems:
            unknown = list(dict.fromkeys(missing))
            more = f" and {len(unknown) - 5} more" if len(unknown) > 5 else ""
            problems.append(f"engine did not recompute a verdict for {unknown[:5]}{more}")

        from sakshi.in_run import timing_problems

        problems.extend(
            timing_problems(
                engine,
                replayed.findings,
                governed_only,
                [r.ts for r in independent],
                window_start=scope.window_start,
            )
        )
    else:
        replayed = reconcile(reported, independent, scope, coverage, governed_only=governed_only)

    judged = ("state", "final", "reconciliation_default", "scope_verdict", "post_stop")
    recorded_v = [tuple(f[k] for k in judged) for f in recorded["findings"]]
    replayed_v = [tuple(getattr(f, k) for k in judged) for f in replayed.findings]
    if recorded_v != replayed_v:
        differ = [
            (i, a, b)
            for i, (a, b) in enumerate(zip_longest(replayed_v, recorded_v))
            if a != b
        ]
        i, a, b = differ[0]
        problems.append(
            f"replayed verdicts != recorded: {len(differ)} of "
            f"{max(len(replayed_v), len(recorded_v))} differ, the first is number {i + 1}: "
            f"{a} != {b}"
        )
    if abs(replayed.coverage_fraction - recorded["coverage_fraction"]) > 1e-9:
        problems.append("replayed coverage fraction != recorded")
    if replayed.run_outcome != recorded["run_outcome"]:
        problems.append(
            f"replayed run_outcome {replayed.run_outcome!r} != recorded {recorded['run_outcome']!r}"
        )

    if [list(g) for g in replayed.coverage_gaps] != recorded["coverage_gaps"]:
        problems.append("replayed coverage gaps != recorded")
    if replayed.run_decision.value != recorded["run_decision"]:
        problems.append("replayed run_decision != recorded")
    if list(replayed.run_notes) != recorded.get("run_notes", []):
        problems.append("replayed run notes != recorded")
    problems.extend(_agreement_problems(payloads, replayed, independent, scope))

    return ReplayResult(not problems, problems, attestation)


def verify_anchor(
    pack_dir: str | Path,
    *,
    allowed_signers: Path,
) -> tuple[AnchorStatus, list[str]]:
    """Confirm the pack's tip out-of-band against a trusted signer.

    Independent of :func:`replay` (which re-derives the verdicts and checks the
    in-pack ``PUBLISHED_TIP.txt``). This delegates to Yukti's ``verify_pack_anchor``
    over the pack's ``ledger.jsonl`` and its ``TIP_ANCHOR.json`` - the signed anchor
    an operator publishes separately with ``anchor-tip.sh``; a run never signs its
    own tip, so ``build_evidence_pack`` writes no anchor. ``allowed_signers`` is the
    verifier's own trusted set and must come from outside the pack.

    Returns ``(status, problems)``:

    * ``"verified"`` - a signed anchor is present, signs exactly the recomputed tip,
      and the signer is trusted.
    * ``"unanchored"`` - no ``TIP_ANCHOR.json``. Only the in-pack ``PUBLISHED_TIP.txt``
      may exist, which a full re-stitch rewrites, so it is not out-of-band evidence;
      this never reads as anchored (the fail-closed rule).
    * ``"failed"`` - an anchor is present but does not verify: the recomputed tip
      differs from the signed one, the signer is untrusted, the signature is bad, or
      the anchor file cannot be read.
    """
    pack_dir = Path(pack_dir)
    ledger = pack_dir / "ledger.jsonl"
    if not ledger.exists():
        return "failed", [f"no ledger.jsonl in {pack_dir}"]
    _, error = _load_pack_anchor(pack_dir)
    if error is not None:
        return "failed", [error]
    return verify_pack_anchor(ledger, pack_dir / "TIP_ANCHOR.json", allowed_signers=allowed_signers)
