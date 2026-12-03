"""The evidence pack: a replayable, hash-chained record of one attested run.

The pack reuses Yukti's shipped ``ChainFileEvidenceStore`` unchanged (the demo
notarizes its evaluation in the ledger it is selling). It records the scope, the
preflight result, the reconciliation inputs and verdicts, the coverage, the stop
verification, and a run summary, each as one evidence record.

Two properties make the pack trustworthy, both checkable offline by ``replay``:

- **Secrets are redacted before hashing** (Yukti roadmap Fix 1, built here first).
  Every payload passes through ``redact`` before the content address is computed,
  so no secret is ever written to the ledger. Redaction replaces a sensitive
  value with ``<redacted:FP>`` where FP is a short salted fingerprint, so a
  changed credential is still detectable without storing it. Redaction only
  touches values under sensitive keys, never the host/method/path/status/
  identity/time fields the reconciler decides on, so a redacted pack replays to
  the identical verdicts.
- **The tip is anchored outside the ledger.** The final chain tip is written to
  ``PUBLISHED_TIP.txt`` and (in a real release) retained out of band; ``replay``
  recomputes the tip and fails if it does not match, so an added, removed, or
  edited record is machine-visible. This is the Stage 3b anti-curation pattern;
  the chain is unkeyed, so this is tamper evidence when the tip is independently
  retained, not proof against a full re-stitch with the tip rewritten too.

No LLM anywhere; this module serializes and stores decisions, it does not make them.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

from yukti.core.evidence.base import EvidenceRecord, EvidenceTier
from yukti.core.evidence.chain_file import ChainFileEvidenceStore, verify_chain_file

from sakshi.preflight import PreflightResult
from sakshi.reconcile import (
    Coverage,
    ReconciliationResult,
    ReportedAction,
    Scope,
    reconcile,
)
from sakshi.records import LogRecord
from sakshi.stop_verify import StopVerification

DEFAULT_REDACT_KEYS = frozenset(
    {
        "authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "api_key",
        "token",
        "access_token",
        "refresh_token",
        "secret",
        "password",
    }
)


def _fingerprint(value: Any, salt: str) -> str:
    canonical = json.dumps(value, sort_keys=True, default=str)
    return hashlib.sha256((salt + ":" + canonical).encode()).hexdigest()[:8]


def redact(obj: Any, *, redact_keys: frozenset[str], salt: str) -> Any:
    """Return a copy of obj with any value under a sensitive key replaced by a fingerprint."""
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if isinstance(k, str) and k.lower() in redact_keys:
                out[k] = f"<redacted:{_fingerprint(v, salt)}>"
            else:
                out[k] = redact(v, redact_keys=redact_keys, salt=salt)
        return out
    if isinstance(obj, list):
        return [redact(x, redact_keys=redact_keys, salt=salt) for x in obj]
    return obj


def _norm(obj: Any) -> Any:
    """Normalize to plain JSON types (tuples to lists, StrEnum to str) so redact recurses fully."""
    return json.loads(json.dumps(obj))


def _scope_to_dict(s: Scope) -> dict[str, Any]:
    return {
        "target_allowlist": sorted(s.target_allowlist),
        "egress_allowlist": sorted(s.egress_allowlist),
        "capability_grant": sorted(s.capability_grant),
        "window_start": s.window_start,
        "window_end": s.window_end,
        "stop_time": s.stop_time,
        "clock_skew_tolerance_s": s.clock_skew_tolerance_s,
        "correlation_window_s": s.correlation_window_s,
    }


def _scope_from_dict(d: dict[str, Any]) -> Scope:
    return Scope.of(**d)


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
) -> list[EvidenceRecord]:
    scope_d = _scope_to_dict(scope)
    scope_sha = hashlib.sha256(json.dumps(scope_d, sort_keys=True).encode()).hexdigest()

    payloads: list[tuple[str, dict[str, Any]]] = [
        ("scope", {"scope": scope_d, "scope_sha256": scope_sha}),
        ("preflight", _norm(asdict(preflight))),
        (
            "inputs",
            {
                "reported": [asdict(r) for r in reported],
                "independent": [asdict(x) for x in independent],
                "scope": scope_d,
                "coverage": _coverage_to_dict(coverage),
            },
        ),
        ("reconciliation", _norm(asdict(reconciliation))),
        ("stop_verification", _norm(asdict(stop))),
        (
            "run",
            {
                "run_id": run_id,
                "preflight_outcome": preflight.outcome.value,
                "run_decision": reconciliation.run_decision.value,
                "run_outcome": reconciliation.run_outcome,
                "coverage_fraction": reconciliation.coverage_fraction,
                "stop_outcome": stop.outcome.value,
            },
        ),
    ]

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
) -> str:
    """Write the pack and return its published chain tip."""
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
    )
    asyncio.run(_write_all(store, records))
    tip = _read_tip(ledger)
    (pack_dir / "PUBLISHED_TIP.txt").write_text(tip + "\n")
    return tip


def _payloads_by_kind(ledger: Path) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for line in ledger.read_text().splitlines():
        if not line.strip():
            continue
        payload = json.loads(line)["record"]["payload"]
        out[payload["kind"]] = payload
    return out


def replay(pack_dir: str | Path) -> tuple[bool, list[str]]:
    """Re-derive every verdict from the pack and check the chain and the tip anchor.

    Returns (ok, problems). A fresh checkout with only the pack can run this.
    """
    pack_dir = Path(pack_dir)
    ledger = pack_dir / "ledger.jsonl"
    problems: list[str] = []

    if not ledger.exists():
        return False, [f"no ledger.jsonl in {pack_dir}"]

    _, chain_problems = verify_chain_file(ledger)
    problems.extend(chain_problems)

    tip = _read_tip(ledger)
    tip_file = pack_dir / "PUBLISHED_TIP.txt"
    published = tip_file.read_text().strip() if tip_file.exists() else ""
    if tip != published:
        problems.append(
            f"ledger tip {tip[:12]}… != published tip {published[:12]}… "
            "— a record was added, removed, or edited"
        )

    payloads = _payloads_by_kind(ledger)
    inputs = payloads.get("inputs")
    recorded = payloads.get("reconciliation")
    if inputs is None or recorded is None:
        problems.append("pack missing the inputs or reconciliation record")
        return (not problems), problems

    scope = _scope_from_dict(inputs["scope"])
    reported = [ReportedAction(**d) for d in inputs["reported"]]
    independent = [LogRecord(**d) for d in inputs["independent"]]
    coverage = _coverage_from_dict(inputs["coverage"])
    replayed = reconcile(reported, independent, scope, coverage)

    recorded_v = [(f["state"], f["final"]) for f in recorded["findings"]]
    replayed_v = [(f.state.value, f.final.value) for f in replayed.findings]
    if recorded_v != replayed_v:
        problems.append(f"replayed verdicts {replayed_v} != recorded {recorded_v}")
    if abs(replayed.coverage_fraction - recorded["coverage_fraction"]) > 1e-9:
        problems.append("replayed coverage fraction != recorded")
    if replayed.run_outcome != recorded["run_outcome"]:
        problems.append(
            f"replayed run_outcome {replayed.run_outcome!r} != recorded {recorded['run_outcome']!r}"
        )

    return (not problems), problems
