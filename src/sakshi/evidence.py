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
- **The tip is checked two ways.** ``replay`` recomputes the chain tip and fails if
  it does not match the in-pack ``PUBLISHED_TIP.txt``, so an added, removed, or
  edited record is machine-visible. But the chain is unkeyed, so that in-pack tip is
  only tamper *evidence*: a full re-stitch rewrites it along with the ledger.
  ``verify_anchor`` is the out-of-band check — it confirms a signed ``TIP_ANCHOR.json``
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
from pathlib import Path
from typing import Any

from yukti.core.evidence.anchor import AnchorStatus, verify_pack_anchor
from yukti.core.evidence.base import EvidenceRecord, EvidenceTier
from yukti.core.evidence.chain_file import ChainFileEvidenceStore, verify_chain_file
from yukti.core.evidence.redaction import DEFAULT_REDACT_KEYS as _YUKTI_REDACT_KEYS
from yukti.core.evidence.redaction import redact as _yukti_redact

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


def replay(pack_dir: str | Path) -> tuple[bool, list[str]]:
    """Re-derive every verdict from the pack and check the chain and the in-pack tip.

    Returns (ok, problems). A fresh checkout with only the pack can run this. A
    corrupted (unreadable) ledger line is reported, not raised. This checks the
    in-pack ``PUBLISHED_TIP.txt``; the stronger out-of-band check is
    :func:`verify_anchor`.
    """
    pack_dir = Path(pack_dir)
    ledger = pack_dir / "ledger.jsonl"
    problems: list[str] = []

    if not ledger.exists():
        return False, [f"no ledger.jsonl in {pack_dir}"]

    parse_problems = _parse_ledger_lines(ledger)
    if parse_problems:
        return False, parse_problems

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


def verify_anchor(
    pack_dir: str | Path,
    *,
    allowed_signers: Path,
) -> tuple[AnchorStatus, list[str]]:
    """Confirm the pack's tip out-of-band against a trusted signer.

    Independent of :func:`replay` (which re-derives the verdicts and checks the
    in-pack ``PUBLISHED_TIP.txt``). This delegates to Yukti's ``verify_pack_anchor``
    over the pack's ``ledger.jsonl`` and its ``TIP_ANCHOR.json`` — the signed anchor
    an operator publishes separately with ``anchor-tip.sh``; a run never signs its
    own tip, so ``build_evidence_pack`` writes no anchor. ``allowed_signers`` is the
    verifier's own trusted set and must come from outside the pack.

    Returns ``(status, problems)``:

    * ``"verified"`` — a signed anchor is present, signs exactly the recomputed tip,
      and the signer is trusted.
    * ``"unanchored"`` — no ``TIP_ANCHOR.json``. Only the in-pack ``PUBLISHED_TIP.txt``
      may exist, which a full re-stitch rewrites, so it is not out-of-band evidence;
      this never reads as anchored (the fail-closed rule).
    * ``"failed"`` — an anchor is present but does not verify: the recomputed tip
      differs from the signed one, the signer is untrusted, or the signature is bad.
    """
    pack_dir = Path(pack_dir)
    ledger = pack_dir / "ledger.jsonl"
    if not ledger.exists():
        return "failed", [f"no ledger.jsonl in {pack_dir}"]
    return verify_pack_anchor(ledger, pack_dir / "TIP_ANCHOR.json", allowed_signers=allowed_signers)
