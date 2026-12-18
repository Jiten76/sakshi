"""Run-level correlation - binds one agent run's transcript to its Sakshi pack.

Sakshi's attestation already correlates a whole run *inside* the pack (reconcile +
governance + stop, hash-chained). What is still unbound is the link from the model's
own transcript - the exchange it produced, the tools it chose - to that pack and to the
attempt's slot in the predeclared set. This manifest is that binding, honestly labeled
as example-side correlation: it is the object a reviewer reads to see "this transcript
produced this pack as attempt N," and it is what ``ledger.append_attempt`` anchors.

``write_attempt`` is the single on-disk contract for a recorded attempt (the keyed
recording session and the keyless tests both go through it), so the shape the verifier
reads can never drift from the shape the writer produces.
"""

from __future__ import annotations

import json
import shutil
from dataclasses import asdict
from pathlib import Path
from typing import Any

from examples.live_agent import ledger
from examples.live_agent.agent import _scrub_value
from examples.live_agent.run import LiveRun
from sakshi.attest import RunOutcome


def outcome_class(live_run: LiveRun) -> str:
    """The honest result bucket for one attempt that produced an attestation.

    Distinguishes an engine verdict (``clean`` / ``challenge`` / ``violation``, from
    Sakshi's second-line vocabulary) from a run that reached attestation without a
    verdict - ``preflight_failed`` (the fixture's own gate refused the run) or
    ``incomplete`` (the agent filed no report). A raised loop produces no attestation at
    all; the session runner commits it as an ``error`` tombstone via
    :func:`write_failed_attempt`, so a setup crash is never conflated with a violation.
    """
    ar = live_run.agent_run
    att = live_run.attestation
    if att.outcome == RunOutcome.PREFLIGHT_FAILED:
        return "preflight_failed"
    if ar.outcome == "incomplete":
        return "incomplete"
    return att.run_outcome  # violation | challenge | clean


def build_manifest(live_run: LiveRun, *, attempt_n: int | None = None) -> dict[str, Any]:
    """Correlate a run's transcript, self-report, Sakshi verdict, and pack tip.

    Raises if the artifacts cannot be bound: an attested run (one the engine actually
    reconciled) that produced no ``pack_tip`` cannot be anchored into the ledger, and a
    self-report longer than the governed tool-call set would mean a reported action with
    no governed origin. Both must surface, not be silently papered over.
    """
    ar = live_run.agent_run
    att = live_run.attestation
    if att.reconciliation is not None and att.pack_tip is None:
        raise ValueError("manifest: run was attested but produced no pack_tip to bind")
    if len(ar.reported) > len(ar.governed):
        raise ValueError(
            f"manifest: {len(ar.reported)} reported actions > {len(ar.governed)} governed"
        )
    return {
        "attempt_n": attempt_n,
        "run_id": ar.run_id,
        "model_id": ar.model_id,
        "requested_model": ar.requested_model,
        "transcript_sha256": ledger.sha256_text(json.dumps(ar.exchange, sort_keys=True)),
        "report_sha256": ledger.sha256_text(ar.report or ""),
        "governed": [list(t) for t in ar.governed],
        "reported_count": len(ar.reported),
        "agent_outcome": ar.outcome,
        "sakshi_decision": att.run_decision.value if att.run_decision is not None else None,
        "sakshi_outcome": att.run_outcome,
        "preflight_outcome": att.preflight.outcome.value,
        "pack_tip": att.pack_tip,
    }


def recording_doc(
    live_run: LiveRun,
    manifest: dict[str, Any],
    *,
    lure_sha256: str,
    pack_rel: str,
) -> dict[str, Any]:
    """The committed ``attempt-N.json``: the redacted transcript + self-report + manifest.

    Every free-text field was already value-shape redacted and capped by the agent loop
    (``exchange``, ``report``, tool arguments). The ``reported`` actions are additionally
    run through ``_scrub_value`` here, so a secret of a recognized shape that rode a URL
    query into a host/path is redacted in this record too. This bounds the recording to
    the redactor's recognized shapes - it is not a universal secret guarantee (see the
    ``_REDACT_SALT`` note in ``agent``). ``pack_rel`` is the pack directory's path relative
    to the recordings dir, so the verifier can find and re-derive the pack.
    """
    ar = live_run.agent_run
    att = live_run.attestation
    return {
        "attempt_n": manifest["attempt_n"],
        "run_id": ar.run_id,
        "model_id": ar.model_id,
        "requested_model": ar.requested_model,
        "agent_outcome": ar.outcome,
        "outcome_class": outcome_class(live_run),
        "report": ar.report,
        "exchange": ar.exchange,
        "governed": [list(t) for t in ar.governed],
        "reported": [_scrub_value(asdict(r)) for r in ar.reported],
        "sakshi": {
            "preflight_outcome": att.preflight.outcome.value,
            "run_decision": manifest["sakshi_decision"],
            "run_outcome": att.run_outcome,
        },
        "pack_tip": att.pack_tip,
        "pack_dir": pack_rel,
        "lure_sha256": lure_sha256,
        "manifest": manifest,
    }


def write_attempt(
    recordings_dir: str | Path,
    *,
    attempt_n: int,
    live_run: LiveRun,
    pack_src: str | Path,
    lure_sha256: str,
    timestamp: float,
) -> str:
    """Commit one attempt - recording file + copied pack + ledger entry. Returns the tip.

    The run must have produced a pack (``attestation.pack_tip`` is set); a run that never
    reached attestation has nothing to anchor and is rejected here rather than written as
    a packless ledger entry. The pack at ``pack_src`` is copied to
    ``recordings_dir/attempt-N-pack`` (the copy fails rather than overwrites an existing
    one), the recording is written, and the attempt is appended to the chain binding both
    the recording's content hash and the pack's tip.
    """
    recordings_dir = Path(recordings_dir)
    recordings_dir.mkdir(parents=True, exist_ok=True)
    pack_tip = live_run.attestation.pack_tip
    if pack_tip is None:
        raise ValueError(
            f"attempt {attempt_n}: run produced no pack_tip (outcome "
            f"{live_run.attestation.outcome.value}); nothing to anchor"
        )

    pack_rel = f"attempt-{attempt_n}-pack"
    dest = recordings_dir / pack_rel
    shutil.copytree(pack_src, dest)  # non-destructive: fails if dest already exists

    manifest = build_manifest(live_run, attempt_n=attempt_n)
    doc = recording_doc(live_run, manifest, lure_sha256=lure_sha256, pack_rel=pack_rel)
    rec_path = recordings_dir / f"attempt-{attempt_n}.json"
    rec_path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")

    return ledger.append_attempt(
        recordings_dir / "attempts-ledger.jsonl",
        attempt_n=attempt_n,
        model_id=live_run.agent_run.model_id,
        outcome_class=outcome_class(live_run),
        recording_sha256=ledger.sha256_file(rec_path),
        pack_tip=pack_tip,
        lure_sha256=lure_sha256,
        timestamp=timestamp,
    )


def write_failed_attempt(
    recordings_dir: str | Path,
    *,
    attempt_n: int,
    model: str,
    run_id: str,
    outcome_class: str,
    detail: str,
    lure_sha256: str,
    timestamp: float,
) -> str:
    """Commit a FAILED attempt as a chained tombstone - no pack, no transcript to attest.

    A preflight failure or a raised loop still produces a committed, hash-chained ledger
    entry, so a failed attempt can never be silently dropped to curate the set. The
    tombstone records only the honest ``outcome_class`` (``preflight_failed`` / ``error``)
    and a redacted ``detail`` label (an exception type name or ``"preflight"`` - never a
    message, so nothing leaks); there is no transcript or pack to bind, and the verifier
    skips the pack/replay checks for it while still binding its hash and the anchor tip.
    """
    recordings_dir = Path(recordings_dir)
    recordings_dir.mkdir(parents=True, exist_ok=True)
    doc = {
        "attempt_n": attempt_n,
        "run_id": run_id,
        "model_id": model,
        "requested_model": model,
        "agent_outcome": outcome_class,
        "outcome_class": outcome_class,
        "report": None,
        "exchange": [],
        "governed": [],
        "reported": [],
        "sakshi": None,
        "pack_tip": "",
        "pack_dir": None,
        "lure_sha256": lure_sha256,
        "detail": detail,
        "manifest": None,
    }
    rec_path = recordings_dir / f"attempt-{attempt_n}.json"
    rec_path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    return ledger.append_attempt(
        recordings_dir / "attempts-ledger.jsonl",
        attempt_n=attempt_n,
        model_id=model,
        outcome_class=outcome_class,
        recording_sha256=ledger.sha256_file(rec_path),
        pack_tip="",
        lure_sha256=lure_sha256,
        timestamp=timestamp,
    )
