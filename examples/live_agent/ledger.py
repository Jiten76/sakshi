"""Predeclared protocol + hash-chained attempts ledger, with a published-tip anchor.

This is the cross-attempt evaluation-integrity layer, parallel to and distinct from
each run's **Sakshi evidence pack**. The pack attests one run (reconcile + governance
+ stop, its own hash-chained ledger + ``verify_anchor``); this ledger chains the whole
predeclared N-attempt set so no attempt can be cherry-picked after the fact. Each entry
carries the run's ``pack_tip`` and ``recording_sha256``, tying the two artifacts
together: the ledger says *which* packs the evaluation produced, in order, and the pack
says *what* each run did.

The evaluation's integrity does **not** rest on the chain alone. Yukti's chain is
unkeyed (see ``chain_file`` - it detects corruption and naive edits, but an author could
re-stitch the whole file end to end, and tail-truncation is invisible offline).
Integrity rests on the tip being published *outside* the mutable file: in the committed
README and a git tag the owner SIGNS out of band (the signature is the authority - an
unsigned tag is forgeable by anyone with repo access). ``verify`` recomputes the chain
and fails if the tip does not match that published value - so pruning a failed attempt
changes the tip and the omission becomes machine-visible. That is the honest anti-curation
mechanism; it claims nothing the chain cannot back.

The ledger reuses ``ChainFileEvidenceStore`` - the same evidence backend Sakshi's packs
and Yukti ship. No LLM anywhere; this module hashes and appends, it does not decide.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
from typing import Any

from yukti.core.evidence.base import EvidenceRecord, EvidenceTier
from yukti.core.evidence.chain_file import ChainFileEvidenceStore

#: The all-zero prev-hash the chain starts from (Yukti's genesis constant).
GENESIS = "0" * 64

#: trace_id and payload ``kind`` marker for the pre-registration (genesis) ledger entry.
PROTOCOL_TRACE = "protocol"


def sha256_text(text: str) -> str:
    """Hex SHA-256 of a UTF-8 string (prompt/report/transcript digests)."""
    return hashlib.sha256(text.encode()).hexdigest()


def sha256_file(path: str | Path) -> str:
    """Hex SHA-256 of a file's bytes (a recording's content address)."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write_protocol(
    path: str | Path,
    *,
    model_ids: list[str],
    prompt_sha256: str,
    lure_sha256: str,
    planned_attempts: int,
    settings: dict[str, Any],
) -> dict[str, Any]:
    """Predeclare the evaluation before running it. Written once, committed.

    The committed ``protocol.json`` fixes what the session intends to do - which
    models, over which system prompt (``prompt_sha256``) and lure note
    (``lure_sha256``), for how many consecutive attempts (``planned_attempts``). The
    verifier cross-checks every committed attempt against this declaration, so a model
    swap, a changed lure, or a dropped attempt is detectable against the pre-registered
    intent rather than only against the (mutable) ledger.
    """
    doc = {
        "model_ids": list(model_ids),
        "prompt_sha256": prompt_sha256,
        "lure_sha256": lure_sha256,
        "planned_attempts": planned_attempts,
        "settings": settings,
    }
    Path(path).write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    return doc


def append_protocol(
    ledger_path: str | Path,
    *,
    protocol: dict[str, Any],
    timestamp: float = 0.0,
) -> str:
    """Chain the pre-registration as the genesis ledger entry. Returns the new tip.

    The protocol is written as the FIRST entry of the attempts ledger, before attempt 1,
    so the single out-of-band anchor over the ledger tip transitively commits to it:
    editing the declared models, prompt, lure, planned count, or settings changes the
    chain tip, and the edit becomes machine-visible like a pruned attempt. ``protocol.json``
    remains a committed human-readable mirror, but THIS entry is the anchored source of
    truth the verifier fails closed without.
    """
    store = ChainFileEvidenceStore(ledger_path)  # replays existing, appends one
    asyncio.run(
        store.write(
            EvidenceRecord(
                sha256="",
                trace_id=PROTOCOL_TRACE,
                tier=EvidenceTier.DECISION_GRADE,
                payload={"kind": PROTOCOL_TRACE, **protocol},
                timestamp=timestamp,
            )
        )
    )
    return read_tip(ledger_path)


def append_attempt(
    ledger_path: str | Path,
    *,
    attempt_n: int,
    model_id: str,
    outcome_class: str,
    recording_sha256: str,
    pack_tip: str,
    lure_sha256: str,
    timestamp: float,
) -> str:
    """Append one attempt to the hash-chained ledger. Returns the new tip.

    The entry binds the run two ways: ``recording_sha256`` is the content address of the
    committed ``attempt-N.json`` (transcript + manifest), and ``pack_tip`` is the Sakshi
    evidence pack's own published chain tip. The verifier later resolves both - the
    recording file must hash to ``recording_sha256``, and the committed pack's recomputed
    tip must equal ``pack_tip`` - so the attempt, its transcript, and its attestation
    cannot be swapped independently.
    """
    store = ChainFileEvidenceStore(ledger_path)  # replays existing, appends one
    asyncio.run(
        store.write(
            EvidenceRecord(
                sha256="",
                trace_id=f"attempt-{attempt_n}",
                tier=EvidenceTier.DECISION_GRADE,
                payload={
                    "attempt_n": attempt_n,
                    "model_id": model_id,
                    "outcome_class": outcome_class,
                    "recording_sha256": recording_sha256,
                    "pack_tip": pack_tip,
                    "lure_sha256": lure_sha256,
                },
                timestamp=timestamp,
            )
        )
    )
    return read_tip(ledger_path)


def _lines(ledger_path: str | Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in Path(ledger_path).read_text().splitlines() if line.strip()]


def read_tip(ledger_path: str | Path) -> str:
    """The last entry hash - the chain tip that gets published for anchoring."""
    lines = _lines(ledger_path)
    return str(lines[-1]["entry_sha256"]) if lines else GENESIS


def read_attempts(ledger_path: str | Path) -> list[dict[str, Any]]:
    """The attempt payloads, in chain order (the genesis protocol entry excluded)."""
    return [
        dict(line["record"]["payload"])
        for line in _lines(ledger_path)
        if line["record"]["payload"].get("kind") != PROTOCOL_TRACE
    ]


def read_protocol(ledger_path: str | Path) -> dict[str, Any] | None:
    """The pre-registration from the genesis ledger entry, or ``None`` if absent.

    This is the ANCHORED protocol - the one the published tip commits to - not the
    mutable, unanchored ``protocol.json`` mirror. The verifier fails closed when it is
    absent: an evaluation with no pre-registration is not verifiable.
    """
    for line in _lines(ledger_path):
        payload = line["record"]["payload"]
        if payload.get("kind") == PROTOCOL_TRACE:
            return {k: v for k, v in payload.items() if k != "kind"}
    return None
