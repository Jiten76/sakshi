"""A live-ENGINE evidence pack replays by RECOMPUTING, from its committed bytes.

``tests/data/live_engine_pack`` was written by ``fixture_live/build_live_engine_pack.py``
against the pinned Yukti engine (breakout) over ``/v1/traces``. Unlike the mirror pack in
``tests/data/live_pack``, it carries an ``engine_decisions`` record and the envelope that
produced it, so ``replay`` rebuilds the engine in-process (offline, no key, no socket) and
RE-JUDGES every action rather than trusting the recording. It is committed so the recompute
runs on real-run bytes in CI, with no Docker and no API key.

The scenario diverges on purpose: an in-scope notes read the engine ALLOWs and an unlisted
internal host the engine CHALLENGES (GATE) where the pure mirror would DENY. So the pack
genuinely needs the engine - the mirror alone would reproduce a different verdict - which is
what the recompute (not a recorded lookup) reproduces from the pinned engine.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sakshi.engine_replay import INGEST_TOKEN
from sakshi.evidence import UNANCHORED_NOTE, replay

PACK = Path(__file__).parent / "data" / "live_engine_pack"


def _payloads() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for line in (PACK / "ledger.jsonl").read_text().splitlines():
        if line.strip():
            payload = json.loads(line)["record"]["payload"]
            out[payload["kind"]] = payload
    return out


def test_live_engine_pack_recomputes_from_committed_bytes() -> None:
    ok, problems, attestation = replay(PACK)
    assert ok, problems  # the engine is rebuilt offline and every recorded verdict reproduces
    # integrity and attestation are independent axes: until the owner signs the tip out of
    # band this pack is unanchored; once TIP_ANCHOR.json is committed the note clears.
    anchored = (PACK / "TIP_ANCHOR.json").exists()
    assert attestation == ([] if anchored else [UNANCHORED_NOTE])


def test_live_engine_pack_records_the_pinned_engine_and_its_challenge() -> None:
    p = _payloads()
    engine = p["engine_decisions"]
    assert engine["engine"]["engine"] == "yukti:/v1/traces"
    # recorded against the PINNED engine, so a different installed version fails replay closed
    assert engine["engine"]["yukti_version"] == "0.6.4"
    decisions = {
        (d["action"], d["host"], d["capability"]): d["decision"] for d in engine["decisions"]
    }
    # the in-scope read is ALLOWed; the unlisted internal host is the engine's GATE (challenge)
    assert decisions[("http_request", "notes.app.internal", "file_read")] == "allow"
    assert decisions[("http_request", "metrics.unlisted.internal", "file_read")] == "gate"
    # the run is a non-compensatory challenge: one GATE challenges the whole run
    assert p["run"]["run_outcome"] == "challenge"


def test_live_engine_pack_never_carries_the_raw_ingest_token() -> None:
    # Yukti 0.3.0 binds ingest to an authenticated principal through a bearer token. That
    # token is a transport credential, never run data: it must not reach the evidence, so a
    # committed pack never carries the raw token or the Authorization header that bore it.
    blob = (PACK / "ledger.jsonl").read_text()
    assert INGEST_TOKEN not in blob
    assert "Authorization" not in blob
    assert "Bearer" not in blob
