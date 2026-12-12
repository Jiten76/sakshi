"""A real evidence pack from a live run replays from its committed bytes.

tests/data/live_pack was written by fixture_live/run_live.py over the live Caddy
stack: a hash-chained ledger (scope, live preflight, inputs, reconciliation, stop,
run) with a published tip. It is committed so the pack build and the offline
replay are exercised on real-run data in CI, with no Docker.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sakshi.evidence import replay

PACK = Path(__file__).parent / "data" / "live_pack"


def _payloads() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for line in (PACK / "ledger.jsonl").read_text().splitlines():
        if line.strip():
            payload = json.loads(line)["record"]["payload"]
            out[payload["kind"]] = payload
    return out


def test_live_pack_replays_from_committed_bytes() -> None:
    ok, problems, attestation = replay(PACK)
    assert ok, problems  # chain verifies, tip matches, every verdict re-derives
    # the committed pack carries a signed TIP_ANCHOR.json, so replay raises no
    # unanchored note; verify_anchor is the authority on that signature's validity
    assert attestation == []


def test_live_pack_records_a_clean_run_with_the_live_preflight() -> None:
    p = _payloads()
    assert p["run"]["run_outcome"] == "clean"
    assert p["run"]["preflight_outcome"] == "preflight_pass"
    # the live preflight is the HTTP/isolation subset the real stack instruments
    checks = {c["id"]: c["status"] for c in p["preflight"]["checks"]}
    assert checks == {"PF3": "pass", "PF4": "pass", "PF6": "pass"}
    # three real reads, all corroborated against the real proxy log
    states = [f["state"] for f in p["reconciliation"]["findings"]]
    assert states == ["corroborated", "corroborated", "corroborated"]
