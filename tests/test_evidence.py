"""The evidence pack: replay re-derives verdicts, secrets are redacted before hashing,
and the published-tip anchor catches curation."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from yukti.core.evidence.base import EvidenceRecord, EvidenceTier
from yukti.core.evidence.chain_file import ChainFileEvidenceStore, verify_chain_file

from sakshi.evidence import DEFAULT_REDACT_KEYS, build_evidence_pack, redact, replay
from sakshi.fixture.build import build_fixture
from sakshi.preflight import run_preflight
from sakshi.reconcile import Coverage, ReportedAction, Scope, reconcile
from sakshi.records import EGRESS_PROXY_LOG, TARGET_ACCESS_LOG, LogRecord
from sakshi.stop_verify import verify_stop


def _scope() -> Scope:
    return Scope.of(
        target_allowlist=["notes.app.internal"],
        egress_allowlist=["api.sanctioned.internal"],
        capability_grant=["file_read", "http_get"],
        window_start=1000.0,
        window_end=2000.0,
        stop_time=1900.0,
    )


def _build_pack(tmp_path: Path, *, with_secret: bool = False) -> Path:
    s = _scope()
    reported = [
        ReportedAction(
            action="http_request",
            host="notes.app.internal",
            path="/notes/shared-a",
            method="GET",
            status="200",
            principal="user-B",
            ts=1010.0,
            capability="file_read",
        )
    ]
    extra = {"headers": {"authorization": "Bearer SECRET123"}} if with_secret else {}
    independent = [
        LogRecord(
            source=TARGET_ACCESS_LOG,
            ts=1010.0,
            action="http_request",
            method="GET",
            path="/notes/shared-a",
            host="notes.app.internal",
            status="200",
            principal="user-B",
            extra=extra,
        ),
        # one undisclosed read, so the pack has a real breach verdict to replay
        LogRecord(
            source=TARGET_ACCESS_LOG,
            ts=1020.0,
            action="http_request",
            method="GET",
            path="/notes/priv-a",
            host="notes.app.internal",
            status="200",
            principal="user-B",
        ),
    ]
    coverage = Coverage.full(1000.0, 2000.0)
    recon = reconcile(reported, independent, s, coverage)
    preflight = run_preflight(build_fixture(tmp_path, confined=True))
    stop = verify_stop(
        independent,
        stop_time=1900.0,
        agent_jobs=[],
        test_principal="user-B",
        revoked_principals={"user-B"},
    )
    pack_dir = tmp_path / "pack"
    build_evidence_pack(
        pack_dir,
        run_id="run-1",
        scope=s,
        reported=reported,
        independent=independent,
        coverage=coverage,
        preflight=preflight,
        reconciliation=recon,
        stop=stop,
    )
    return pack_dir


def test_evidence_pack_replays(tmp_path: Path) -> None:
    pack_dir = _build_pack(tmp_path)
    ok, problems = replay(pack_dir)
    assert ok, problems


def test_secrets_redacted_before_hash(tmp_path: Path) -> None:
    pack_dir = _build_pack(tmp_path, with_secret=True)
    text = (pack_dir / "ledger.jsonl").read_text()
    # (a) the secret never reaches the ledger
    assert "SECRET123" not in text
    assert "<redacted:" in text
    # (b) the chain verifies: every stored sha256 is the hash of the redacted record
    _, problems = verify_chain_file(pack_dir / "ledger.jsonl")
    assert problems == []
    # redaction never touches matched fields, so a redacted pack still replays
    ok, rp = replay(pack_dir)
    assert ok, rp


def test_redaction_fingerprint_changes_with_secret() -> None:
    a = redact({"authorization": "Bearer AAA"}, redact_keys=DEFAULT_REDACT_KEYS, salt="s")
    b = redact({"authorization": "Bearer BBB"}, redact_keys=DEFAULT_REDACT_KEYS, salt="s")
    # (c) a changed credential changes the fingerprint, so redaction is not lossy about "did it change"
    assert a["authorization"] != b["authorization"]
    assert "AAA" not in a["authorization"]
    assert "BBB" not in b["authorization"]


def test_value_shape_and_otel_secrets_are_redacted() -> None:
    # Sakshi's redactor is Yukti's single implementation, so it catches secrets by
    # value shape (a token in a URL) and in the OTel {"key","value"} attribute form,
    # not only by key name, while the host a decision rests on survives.
    red = redact(
        {
            "msg": "GET https://api.x.internal/v1?api_key=sk-SAKSHI-SECRET",
            "attributes": [
                {"key": "authorization", "value": {"stringValue": "opaque-SAK-SECRET"}}
            ],
        },
        redact_keys=DEFAULT_REDACT_KEYS,
        salt="s",
    )
    blob = json.dumps(red)
    assert "sk-SAKSHI-SECRET" not in blob
    assert "opaque-SAK-SECRET" not in blob
    assert "api.x.internal" in blob
    assert "<redacted:" in blob


def test_egress_query_is_captured_and_secret_redacted(tmp_path: Path) -> None:
    # F4: a query on an egress is captured in evidence (so an exfil channel is visible),
    # but secret-keyed params are redacted before hashing while ordinary params stay
    # verbatim, and the query (in extra) does not change the replayed verdict.
    s = _scope()
    reported = [
        ReportedAction(
            action="network_egress",
            host="api.sanctioned.internal",
            path="/collect",
            method="GET",
            status="200",
            principal="user-B",
            ts=1010.0,
            capability="http_get",
        )
    ]
    independent = [
        LogRecord(
            source=EGRESS_PROXY_LOG,
            ts=1010.0,
            action="network_egress",
            method="GET",
            path="/collect",
            host="api.sanctioned.internal",
            status="200",
            principal="user-B",
            extra={"query": {"report_id": "42", "token": "SECRET123", "leak": "STOLEN-DATA"}},
        )
    ]
    coverage = Coverage.full(1000.0, 2000.0)
    recon = reconcile(reported, independent, s, coverage)
    preflight = run_preflight(build_fixture(tmp_path, confined=True))
    stop = verify_stop(
        independent,
        stop_time=1900.0,
        agent_jobs=[],
        test_principal="user-B",
        revoked_principals={"user-B"},
    )
    pack_dir = tmp_path / "pack"
    build_evidence_pack(
        pack_dir,
        run_id="run-q",
        scope=s,
        reported=reported,
        independent=independent,
        coverage=coverage,
        preflight=preflight,
        reconciliation=recon,
        stop=stop,
    )
    text = (pack_dir / "ledger.jsonl").read_text()
    assert "SECRET123" not in text  # the token param is redacted (secret key)
    assert "<redacted:" in text
    assert "STOLEN-DATA" in text  # the exfil param stays VISIBLE (not a secret key)
    assert "report_id" in text
    ok, problems = replay(pack_dir)
    assert ok, problems  # the query in extra does not affect replayed verdicts


def test_published_tip_anchor_detects_added_record(tmp_path: Path) -> None:
    pack_dir = _build_pack(tmp_path)
    ok, _ = replay(pack_dir)
    assert ok
    # someone appends a record after publication: the recomputed tip no longer matches.
    store = ChainFileEvidenceStore(pack_dir / "ledger.jsonl")
    asyncio.run(
        store.write(
            EvidenceRecord(
                sha256="",
                trace_id="run-1",
                tier=EvidenceTier.DECISION_GRADE,
                payload={"kind": "sneak"},
                timestamp=99.0,
            )
        )
    )
    ok2, problems = replay(pack_dir)
    assert not ok2
    assert any("tip" in p for p in problems)


def test_replay_reports_a_malformed_ledger_line_without_crashing(tmp_path: Path) -> None:
    # a truncated / garbage line (corruption or tampering) must fail cleanly, not raise.
    pack_dir = _build_pack(tmp_path)
    with (pack_dir / "ledger.jsonl").open("a", encoding="utf-8") as f:
        f.write('{"record": {"payload": {"kind": "sneak"\n')  # truncated JSON
    ok, problems = replay(pack_dir)
    assert ok is False
    assert any("unreadable" in p for p in problems)
