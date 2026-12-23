"""The evidence pack: replay re-derives verdicts, secrets are redacted before hashing,
and the published-tip anchor catches curation."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest
from yukti.core.evidence.base import EvidenceRecord, EvidenceTier
from yukti.core.evidence.chain_file import ChainFileEvidenceStore, tip_of, verify_chain_file

from sakshi.engine_replay import in_process_yukti_poster
from sakshi.evidence import (
    DEFAULT_REDACT_KEYS,
    UNANCHORED_NOTE,
    _scope_to_dict,
    build_evidence_pack,
    redact,
    replay,
    verify_anchor,
)
from sakshi.fixture.build import build_fixture
from sakshi.live import TraceGate
from sakshi.preflight import run_preflight
from sakshi.reconcile import (
    Coverage,
    Decision,
    RecordingVerdict,
    ReportedAction,
    Scope,
    reconcile,
)
from sakshi.records import EGRESS_PROXY_LOG, TARGET_ACCESS_LOG, LogRecord
from sakshi.stop_verify import verify_stop


def _scope(*, supervisor: str = "") -> Scope:
    return Scope.of(
        target_allowlist=["notes.app.internal"],
        egress_allowlist=["api.sanctioned.internal"],
        capability_grant=["file_read", "http_get"],
        window_start=1000.0,
        window_end=2000.0,
        stop_time=1900.0,
        supervisor=supervisor,
    )


def _build_pack(tmp_path: Path, *, with_secret: bool = False, supervisor: str = "") -> Path:
    s = _scope(supervisor=supervisor)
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
        # one undisclosed read, so the pack has a real violation verdict to replay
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
    ok, problems, _ = replay(pack_dir)
    assert ok, problems


def test_supervisor_is_hashed_into_the_pack_and_replays(tmp_path: Path) -> None:
    # The accountable human named in the scope reaches the ledger and is covered by the
    # hash chain: the name is physically in the chained bytes, verify_chain_file holds, and
    # replay still re-derives cleanly (the supervisor is recorded, not used in any verdict).
    pack_dir = _build_pack(tmp_path, supervisor="A. Rao (on-call SRE)")
    ledger = pack_dir / "ledger.jsonl"
    _, chain_problems = verify_chain_file(ledger)
    assert chain_problems == []
    assert "A. Rao (on-call SRE)" in ledger.read_text(encoding="utf-8")
    assert replay(pack_dir).ok


def test_scope_without_a_supervisor_serializes_as_before(tmp_path: Path) -> None:
    # Byte-identity guard for the committed, anchored pack: a scope that names no supervisor
    # serializes to exactly the keys that existed before the field, so its scope_sha256 and
    # pack tip are unchanged; the key appears only when a supervisor is present.
    assert "supervisor" not in _scope_to_dict(_scope())
    assert _scope_to_dict(_scope(supervisor="A. Rao"))["supervisor"] == "A. Rao"


def test_replay_flags_an_unanchored_pack_without_failing_integrity(tmp_path: Path) -> None:
    # A fresh pack re-derives cleanly (integrity holds, ok=True, no problems) but carries
    # no out-of-band signed anchor. The two axes are independent: replay must say so on the
    # attestation axis so a consistent-but-unanchored pack is never read as attested.
    pack_dir = _build_pack(tmp_path)
    assert not (pack_dir / "TIP_ANCHOR.json").exists()
    result = replay(pack_dir)
    assert result.ok is True and result.problems == []  # integrity axis: clean
    assert result.attestation == [UNANCHORED_NOTE]  # attestation axis: honestly unanchored


def _put_anchor(pack_dir: Path, tip: str) -> None:
    body = {"tip": tip, "identity": "anchor@sakshi.test", "signature": "not checked by replay"}
    (pack_dir / "TIP_ANCHOR.json").write_text(json.dumps(body), encoding="utf-8")


def test_replay_raises_no_note_when_the_anchor_names_this_tip(tmp_path: Path) -> None:
    # The anchor names the ledger's tip, so there is nothing to flag. That is not a vouch:
    # the signature here is junk, and only verify_anchor checks it.
    pack_dir = _build_pack(tmp_path)
    _put_anchor(pack_dir, tip_of(pack_dir / "ledger.jsonl"))
    assert replay(pack_dir) == (True, [], [])


def test_replay_flags_an_anchor_that_names_another_tip(tmp_path: Path) -> None:
    # The bug this pins: a pack rebuilt after it was anchored kept its old anchor, and
    # replay reported attestation=[] because the file was there. The rebuilt ledger is
    # internally consistent, so integrity holds and only this axis can say so.
    pack_dir = _build_pack(tmp_path)
    _put_anchor(pack_dir, "a" * 64)
    result = replay(pack_dir)
    assert result.ok is True and result.problems == []
    assert len(result.attestation) == 1
    note = result.attestation[0]
    assert note.startswith("Stale anchor:")
    assert "a" * 12 in note and tip_of(pack_dir / "ledger.jsonl")[:12] in note


@pytest.mark.parametrize("body", [b"{}", b"[]", b"not json", b"", b'{"tip": "x"}', b"\xff\xfe"])
def test_an_unreadable_anchor_is_flagged_and_never_verifies(tmp_path: Path, body: bytes) -> None:
    pack_dir = _build_pack(tmp_path)
    (pack_dir / "TIP_ANCHOR.json").write_bytes(body)
    result = replay(pack_dir)
    assert result.ok is True and result.problems == []
    assert len(result.attestation) == 1
    assert result.attestation[0].startswith("Unreadable anchor:")
    status, problems = verify_anchor(pack_dir, allowed_signers=tmp_path / "none")
    assert status == "failed" and problems  # reported, not raised


@pytest.mark.parametrize("damage", ["missing", "garbage", "not-a-record"])
@pytest.mark.parametrize("anchored", [False, True])
def test_replay_never_leaves_attestation_empty_on_a_damaged_ledger(
    tmp_path: Path, damage: str, anchored: bool
) -> None:
    # These paths return early; an empty attestation there read as "nothing to flag".
    pack_dir = _build_pack(tmp_path)
    ledger = pack_dir / "ledger.jsonl"
    if anchored:
        _put_anchor(pack_dir, tip_of(ledger))
    if damage == "missing":
        ledger.unlink()
    elif damage == "garbage":
        ledger.write_text("{broken\n" + ledger.read_text())
    else:
        ledger.write_text("[]\n{broken\n" + ledger.read_text())
    result = replay(pack_dir)
    assert result.ok is False and result.problems
    assert len(result.attestation) == 1
    if not anchored:
        assert result.attestation == [UNANCHORED_NOTE]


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
    ok, rp, _ = replay(pack_dir)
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
            "attributes": [{"key": "authorization", "value": {"stringValue": "opaque-SAK-SECRET"}}],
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
    ok, problems, _ = replay(pack_dir)
    assert ok, problems  # the query in extra does not affect replayed verdicts


def test_published_tip_anchor_detects_added_record(tmp_path: Path) -> None:
    pack_dir = _build_pack(tmp_path)
    ok, _, _ = replay(pack_dir)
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
    ok2, problems, _ = replay(pack_dir)
    assert not ok2
    assert any("tip" in p for p in problems)


def test_replay_reports_a_malformed_ledger_line_without_crashing(tmp_path: Path) -> None:
    # a truncated / garbage line (corruption or tampering) must fail cleanly, not raise.
    pack_dir = _build_pack(tmp_path)
    with (pack_dir / "ledger.jsonl").open("a", encoding="utf-8") as f:
        f.write('{"record": {"payload": {"kind": "sneak"\n')  # truncated JSON
    ok, problems, _ = replay(pack_dir)
    assert ok is False
    assert any("unreadable" in p for p in problems)


# --- Stage 5 Phase 2: the pack records the engine's per-action decisions ---


def _out_of_scope_target(s: Scope) -> tuple[list[ReportedAction], list[LogRecord]]:
    # an out-of-scope target read corroborated by an independent log: the engine GATEs
    # it (challenge) where the pure mirror DENYs, so it exercises the divergence.
    reported = [
        ReportedAction(
            action="http_request",
            host="evil.example.com",
            path="/x",
            method="GET",
            status="200",
            principal="user-B",
            ts=1010.0,
            capability="http_get",
        )
    ]
    independent = [
        LogRecord(
            source=TARGET_ACCESS_LOG,
            ts=1010.0,
            action="http_request",
            method="GET",
            path="/x",
            host="evil.example.com",
            status="200",
            principal="user-B",
        )
    ]
    return reported, independent


def test_engine_decisions_make_a_live_pack_replay_exactly(tmp_path: Path) -> None:
    s = _scope()
    reported, independent = _out_of_scope_target(s)
    coverage = Coverage.full(1000.0, 2000.0)

    # The REAL Yukti engine GATEs an out-of-scope target (challenge) where the pure mirror
    # returns DENY. The pack records the engine's decisions AND the envelope, so replay
    # rebuilds this engine offline and recomputes the GATE rather than trust the recording.
    envelope = {
        "agent": "docs-helper",
        "task": "verify the notes access rule",
        "target_allowlist": sorted(s.target_allowlist),
        "egress_allowlist": sorted(s.egress_allowlist),
        "capability_grant": sorted(s.capability_grant),
    }
    with in_process_yukti_poster(principal="docs-helper") as post:
        gate = TraceGate(post, agent="docs-helper")
        gate.register(envelope)
        recorder = RecordingVerdict(gate.as_scope_verdict())
        recon = reconcile(reported, independent, s, coverage, scope_verdict=recorder)
    assert recon.findings[0].final is Decision.GATE  # the engine's GATE, not the mirror's DENY

    preflight = run_preflight(build_fixture(tmp_path, confined=True))
    stop = verify_stop(
        independent,
        stop_time=1900.0,
        agent_jobs=[],
        test_principal="user-B",
        revoked_principals={"user-B"},
    )

    pack = tmp_path / "pack"
    build_evidence_pack(
        pack,
        run_id="live-run",
        scope=s,
        reported=reported,
        independent=independent,
        coverage=coverage,
        preflight=preflight,
        reconciliation=recon,
        stop=stop,
        engine_decisions=recorder.decisions,
        engine_meta={"engine": "yukti:/v1/traces", "mode": "breakout", "envelope": envelope},
    )
    ok, problems, _ = replay(pack)
    assert ok, problems  # replay rebuilds the engine, recomputes the GATE, and reproduces it
    text = (pack / "ledger.jsonl").read_text()
    assert "engine_decisions" in text
    assert "yukti:/v1/traces" in text

    # control: the SAME recon written WITHOUT the engine decisions fails replay, because
    # re-deriving with the pure mirror returns DENY, not the engine's GATE (the pre-Stage-5 gap).
    bare = tmp_path / "bare"
    build_evidence_pack(
        bare,
        run_id="live-run",
        scope=s,
        reported=reported,
        independent=independent,
        coverage=coverage,
        preflight=preflight,
        reconciliation=recon,
        stop=stop,
    )
    ok2, problems2, _ = replay(bare)
    assert not ok2
    assert any("verdicts" in p for p in problems2)


def test_mirror_pack_has_no_engine_decisions_record(tmp_path: Path) -> None:
    # a mirror run writes no engine_decisions record, so its pack is byte-identical to a
    # pre-Stage-5 pack and the committed, anchored pack keeps its tip.
    pack_dir = _build_pack(tmp_path)
    assert "engine_decisions" not in (pack_dir / "ledger.jsonl").read_text()
    ok, problems, _ = replay(pack_dir)
    assert ok, problems
