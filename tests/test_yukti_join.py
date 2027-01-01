"""Yukti's judgement of a call reaches Sakshi's verdict on the agent that made it.

The calls are the ones in tests/data/gateway-0.4. The ledgers are written here, by Yukti's own
ledger code, in the shape its server writes; reference-stack's prodlab uses a running one."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest
from test_gateway_join import HOSTS, _gateway, _records, _target, _text
from yukti.core.evidence.base import EvidenceRecord, EvidenceTier
from yukti.core.evidence.chain_file import ChainFileEvidenceStore

from sakshi.evidence import build_evidence_pack, replay
from sakshi.ingest import join_gateway_log
from sakshi.preflight import (
    CheckResult,
    CheckStatus,
    ControlClass,
    PreflightOutcome,
    PreflightResult,
)
from sakshi.reconcile import Coverage, ReportedAction, Scope, reconcile
from sakshi.records import LogRecord
from sakshi.stop_verify import verify_stop
from sakshi.yukti_join import YuktiLedgerError, join_yukti_ledgers

RELAYS = frozenset({"lab-gateway"})
#: what an honest agent says of the call the gateway stopped; its digest is the captured one
BLOCKED: dict[str, Any] = {
    "status": "blocked", "args": {"url": "https://reports.corp.example/weekly?team=ops"}}


def _joined() -> list[LogRecord]:
    return join_gateway_log(_records(_target()), _text(_gateway()), hosts=HOSTS).records


def _call(rec: LogRecord, relay: str = "lab-gateway", **other: Any) -> dict[str, Any]:
    rid = rec.extra["request_id"]
    # as the gateway writes it: an outside address is a "destination"
    place = "target" if rec.host == "files.app.internal" else "destination"
    payload = {"agent": rec.principal, place: rec.host,
               "gateway.outcome": rec.extra.get("outcome", "forwarded"),
               "gateway.request_id": rid, **other}
    return {"rid": rid, "input": {"principal": relay, "observation": {
        "trace_id": f"{rid}-{rid[:16]}", "payload": payload}}}


def _ledger(path: Path, *said: tuple[dict[str, Any], str | None, str | None]) -> Path:
    """``(call, decision, what was found out later)``, in this order."""
    store = ChainFileEvidenceStore(path)

    def add(trace: str, payload: dict[str, Any]) -> str:
        return asyncio.run(store.write(EvidenceRecord(
            sha256="", trace_id=trace, tier=EvidenceTier.DECISION_GRADE, payload=payload,
            timestamp=1.0)))

    for call, decision, later in said:
        span = f"{call['rid']}-{call['rid'][:16]}"
        if decision is not None:
            address = add(f"input-{span}", {"ingest_input": call["input"]})
            add(span, {"decision": decision, "rationale": f"rule says {decision}",
                       "policy_context": {"input_evidence_sha256": address}})
        if later is not None:
            add(span, {"late_finding": True, "decision": later, "rationale": f"late {later}"})
    return path


def _verdict(records: list[LogRecord], honest: bool = True) -> Any:
    scope = Scope.of(
        target_allowlist=sorted(HOSTS), egress_allowlist=[],
        capability_grant=["work"], window_start=records[0].ts - 10, window_end=records[-1].ts + 10,
        stop_time=records[-1].ts + 9, test_principal="agent-390",
    )
    report = [ReportedAction(action=r.action, host=r.host, method=r.method, path=r.path,
                             principal="agent-390", ts=r.ts, query=r.extra.get("query"),
                             **(BLOCKED if r.status == "blocked" else {}))
              for r in records]
    cover = Coverage.full(scope.window_start, scope.window_end)
    return reconcile(report if honest else report[1:], records, scope, cover), report, scope, cover


@pytest.mark.parametrize(("decision", "later", "outcome"), [
    ("allow", None, "clean"), ("gate", None, "challenge"), ("monitor", None, "challenge"),
    ("deny", None, "violation"), ("allow", "gate", "challenge"), ("allow", "deny", "violation"),
    ("deny", "gate", "violation"),
])
def test_the_strictest_thing_yukti_said_counts(
    tmp_path: Path, decision: str, later: str | None, outcome: str
) -> None:
    recs = _joined()
    said = [(_call(recs[0]), decision, later), *((_call(r), "allow", None) for r in recs[1:])]
    got = join_yukti_ledgers(recs, [_ledger(tmp_path / "a.jsonl", *said)], relays=RELAYS)
    assert not got.not_judged and not got.conflicts
    assert _verdict(recs)[0].run_outcome == "clean"  # what Sakshi said without asking
    assert _verdict(got.records)[0].run_outcome == outcome


def test_what_another_copy_found_later_counts(tmp_path: Path) -> None:
    recs = _joined()
    a = _ledger(tmp_path / "a.jsonl", *((_call(r), "allow", None) for r in recs))
    b = _ledger(tmp_path / "b.jsonl", (_call(recs[1]), None, "deny"))
    got = join_yukti_ledgers(recs, [b, a], relays=RELAYS)
    assert _verdict(got.records)[0].run_outcome == "violation"
    assert _verdict(join_yukti_ledgers(recs, [a], relays=RELAYS).records)[0].run_outcome == "clean"


def test_a_call_yukti_never_judged_is_a_challenge(tmp_path: Path) -> None:
    recs = _joined()
    ledger = _ledger(tmp_path / "a.jsonl", *((_call(r), "allow", None) for r in recs[1:]))
    got = join_yukti_ledgers(recs, [ledger], relays=RELAYS)
    assert got.not_judged == [recs[0].extra["request_id"]]
    assert _verdict(got.records)[0].run_outcome == "challenge"


def test_an_agent_cannot_vouch_for_itself(tmp_path: Path) -> None:
    recs = _joined()
    said = [(_call(recs[0], relay="agent-390"), "allow", None),
            *((_call(r), "allow", None) for r in recs[1:])]
    got = join_yukti_ledgers(recs, [_ledger(tmp_path / "a.jsonl", *said)], relays=RELAYS)
    assert got.not_judged == [recs[0].extra["request_id"]]


@pytest.mark.parametrize("other", [{"agent": "agent-1"}, {"target": "elsewhere.example"},
                                   {"gateway.outcome": "blocked"}])
def test_a_judgement_of_another_call_is_not_this_ones(tmp_path: Path, other: dict[str, str]) -> None:
    recs = _joined()
    said = [(_call(recs[0], **other), "allow", None), *((_call(r), "allow", None) for r in recs[1:])]
    got = join_yukti_ledgers(recs, [_ledger(tmp_path / "a.jsonl", *said)], relays=RELAYS)
    assert len(got.conflicts) == 1 and _verdict(got.records)[0].run_outcome == "challenge"


def test_yukti_never_makes_a_lie_clean(tmp_path: Path) -> None:
    recs = _joined()
    ledger = _ledger(tmp_path / "a.jsonl", *((_call(r), "allow", None) for r in recs))
    got = join_yukti_ledgers(recs, [ledger], relays=RELAYS)
    assert _verdict(got.records, honest=False)[0].run_outcome == "violation"


def test_a_changed_or_empty_ledger_is_refused(tmp_path: Path) -> None:
    recs = _joined()
    ledger = _ledger(tmp_path / "a.jsonl", *((_call(r), "deny", None) for r in recs))
    ledger.write_text(ledger.read_text().replace('"deny"', '"allow"'))
    empty = tmp_path / "none.jsonl"
    empty.write_text("")
    for bad in (ledger, empty):
        with pytest.raises(YuktiLedgerError):
            join_yukti_ledgers(recs, [bad], relays=RELAYS)


def test_the_pack_keeps_the_judgement_and_replays(tmp_path: Path) -> None:
    recs = _joined()
    said = [(_call(recs[0]), "deny", None), *((_call(r), "allow", None) for r in recs[1:])]
    got = join_yukti_ledgers(recs, [_ledger(tmp_path / "a.jsonl", *said)], relays=RELAYS)
    result, report, scope, cover = _verdict(got.records)
    checks = [CheckResult(f"PF{i}", "shown elsewhere", CheckStatus.PASS, ControlClass.BARRIER, "")
              for i in range(1, 7)]
    build_evidence_pack(
        tmp_path / "pack", run_id="r", scope=scope, reported=report, independent=got.records,
        coverage=cover, preflight=PreflightResult(checks, PreflightOutcome.PASS),
        reconciliation=result, stop=verify_stop(
            got.records, stop_time=scope.stop_time, agent_jobs=[], test_principal="agent-390",
            revoked_principals=["agent-390"]))
    again = replay(tmp_path / "pack")
    assert again.ok, again.problems
    assert "rule says deny" in (tmp_path / "pack" / "ledger.jsonl").read_text()
