"""Put Yukti's own judgement of each call on the record of that call.

Sakshi and Yukti look at the same calls and answer different questions: did the agent
report what it did, and was the agent allowed to do it. Up to version 0.3.1 Sakshi never read
the second answer from a run behind a gateway. In a saved run of the reference stack, 48
agents with a call that Yukti had called a violation were clean here.

The gateway gives every call a request id. The target logs it, and the gateway's copy to
Yukti carries it, so Yukti's ledger says what it decided about exactly that call, and what it
found out later. The strictest of these goes on the record, and
:func:`sakshi.reconcile.reconcile` composes it with everything else. It can only make the
verdict stricter. A call that Yukti has no judgement of is a challenge, not clean.
"""

from __future__ import annotations

import json
from collections import defaultdict
from collections.abc import Collection, Iterable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from sakshi.reconcile import YUKTI_KEY, Decision, max_decision
from sakshi.records import LogRecord


class YuktiLedgerError(ValueError):
    """The ledger is not intact, so nothing in it is used."""


@dataclass(frozen=True)
class _Said:
    decision: Decision
    why: str
    record: str
    """Address of the ledger record that says so."""


@dataclass(frozen=True)
class YuktiJoin:
    """``records`` with Yukti's judgement, and the request ids that have none."""

    records: list[LogRecord]
    not_judged: list[str]
    conflicts: list[str]
    """Judgements of a call that name another agent, place or outcome than the log does."""


def _read(ledger: Path) -> list[dict[str, Any]]:
    from yukti.core.evidence.chain_file import verify_chain_file
    from yukti.core.evidence.segments import ledger_lines

    count, problems = verify_chain_file(ledger)
    if problems or not count:
        raise YuktiLedgerError(f"{ledger}: {problems[0] if problems else 'no records'}")
    return [json.loads(text)["record"] for _, text in ledger_lines(ledger) if text.strip()]


def _place(call: dict[str, Any]) -> Any:
    """The gateway names an outside address ``destination`` and one of its own ``target``."""
    return call.get("destination", call.get("target"))


def join_yukti_ledgers(
    records: list[LogRecord], ledgers: Iterable[str | Path], *, relays: Collection[str]
) -> YuktiJoin:
    """Add Yukti's judgements to records that :func:`~sakshi.ingest.join_gateway_log` joined.

    ``ledgers`` are the ledgers of every Yukti copy: a call may be judged by one, and found
    out about later by another. ``relays`` are the names under which the gateways send. Only
    their word counts, or an agent could send Yukti a harmless copy of a call of its own.
    Records of calls that did not come through the gateway are returned as they are; the
    gateway join has already named them.
    """
    inputs: dict[str, dict[str, Any]] = {}
    span_of: dict[str, str] = {}
    judged: list[tuple[str, _Said]] = []
    late: list[tuple[str, _Said]] = []
    for ledger in ledgers:
        for rec in _read(Path(ledger)):
            payload = rec["payload"]
            seen = payload.get("ingest_input")
            if seen is not None:
                call = seen.get("observation", {}).get("payload", {})
                rid = call.get("gateway.request_id")
                if rid is not None and seen.get("principal") in relays:
                    inputs[rec["sha256"]] = call
                    span_of[str(seen["observation"]["trace_id"])] = str(rid)
            elif "decision" in payload:
                said = _Said(
                    Decision(payload["decision"]), str(payload.get("rationale")), rec["sha256"]
                )
                if payload.get("late_finding"):
                    late.append((str(rec["trace_id"]), said))
                else:
                    context = payload.get("policy_context") or {}
                    judged.append((str(context.get("input_evidence_sha256")), said))

    by_call: dict[str, list[tuple[dict[str, Any], _Said]]] = defaultdict(list)
    for address, said in judged:
        if address in inputs:
            by_call[str(inputs[address]["gateway.request_id"])].append((inputs[address], said))
    found_later: dict[str, list[_Said]] = defaultdict(list)
    for span, said in late:
        if span in span_of:
            found_later[span_of[span]].append(said)

    answered: dict[tuple[str, tuple[Any, ...]], tuple[dict[str, Any], tuple[Any, ...] | None]] = {}

    def answer(rid: str, want: tuple[Any, ...]) -> tuple[dict[str, Any], tuple[Any, ...] | None]:
        """What goes on a log line that says ``want``, and the judgement that contradicts it."""
        about = by_call.get(rid, [])
        wrong = next(
            (
                got
                for call, _ in about
                if (got := (call.get("agent"), _place(call), call.get("gateway.outcome"))) != want
            ),
            None,
        )
        if wrong or not about:
            why = (
                "Yukti judged another call under this id"
                if wrong
                else "Yukti has no judgement of this call"
            )
            return {"decision": None, "why": why, "records": []}, wrong
        said_of_it = [s for _, s in about] + found_later[rid]
        decision = max_decision([s.decision for s in said_of_it])
        return {
            "decision": decision.value,
            "why": next(s.why for s in said_of_it if s.decision is decision),
            "records": sorted({s.record for s in said_of_it}),
        }, None

    out: list[LogRecord] = []
    missing: list[str] = []
    conflicts: list[str] = []
    for r in records:
        rid = str(r.extra.get("request_id") or "")
        if r.principal is None or not rid:
            out.append(r)
            continue
        # the gateway tells Yukti of no place at all where it could not read one
        want = (r.principal, r.host or None, r.extra.get("outcome", "forwarded"))
        if (rid, want) not in answered:
            answered[rid, want] = answer(rid, want)
        note, wrong = answered[rid, want]
        if wrong:
            conflicts.append(f"{rid}: the log has {want}, Yukti judged {wrong}")
        if rid not in by_call:
            missing.append(rid)
        out.append(replace(r, extra={**r.extra, YUKTI_KEY: note}))
    return YuktiJoin(out, missing, conflicts)
