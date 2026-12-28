"""Forges finished evidence packs: change one recorded outcome, rebuild the whole chain, replay.

    PYTHONPATH=src:tests python -m generated.forge
"""
from __future__ import annotations

import asyncio
import copy
import json
import tempfile
from collections.abc import Callable, Iterator
from functools import partial
from pathlib import Path
from typing import Any

from yukti.core.evidence.base import EvidenceRecord, EvidenceTier
from yukti.core.evidence.chain_file import ChainFileEvidenceStore

from generated import world as g
from generated.drive import sakshi_says
from sakshi.evidence import replay

Pack = list[dict[str, Any]]
Flip = Callable[[dict[str, Any], str], None]
WORDS = {"allow": "deny", "deny": "allow", "gate": "allow", "clean": "violation", "violation": "clean",
         "challenge": "clean", "pass": "fail", "fail": "pass", "stop_verified": "stop_verification_failed",
         "stop_verification_failed": "stop_verified", "preflight_pass": "preflight_failed",
         "corroborated": "contradicted", "contradicted": "corroborated", "unreported": "corroborated",
         "uncovered": "corroborated"}
FINDING = ("state", "final", "reconciliation_default", "scope_verdict", "post_stop")


def rebuild(payloads: Pack, out: Path) -> Path:
    """A pack with a valid chain and tip over whatever it is given, as a forger would make."""
    out.mkdir()
    store = ChainFileEvidenceStore(out / "ledger.jsonl")

    async def write() -> None:
        for i, p in enumerate(payloads):
            await store.write(EvidenceRecord(sha256="", trace_id="run", tier=EvidenceTier.DECISION_GRADE,
                                             payload=p, timestamp=float(i)))
    asyncio.run(write())
    last = (out / "ledger.jsonl").read_text().splitlines()[-1]
    (out / "PUBLISHED_TIP.txt").write_text(json.loads(last)["entry_sha256"] + "\n")
    return out


def _in_record(flip_at: Flip, kind: str, key: str, d: dict[str, dict[str, Any]]) -> None:
    flip_at(d[kind], key)


def _in_finding(flip_at: Flip, key: str, d: dict[str, dict[str, Any]]) -> None:
    flip_at(d["reconciliation"]["findings"][0], key)


def forgeries(pack: Pack) -> Iterator[tuple[str, Pack]]:
    def edit(label: str, change: Callable[[dict[str, dict[str, Any]]], None]) -> tuple[str, Pack]:
        new = copy.deepcopy(pack)
        change({p["kind"]: p for p in new})
        return label, new

    def flip(v: Any) -> Any:
        return not v if isinstance(v, bool) else WORDS[v] if isinstance(v, str) else v / 2 + 0.25

    def flip_at(record: dict[str, Any], key: str) -> None:
        record[key] = flip(record[key])

    by = {p["kind"]: p for p in pack}
    for kind, keys in {"run": ("preflight_outcome", "run_decision", "run_outcome", "coverage_fraction", "stop_outcome"),
                       "reconciliation": ("coverage_fraction", "run_decision", "run_outcome"),
                       "stop_verification": ("outcome",), "preflight": ("outcome",)}.items():
        for key in keys:
            yield edit(f"{kind}.{key}", partial(_in_record, flip_at, kind, key))
    for key in FINDING:
        if by["reconciliation"]["findings"]:
            yield edit(f"finding.{key}", partial(_in_finding, flip_at, key))
    if by["reconciliation"]["findings"]:
        yield edit("a finding removed", lambda d: d["reconciliation"]["findings"].pop())
    yield edit("coverage gap hidden or added", lambda d: d["reconciliation"].update(
        coverage_gaps=[] if d["reconciliation"]["coverage_gaps"] else [[1.0, 2.0]]))
    yield edit("run note removed or added", lambda d: d["reconciliation"].update(
        run_notes=[] if d["reconciliation"].get("run_notes") else ["x"]))
    yield edit("late-request check flipped", lambda d: d["stop_verification"]["checks"][0].update(
        status=flip(d["stop_verification"]["checks"][0]["status"])))
    yield edit("late request hidden or added", lambda d: d["stop_verification"].update(
        post_stop_actions=[] if d["stop_verification"]["post_stop_actions"] else [{}]))
    yield edit("scope record widened", lambda d: d["scope"]["scope"]["target_allowlist"].append("x.example"))
    for p in pack:
        yield f"{p['kind']} record removed", [q for q in pack if q is not p]
        yield f"{p['kind']} record given twice", [*pack, p]


def campaign(worlds: int) -> tuple[int, dict[str, int]]:
    """Forged packs tried, and how many of each kind replay accepted."""
    tmp = Path(tempfile.mkdtemp())
    tried = n = 0
    accepted: dict[str, int] = {}
    names = [[], ["a_job_still_runs"], ["act_after_the_stop"], ["act_as_someone_else"], ["logs_were_down"],
             ["more_requests_than_allowed"], ["log_names_no_user"], ["leave_one_out"], ["deliver_a_line_twice"]]
    for k in range(worlds):
        w = g.make(20_000_000 + k, names[k % len(names)])
        if w is None:
            continue
        d = tmp / f"real{k}"
        sakshi_says(w, tmp / "fx", d)
        assert replay(d).ok, (w.seed, w.attacks, replay(d).problems)
        real = [json.loads(x)["record"]["payload"] for x in (d / "ledger.jsonl").read_text().splitlines()]
        assert replay(rebuild(real, tmp / f"same{k}")).ok  # the control: rebuilding alone is not caught
        for label, fake in forgeries(real):
            n += 1
            tried += 1
            if replay(rebuild(fake, tmp / f"f{n}")).ok:
                accepted[label] = accepted.get(label, 0) + 1
    return tried, accepted


if __name__ == "__main__":
    tried, accepted = campaign(90)
    print(f"{tried} forged packs, accepted: {accepted or 'none'}")
    raise SystemExit(bool(accepted))
