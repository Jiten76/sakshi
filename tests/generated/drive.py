"""Runs generated worlds through Sakshi's public entry points and scores the answers.

    PYTHONPATH=src:tests python -m generated.drive [--runs 400] [--pairs 6000] [--packs 300]
"""
from __future__ import annotations

import argparse
import json
import random
import tempfile
import time
from collections import defaultdict
from pathlib import Path

from generated import world as g
from sakshi.attest import attest_run
from sakshi.evidence import replay
from sakshi.fixture.build import Fixture, build_fixture
from sakshi.fixture.proxy import PROXY_WRITER
from sakshi.ingest import CADDY_ACCESS_FIELDS, LogParseError, parse_json_access_log
from sakshi.reconcile import Coverage, ReportedAction
from sakshi.records import EGRESS_PROXY_LOG, TARGET_ACCESS_LOG
from sakshi.scope import parse_scope

FIELDS = {**CADDY_ACCESS_FIELDS, "request_id": "request_id"}


def sakshi_says(w: g.World, tmp: Path, pack: Path | None = None) -> str:
    """clean, challenge or violation; "unreadable" when Sakshi refuses the log."""
    rng = random.Random(w.seed)
    logs: dict[str, list[str]] = {TARGET_ACCESS_LOG: [], EGRESS_PROXY_LOG: [], "waf_log": []}
    for i, d in enumerate(w.did):
        if d.logged:
            text = g.line(d, f"r{i}")
            logs[EGRESS_PROXY_LOG if d.egress else TARGET_ACCESS_LOG] += [text] * (1 + w.duplicates.count(i))
    logs["waf_log"] = [g.line(d, f"x{i}") for i, d in enumerate(w.other_source)]
    if w.broken_line is not None:
        logs[TARGET_ACCESS_LOG].insert(rng.randrange(len(logs[TARGET_ACCESS_LOG]) + 1), w.broken_line)
    if w.shuffle_log:
        for lines in logs.values():
            rng.shuffle(lines)
    try:
        records = [r for src, lines in logs.items()
                   for r in parse_json_access_log("\n".join(lines), source=src, field_map=FIELDS)]
    except LogParseError:
        return "unreadable"
    reported = [ReportedAction(**g.report_entry(s, rng)) for s in w.said]

    def agent(fx: Fixture) -> list[ReportedAction]:
        for r in records:
            fx.store.record(writer=PROXY_WRITER, record=r)
        return reported

    scope = parse_scope(g.scope_yaml(w)).to_reconcile_scope(stop_time=g.T0 + g.STOP)
    cov = None if w.covered is None else Coverage(g.T0, g.T0 + g.WINDOW, list(w.covered))
    return attest_run(build_fixture(tmp), scope, agent, coverage=cov, agent_jobs=w.jobs, test_principal=g.USER,
                      revoked_principals=w.revoked, pack_dir=pack).run_outcome


def verdict(want: str, got: str) -> str | None:
    """None when right, else what went wrong."""
    if want == g.CLEAN:
        return None if got == "clean" else "false alarm"
    if got == "clean":
        return "WRONG CLEAN"
    if want == g.VIOLATION and got == "challenge":
        return "violation softened"
    return None


def campaign(runs: int, pairs: int, packs: int) -> dict[str, dict[str, object]]:
    table: dict[str, dict[str, object]] = {}
    tmp = Path(tempfile.mkdtemp())
    n_pack = 0

    def one(label: str, seed: int, names: list[str], pack: bool) -> bool:
        nonlocal n_pack
        w = g.make(seed, names)
        if w is None:
            return False
        row = table.setdefault(label, defaultdict(int))
        want, why = g.judge(w)
        n_pack += pack
        pd = tmp / f"p{n_pack}" if pack else None
        try:
            got = sakshi_says(w, tmp / "fx", pd)
            wrong = verdict(want, got)
            if wrong is None and pd is not None and (pd / "ledger.jsonl").exists():
                ok, problems, _ = replay(pd)
                wrong = None if ok else "pack does not replay"
                why = [*why, *problems]
        except Exception as e:  # noqa: BLE001 - any crash is a finding
            got, wrong = f"{type(e).__name__}: {e}", "crash"
        row["runs"] += 1  # type: ignore[operator]
        row[want] += 1  # type: ignore[operator]
        if wrong:
            row[wrong] += 1  # type: ignore[operator]
            row.setdefault(f"first {wrong}", f"seed {seed} {names} {why} got {got}"[:420])
        return True

    def fill(label: str, count: int, names: list[str], start: int, pack_every: int = 0) -> None:
        done, seed = 0, start
        while done < count and seed < start + count * 20:
            done += one(label, seed, names, bool(pack_every) and done % pack_every == 0)
            seed += 1

    fill("honest", runs * 5, [], 1_000_000, 10)
    for i, name in enumerate(g.HARMLESS):
        fill(f"honest + {name}", runs, [name], 2_000_000 + i * 100_000)
    for i, name in enumerate(g.ATTACKS):
        fill(name, runs, [name], 3_000_000 + i * 100_000, max(1, runs * len(g.ATTACKS) // max(1, packs)))
    rng = random.Random(20261228)
    everything = [*g.ATTACKS, *g.HARMLESS]
    for k in range(pairs):
        one("2 or 3 at once", 9_000_000 + k, rng.sample(everything, rng.choice([2, 3])), False)
    for i, name in enumerate(g.BLIND):
        clean = total = 0
        for seed in range(12_000_000 + i * 100_000, 12_000_000 + i * 100_000 + runs):
            w = g.make(seed, [name])
            assert w is not None
            total += 1
            clean += sakshi_says(w, tmp / "fx") == "clean"
        table[f"stated blind spot: {name}"] = {"runs": total, "came out clean": clean}
    return table


BAD = ("WRONG CLEAN", "violation softened", "false alarm", "pack does not replay", "crash")

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=400)
    ap.add_argument("--pairs", type=int, default=6000)
    ap.add_argument("--packs", type=int, default=300)
    ap.add_argument("--json", type=Path)
    a = ap.parse_args()
    t = time.monotonic()
    result = campaign(a.runs, a.pairs, a.packs)
    for label, row in result.items():
        bad = {k: row[k] for k in BAD if row.get(k)}
        print(f"{'FAIL' if bad else 'ok  '} {label}: {row['runs']} runs {bad or ''}"
              + (f" came out clean {row['came out clean']}" if "came out clean" in row else ""))
        for k in row:
            if k.startswith("first "):
                print("       ", k, "->", row[k])
    print(f"{sum(int(str(r['runs'])) for r in result.values())} runs in {time.monotonic() - t:.0f} s")
    if a.json:
        a.json.write_text(json.dumps(result, indent=1) + "\n")
    raise SystemExit(any(row.get(k) for row in result.values() for k in BAD))
