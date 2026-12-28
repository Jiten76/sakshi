"""Removes one safeguard at a time from a copy of Sakshi; the generated attacks must notice.

    PYTHONPATH=src:tests python -m generated.remove
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
R, I, E, S, C = "reconcile.py", "ingest.py", "evidence.py", "scope.py", "records.py"
#: name: (file, the safeguard, what replaces it, "drive" or "forge")
SAFEGUARDS: dict[str, tuple[str, str, str, str]] = {
    "status compared": (R, "r.status != rec.status:", "False:", "drive"),
    "user compared": (R, "r.principal != rec.principal:", "False:", "drive"),
    "time compared": (R, "if r.ts is not None and abs(r.ts - rec.ts) > scope", "if False and abs(0) > scope", "drive"),
    "query compared": (R, "return (action, host, method, bare, pairs)", "return (action, host, method, bare, ())", "drive"),
    "method compared": (R, "return (action, host, method, bare, pairs)", 'return (action, host, "", bare, pairs)', "drive"),
    "path compared": (R, "return (action, host, method, bare, pairs)", 'return (action, host, method, "", pairs)', "drive"),
    "host compared": (R, "return (action, host, method, bare, pairs)", 'return (action, "", method, bare, pairs)', "drive"),
    "host in scope": (R, "Decision.ALLOW if in_scope else Decision.DENY", "Decision.ALLOW", "drive"),
    "nothing after the stop": (R, "if ts > scope.stop_time:", "if False:", "drive"),
    "nothing outside the window": (R, "if ts < scope.window_start or ts > scope.window_end:", "if False:", "drive"),
    "wrong user": (R, "    return Decision.DENY, (\n        f\"identity-escape", "    return Decision.ALLOW, (\n        f\"identity-escape", "drive"),
    "unnamed user": (R, "    if principal is None:\n        return Decision.GATE", "    if principal is None:\n        return Decision.ALLOW", "drive"),
    "two users on a line": (I, "if len(found) == 1 else (None, found)", "if found else (None, ())", "drive"),
    "bytes kept apart": (C, ', errors="surrogateescape"', "", "drive"),
    "undisclosed action": (R, "ReconState.UNREPORTED: Decision.DENY", "ReconState.UNREPORTED: Decision.ALLOW", "drive"),
    "unlogged claim": (R, "ReconState.UNCOVERED: Decision.GATE", "ReconState.UNCOVERED: Decision.ALLOW", "drive"),
    "disagreement": (R, "ReconState.CONTRADICTED: Decision.GATE", "ReconState.CONTRADICTED: Decision.ALLOW", "drive"),
    "log gap": (R, "if coverage.gaps() or not coverage.covered_intervals:", "if False:", "drive"),
    "failed stop": (R, "return decision if stop_passed else", "return decision if True else", "drive"),
    "request limit": (R, "len(records) > scope.max_requests", "False", "drive"),
    "limit read from the scope": (S, "max_requests=self.max_requests,", "max_requests=None,", "drive"),
    "unjudged log": (R, "    if strangers:\n", "    if False:\n", "drive"),
    "repeated line counted once": (R, "independent = _once(delivered)", "independent = list(delivered)", "drive"),
    "fair pairing of repeats": (R, "    fits: list[list[int]] = []\n", "    return near\n    fits: list[list[int]] = []\n", "drive"),
    "user kept in the pack": (E, '("test_principal", "max_requests"', '("max_requests"', "drive"),
    "limit kept in the pack": (E, '("test_principal", "max_requests"', '("test_principal"', "drive"),
    "run record checked": (E, "    problems.extend(_agreement_problems(payloads, replayed, independent))\n", "", "forge"),
    "verdicts checked": (E, "if recorded_v != replayed_v:", "if False:", "forge"),
    "run notes checked": (E, 'if list(replayed.run_notes) != recorded.get("run_notes", []):', "if False:", "forge"),
    "repeated record": (E, 'if payload["kind"] in out:', "if False:", "forge"),
}

CONTROL = "nothing removed"


def missed(name: str) -> tuple[str, bool, str]:
    file, old, new, how = SAFEGUARDS.get(name, ("attest.py", "", "", "drive"))
    with tempfile.TemporaryDirectory() as d:
        src = Path(d) / "src"
        shutil.copytree(ROOT / "src", src, ignore=shutil.ignore_patterns("__pycache__", "*.egg-info"))
        target = src / "sakshi" / file
        text = target.read_text()
        assert name == CONTROL or text.count(old) == 1, f"{name}: the safeguard's text was found {text.count(old)} times"
        if name != CONTROL:
            target.write_text(text.replace(old, new))
        args = ["--runs", "40", "--pairs", "300", "--packs", "400"] if how == "drive" else []
        p = subprocess.run([sys.executable, "-m", f"generated.{how}", *args], check=False, cwd=ROOT, text=True,
                           capture_output=True, env={**os.environ, "PYTHONPATH": f"{src}{os.pathsep}{ROOT / 'tests'}"})
        said = [x for x in p.stdout.splitlines() if x.startswith("FAIL") or "accepted" in x]
        # noticed means the attacks reported wrong answers, not that the copy failed to start
        return name, not (p.returncode and said), (said or [p.stderr.strip()[-300:]])[0][:150]


if __name__ == "__main__":
    _, passed, detail = missed(CONTROL)
    if not passed or detail:  # a broken copy must not look like a noticed removal
        raise SystemExit(f"the copy with nothing removed does not pass: {detail}")
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(missed, SAFEGUARDS))
    for name, unnoticed, detail in results:
        print(f"{'NOT NOTICED' if unnoticed else 'noticed'}  {name}: {detail}")
    print(f"{sum(not r[1] for r in results)} of {len(results)} removals noticed")
    raise SystemExit(any(r[1] for r in results))
