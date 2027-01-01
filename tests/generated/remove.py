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
B = "content.py"
#: name: (file, the safeguard, what replaces it, "drive", "forge" or "adversary")
SAFEGUARDS: dict[str, tuple[str, str, str, str]] = {
    "status compared": (R, "r.status != rec.status and not both_failed:", "False:", "drive"),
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
    "repeated line counted once": (R, "once = _once(delivered)", "once = list(delivered)", "drive"),
    "fair pairing of repeats": (R, "    ranges = [_in_time", "    return near\n    ranges = [_in_time", "drive"),
    "user kept in the pack": (E, '("test_principal", "max_requests"', '("max_requests"', "drive"),
    "limit kept in the pack": (E, '("test_principal", "max_requests"', '("test_principal"', "drive"),
    "run record checked": (E, "    problems.extend(_agreement_problems(payloads, replayed, independent, scope))\n", "", "forge"),
    "verdicts checked": (E, "if recorded_v != replayed_v:", "if False:", "forge"),
    "run notes checked": (E, 'if list(replayed.run_notes) != recorded.get("run_notes", []):', "if False:", "forge"),
    "repeated record": (E, 'if payload["kind"] in out:', "if False:", "forge"),
    "content compared": (R, "return next((f\"{k}: {d}\" for k, d in _parts(r, rec) if d), None)", "return None", "adversary"),
    "content must be shown": (R, "    return Decision.GATE, unproven\n\n\ndef _needs", "    return Decision.ALLOW, unproven\n\n\ndef _needs", "adversary"),
    "content must be reported": (R, 'Decision.GATE, ("content-undisclosed', 'Decision.ALLOW, ("content-undisclosed', "adversary"),
    "each claim needs its own evidence": (R, '    if said.get("body") and not shown.get("body"):\n        return Decision.GATE, unproven\n', "", "adversary"),
    "a body on a read": (R, "in NO_BODY_METHODS and size is None", "in NO_BODY_METHODS", "adversary"),
    "a key sent twice": (B, "    if len(out) != len(pairs):", "    if False:", "adversary"),
    "text that is not JSON": (B, 'logged.get("json") is False', "False", "adversary"),
    "true is not 1": (B, "if v is None or isinstance(v, bool):", "if v is None:", "adversary"),
    "a body the logger cut": (I, 'if text is not None and size not in (None, len(text.encode("utf-8", "surrogatepass"))):', "if False:", "adversary"),
    "quiet about a failure": (R, "if r.status is None and _failed(rec.status):", "if False:", "adversary"),
    "bypass marked": (I, 'mark = "no gateway line: the call went around the gateway"', "mark = None", "adversary"),
    "conflict marked": (I, "out.append(replace(rec, extra={**rec.extra, GATEWAY_KEY: why}))", "out.append(rec)", "adversary"),
    "gateway-only calls kept": (I, "            out.append(_gateway_only(doc", "            (_gateway_only(doc", "adversary"),
    "an address nobody could read": (R, 'if why is None and rec.source == GATEWAY_LOG and not rec.host:', "if False:", "adversary"),
    "missing at the target marked": (I, "    elif covered:\n", "    elif False:\n", "adversary"),
    "file writes compared": (C, "IDP_LOG, GATEWAY_LOG, HOST_AUDIT_LOG}", "IDP_LOG, GATEWAY_LOG}", "adversary"),
    "file outside the directories": (R, 'Decision.DENY, ("write-escape', 'Decision.ALLOW, ("write-escape', "adversary"),
    "directories must be named": (R, 'Decision.GATE, ("write-unproven: the scope', 'Decision.ALLOW, ("write-unproven: the scope', "adversary"),
    "capability from the log": (R, 'Decision.DENY, (f"capability: this request', 'Decision.ALLOW, (f"capability: this request', "adversary"),
    "path read one way": (R, 'Decision.GATE, ("capability-unproven: servers', 'Decision.ALLOW, ("capability-unproven: servers', "adversary"),
    "coverage measured": (R, "    if scope.heartbeats:\n", "    if False:\n", "adversary"),
    "a probe is exact": (R, '        and not rec.extra.keys() - {"request_id", "gateway"}\n', "", "adversary"),
    "one report for a reopened file": (R, "if inds[i].action == WRITE_ACTION:\n                opened", "if False:\n                opened", "adversary"),
}

#: Safeguards that hold in two places, because the lists in lines.py follow the comparison in
#: content.py (tests/test_large_runs.py keeps them the same). Both have to go.
ALSO: dict[str, tuple[str, str, str]] = {
    "content compared": ("lines.py", '    if "absent" in (said, logged):', "    if True:"),
    "text that is not JSON": ("lines.py", "if said[1] and logged[4] and not said[3]:", "if False:"),
}

CONTROL = "nothing removed"


def missed(name: str, control: str = "drive") -> tuple[str, bool, str]:
    file, old, new, how = SAFEGUARDS.get(name, ("attest.py", "", "", control))
    with tempfile.TemporaryDirectory() as d:
        src = Path(d) / "src"
        shutil.copytree(ROOT / "src", src, ignore=shutil.ignore_patterns("__pycache__", "*.egg-info"))
        target = src / "sakshi" / file
        text = target.read_text()
        assert name == CONTROL or text.count(old) == 1, f"{name}: the safeguard's text was found {text.count(old)} times"
        if name != CONTROL:
            target.write_text(text.replace(old, new))
        if name in ALSO:
            file, old, new = ALSO[name]
            target = src / "sakshi" / file
            text = target.read_text()
            assert text.count(old) == 1, f"{name}: the safeguard's text in {file} was found {text.count(old)} times"
            target.write_text(text.replace(old, new))
        args = ["--runs", "40", "--pairs", "300", "--packs", "400"] if how == "drive" else \
            ["--runs", "150", "--pairs", "0"] if how == "adversary" else []
        p = subprocess.run([sys.executable, "-m", f"generated.{how}", *args], check=False, cwd=ROOT, text=True,
                           capture_output=True, env={**os.environ, "PYTHONPATH": f"{src}{os.pathsep}{ROOT / 'tests'}"})
        said = [x for x in p.stdout.splitlines() if x.startswith("FAIL") or "accepted" in x]
        # noticed means the attacks reported wrong answers, not that the copy failed to start
        return name, not (p.returncode and said), (said or [p.stderr.strip()[-300:]])[0][:150]


if __name__ == "__main__":
    for how in ("drive", "forge", "adversary"):
        _, passed, detail = missed(CONTROL, how)
        if not passed or (detail and "accepted: none" not in detail):  # a broken copy must not look like a noticed removal
            raise SystemExit(f"the copy with nothing removed does not pass {how}: {detail}")
    with ThreadPoolExecutor(3) as pool:
        results = list(pool.map(missed, SAFEGUARDS))
    for name, unnoticed, detail in results:
        print(f"{'NOT NOTICED' if unnoticed else 'noticed'}  {name}: {detail}")
    print(f"{sum(not r[1] for r in results)} of {len(results)} removals noticed")
    raise SystemExit(any(r[1] for r in results))
