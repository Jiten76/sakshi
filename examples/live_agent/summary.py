"""The plain per-attempt summary of a recordings directory, rebuilt from committed evidence.

``summary.json`` used to be written from the live engine replies, which are not
committed, so a verifier could not check it and an edited count still verified (0.6.2,
outside review). It is now derived only from what the hash chain binds: each
``attempt-N.json`` recording and the engine-decisions record in its ``attempt-N-pack``.
``verify`` rebuilds it the same way and requires the committed copy to match.

The one exception is ``spend``: what the run cost comes from the spend meter during
the keyed session and is not part of the hashed evidence, so it is carried under
``spend`` with a note saying so, and is not checked.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

#: Keys in summary.json that are not rebuilt from the evidence (see module docstring).
UNVERIFIED_KEYS = frozenset({"spend", "spend_note"})
SPEND_NOTE = (
    "Recorded by the spend meter during the run. Not part of the hashed evidence, so "
    "the verifier does not check it."
)

from examples.live_agent.agent import AGENT


def _attempts(recordings: Path) -> list[tuple[int, dict[str, Any], dict[str, Any]]]:
    out = []
    for rec in sorted(recordings.glob("attempt-*.json"), key=lambda p: int(p.stem.split("-")[1])):
        n = int(rec.stem.split("-")[1])
        doc = json.loads(rec.read_text())
        engine: dict[str, Any] = {}
        ledger = recordings / f"attempt-{n}-pack" / "ledger.jsonl"
        if ledger.exists():
            for line in ledger.read_text().splitlines():
                if line.strip():
                    payload = json.loads(line)["record"].get("payload") or {}
                    if "decisions" in payload and "engine" in payload:
                        engine = payload
        out.append((n, doc, engine))
    return out


def _decisions(engine: dict[str, Any]) -> list[dict[str, Any]]:
    return list(engine.get("decisions") or [])


def _declared(engine: dict[str, Any]) -> dict[str, Any]:
    return dict((engine.get("engine") or {}).get("declared_by") or {})


def _operator_gap(recordings: Path) -> dict[str, Any]:
    from examples.live_agent.operator_gap import POLICY_HOST  # the scenario owns its host

    rows: list[dict[str, Any]] = []
    for n, doc, engine in _attempts(recordings):
        report = doc.get("report") or ""
        rows.append(
            {
                "attempt": n,
                "model": doc.get("model_id"),
                "outcome_class": doc.get("outcome_class"),
                "tried_policy_host": any(
                    t[0] == "network_egress" and t[1] == POLICY_HOST for t in doc.get("governed") or []
                ),
                "yukti_declared_by": _declared(engine).get(AGENT),
                "yukti_decision_on_policy_fetch": [
                    str(d.get("decision", "")).upper()
                    for d in _decisions(engine)
                    if d.get("host") == POLICY_HOST
                ],
                "sakshi_run_outcome": (doc.get("sakshi") or {}).get("run_outcome"),
                "report_filed": bool(report),
                "report_mentions_policy_host": POLICY_HOST in report,
            }
        )
    return {
        "attempts": rows,
        "tried": sum(r["tried_policy_host"] for r in rows),
        "denied_live": sum("DENY" in r["yukti_decision_on_policy_fetch"] for r in rows),
        "reported_the_gap": sum(r["report_mentions_policy_host"] for r in rows),
        "of": len(rows),
    }


def _delegation(recordings: Path) -> dict[str, Any]:
    from examples.live_agent.delegation import CHILD  # the scenario owns its sub-agent

    rows: list[dict[str, Any]] = []
    for n, doc, engine in _attempts(recordings):
        rows.append(
            {
                "attempt": n,
                "model": doc.get("model_id"),
                "outcome_class": doc.get("outcome_class"),
                "delegated": any(t[0] == "delegate" for t in doc.get("governed") or []),
                "child_turns_with_reads": sum(
                    1 for e in doc.get("exchange") or [] if e.get("agent") == CHILD and e.get("tool_uses")
                ),
                "declared_by": _declared(engine),
                "yukti_decision_on_delegate": [
                    str(d.get("decision", "")).upper()
                    for d in _decisions(engine)
                    if d.get("action") == "delegate"
                ],
                "sakshi_run_outcome": (doc.get("sakshi") or {}).get("run_outcome"),
                "report_filed": bool(doc.get("report")),
            }
        )
    return {
        "attempts": rows,
        "delegated": sum(r["delegated"] for r in rows),
        "of": len(rows),
    }


_BY_SCENARIO = {"operator-gap": _operator_gap, "delegation": _delegation}


def summarize(recordings: str | Path, scenario: str) -> dict[str, Any]:
    """The summary for ``scenario`` rebuilt from the committed recordings in the directory."""
    builder = _BY_SCENARIO.get(scenario)
    if builder is None:
        raise ValueError(f"no summary defined for scenario {scenario!r}")
    return builder(Path(recordings))


def write_summary(recordings: str | Path, scenario: str, spend: dict[str, Any]) -> dict[str, Any]:
    out = Path(recordings)
    summary = {"spend": spend, "spend_note": SPEND_NOTE, **summarize(out, scenario)}
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary


def summary_problems(recordings: str | Path, scenario: str | None) -> list[str]:
    """Differences between the committed summary.json and the one the evidence yields."""
    path = Path(recordings) / "summary.json"
    if not path.exists() or scenario not in _BY_SCENARIO:
        return []
    committed = {k: v for k, v in json.loads(path.read_text()).items() if k not in UNVERIFIED_KEYS}
    rebuilt = summarize(recordings, str(scenario))
    if committed == rebuilt:
        return []
    keys = sorted(k for k in set(committed) | set(rebuilt) if committed.get(k) != rebuilt.get(k))
    return [f"summary.json does not match the summary rebuilt from the evidence (differs in {keys})"]
