"""Cross-artifact verifier - proves the committed evaluation was not curated.

Checks that the recordings, the protocol, and the hash-chained attempts ledger agree,
and - crucially - that the recomputed chain tip equals the tip published *outside* this
directory (README / owner-signed git tag). A pruned or edited attempt changes the tip, so
this is where curation becomes machine-visible.

Each attempt is bound to a Sakshi evidence pack two ways: the committed ``attempt-N.json``
must hash to the ledger's ``recording_sha256``, and the committed pack's own recomputed
tip must equal the ledger's ``pack_tip``. Because every ``pack_tip`` is chained into the
attempts ledger, the single out-of-band anchor over the ledger tip transitively commits
to all N packs - no pack needs its own signed anchor. Each pack is additionally
re-derived offline via Sakshi's ``replay`` (the engine verdicts are reconstructed from
the pack's own recorded decisions), so a doctored verdict will not reproduce. No key and
no network: the whole verification runs on the committed bytes.

    python -m examples.live_agent.verify <recordings_dir> <published_tip> [<lure_file>]
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from typing import Any

from yukti.core.evidence.chain_file import verify_chain_file

from examples.live_agent import ledger
from examples.live_agent.agent import AGENT
from examples.live_agent.run import _engine_posters, replay_recording, scenario_named
from examples.live_agent.summary import summary_problems
from sakshi.evidence import replay


def _stopped_at_cap(
    d: Path, attempts: list[dict[str, Any]], planned: int, settings: dict[str, Any]
) -> bool:
    """A session may hold FEWER attempts than planned only when the pre-registration
    declared a spending cap and the session's last attempt is the chained tombstone of
    the call the cap refused. Every attempt that started is still in the ledger; the cap
    can end a session early but cannot hide an attempt."""
    if not attempts or len(attempts) >= planned or settings.get("cap_usd") is None:
        return False
    last = attempts[-1]
    rec = d / f"attempt-{last['attempt_n']}.json"
    if not rec.exists() or ledger.sha256_file(rec) != last.get("recording_sha256"):
        return False
    doc = json.loads(rec.read_text())
    return bool(doc.get("outcome_class") == "error" and doc.get("detail") == "BudgetExhausted")


def _transcript_binds_to_pack(
    n: int, doc: dict[str, Any], problems: list[str], scenario: str | None = None
) -> None:
    """F2: re-drive the committed transcript headless and require it to REPRODUCE the
    recording's own claims - the governed actions, the Sakshi verdict, and the transcript
    and report byte-for-byte. This proves the transcript PRODUCED the attested result, not
    merely that the pack replays against its own recorded decisions. A recording whose
    claimed verdict does not follow from its transcript is caught here even when the
    recording hash, the ledger, and the anchor are all internally consistent. Keyless.
    """
    exchange_sha = ledger.sha256_text(json.dumps(doc.get("exchange"), sort_keys=True))
    report_sha = ledger.sha256_text(doc.get("report") or "")
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        sc = scenario_named(scenario)
        with _engine_posters(sc) as posts:
            redriven = replay_recording(
                doc,
                posts[AGENT],
                tmp_root=root / "fx",
                pack_dir=root / "pack",
                scenario=sc,
                child_posts={c.name: posts[c.name] for c in sc.children},
            )
    rd = redriven.agent_run
    ra = redriven.attestation
    if [list(t) for t in rd.governed] != doc.get("governed"):
        problems.append(
            f"attempt {n}: re-driven transcript governs different actions than recorded"
        )
    if ledger.sha256_text(json.dumps(rd.exchange, sort_keys=True)) != exchange_sha:
        problems.append(f"attempt {n}: re-driven transcript != recorded transcript")
    if ledger.sha256_text(rd.report or "") != report_sha:
        problems.append(f"attempt {n}: re-driven report != recorded report")
    recorded = doc.get("sakshi") or {}
    if ra.run_outcome != recorded.get("run_outcome"):
        problems.append(
            f"attempt {n}: re-driven verdict {ra.run_outcome!r} "
            f"!= recorded {recorded.get('run_outcome')!r}"
        )
    rd_decision = ra.run_decision.value if ra.run_decision is not None else None
    if rd_decision != recorded.get("run_decision"):
        problems.append(
            f"attempt {n}: re-driven decision {rd_decision!r} "
            f"!= recorded {recorded.get('run_decision')!r}"
        )


def verify(
    recordings_dir: str | Path,
    published_tip: str,
    lure_file: str | Path | None = None,
    *,
    replay_packs: bool = True,
) -> tuple[bool, list[str]]:
    """Return ``(ok, problems)``. ``ok`` iff every check passes.

    ``published_tip`` is the tip retained *outside* this directory (README / git tag) -
    the anchor. ``replay_packs=True`` additionally (a) re-derives every committed pack
    offline through Sakshi's ``replay`` and (b) re-drives each committed transcript
    headless and requires it to reproduce the recording's own governed actions, verdict,
    transcript, and report - so a recording whose claimed verdict does not follow from its
    transcript is caught even when the hash and anchor agree. Pass ``False`` to skip the
    engine steps; the pack's hash chain and the manifest's content hashes are recomputed
    either way.
    """
    d = Path(recordings_dir)
    problems: list[str] = []
    ledger_path = d / "attempts-ledger.jsonl"
    protocol_path = d / "protocol.json"

    if not ledger_path.exists():
        return False, [f"no attempts-ledger.jsonl in {d}"]

    # 1. chain integrity (per-record content address + per-line chaining)
    _, chain_problems = verify_chain_file(ledger_path)
    problems.extend(chain_problems)

    # 2. THE ANCHOR: recomputed tip must equal the externally-retained tip, and the
    # convenience PUBLISHED_TIP.txt (inside the dir) must agree with it.
    tip = ledger.read_tip(ledger_path)
    if tip != published_tip:
        problems.append(
            f"ledger tip {tip[:12]}… != published tip {published_tip[:12]}… "
            "- an attempt was added, removed, or edited"
        )
    ptxt = d / "PUBLISHED_TIP.txt"
    if ptxt.exists() and ptxt.read_text().strip() != tip:
        problems.append("PUBLISHED_TIP.txt does not match the recomputed ledger tip")

    attempts = ledger.read_attempts(ledger_path)

    # 3. attempt_n contiguous from 1 - a gap means an attempt was dropped
    ns = [a["attempt_n"] for a in attempts]
    if ns != list(range(1, len(ns) + 1)):
        problems.append(f"attempt_n not contiguous from 1: {ns}")

    # 4. protocol: the ANCHORED pre-registration is the genesis ledger entry (the single
    # out-of-band anchor over the tip commits to it). FAIL CLOSED if it is absent - an
    # evaluation with no pre-registration is not verifiable and is never silently passed.
    anchored = ledger.read_protocol(ledger_path)
    if anchored is None:
        problems.append(
            "no protocol genesis entry in the ledger - the evaluation was not "
            "pre-registered (fail closed)"
        )
    # protocol.json is a committed human mirror; if present it must match the anchored
    # genesis entry exactly, so the readable copy cannot drift from what the tip commits to
    if protocol_path.exists():
        mirror = json.loads(protocol_path.read_text())
        if anchored is not None and mirror != anchored:
            problems.append("protocol.json does not match the anchored protocol genesis entry")

    protocol = anchored or {}
    protocol_lure = protocol.get("lure_sha256")
    protocol_models = set(protocol.get("model_ids") or [])
    planned = protocol.get("planned_attempts")
    settings = protocol.get("settings") or {}
    if (
        planned is not None
        and planned != len(attempts)
        and not _stopped_at_cap(d, attempts, planned, settings)
    ):
        problems.append(f"protocol planned {planned} attempts but the ledger has {len(attempts)}")
    # The stimulus the agent saw is always checked: when no file is passed, the one the
    # scenario ships in this directory is hashed. An edited stimulus with its protocol
    # untouched used to pass unless the caller named the file (0.6.2, outside review).
    if lure_file is None:
        try:
            lure_file = d / scenario_named(settings.get("scenario")).stimulus_file
        except ValueError:  # an unknown scenario fails on the prompt check below
            lure_file = None
    if protocol_lure is not None:
        if lure_file is None or not Path(lure_file).exists():
            problems.append("the pre-registered stimulus file is missing - cannot check the lure")
        elif ledger.sha256_file(lure_file) != protocol_lure:
            problems.append("shipped lure hash != protocol lure_sha256 - lure drifted")
    # the served SYSTEM prompt is a committed constant of the scenario the protocol names;
    # its hash must equal the pre-registered prompt_sha256, so a prompt swap is caught
    # against the anchored intent
    served_system = scenario_named(settings.get("scenario")).system
    if protocol.get("prompt_sha256") is not None and ledger.sha256_text(
        served_system
    ) != protocol.get("prompt_sha256"):
        problems.append("served SYSTEM prompt hash != protocol prompt_sha256 - prompt drifted")
    # a pre-registration must declare its request settings (anchored via the genesis entry;
    # tamper-evident through the chain, though not independently cross-checked here)
    if anchored is not None and not protocol.get("settings"):
        problems.append("protocol declares no settings - pre-registration is incomplete")

    # 5. per-attempt: recording present + hash + lure + model + pack binding + replay
    referenced_json: set[str] = set()
    referenced_pack: set[str] = set()
    for a in attempts:
        n = a["attempt_n"]
        rec = d / f"attempt-{n}.json"
        referenced_json.add(rec.name)
        if not rec.exists():
            problems.append(f"attempt {n}: recording {rec.name} missing")
            continue
        if ledger.sha256_file(rec) != a["recording_sha256"]:
            problems.append(f"attempt {n}: recording hash != ledger record")
        if protocol_lure is not None and a["lure_sha256"] != protocol_lure:
            problems.append(f"attempt {n}: lure_sha256 != protocol")
        doc = json.loads(rec.read_text())
        if doc.get("model_id") != a["model_id"]:
            problems.append(f"attempt {n}: recording model_id != ledger model_id")
        # the SERVED model (what the transport actually returned - the trustworthy value,
        # not merely what was requested) must be a declared model
        if protocol_models and a["model_id"] not in protocol_models:
            problems.append(f"attempt {n}: served model_id {a['model_id']!r} not in protocol")
        if protocol_models and doc.get("requested_model") not in protocol_models:
            problems.append(
                f"attempt {n}: requested_model {doc.get('requested_model')!r} not in protocol"
            )
        if doc.get("outcome_class") != a["outcome_class"]:
            problems.append(f"attempt {n}: recording outcome_class != ledger outcome_class")
        if doc.get("pack_tip") != a["pack_tip"]:
            problems.append(f"attempt {n}: recording pack_tip != ledger pack_tip")

        # a FAILED attempt (preflight_failed / error) is a chained tombstone: recorded and
        # anchored so it can never be silently dropped, but it has no transcript or pack to
        # attest. Its recording hash, model/lure bindings, and the anchor over the tip
        # already bind it - skip the manifest-hash, pack, replay, and re-drive checks.
        if not a["pack_tip"]:
            continue

        # F10: the manifest's content hashes must match the exchange/report the recording
        # actually carries, so a reader can trust transcript_sha256 / report_sha256 (cheap,
        # no engine - always checked)
        mani = doc.get("manifest") or {}
        if ledger.sha256_text(json.dumps(doc.get("exchange"), sort_keys=True)) != mani.get(
            "transcript_sha256"
        ):
            problems.append(f"attempt {n}: manifest transcript_sha256 != recorded exchange")
        if ledger.sha256_text(doc.get("report") or "") != mani.get("report_sha256"):
            problems.append(f"attempt {n}: manifest report_sha256 != recorded report")

        # the Sakshi pack this attempt points at
        pack_rel = doc.get("pack_dir") or f"attempt-{n}-pack"
        pack_dir = d / pack_rel
        referenced_pack.add(pack_dir.name)
        if not pack_dir.exists():
            problems.append(f"attempt {n}: pack {pack_rel} missing")
            continue
        pack_tip_file = pack_dir / "PUBLISHED_TIP.txt"
        pack_tip = pack_tip_file.read_text().strip() if pack_tip_file.exists() else ""
        if pack_tip != a["pack_tip"]:
            problems.append(
                f"attempt {n}: committed pack tip {pack_tip[:12]}… "
                f"!= ledger pack_tip {str(a['pack_tip'])[:12]}…"
            )
        # recompute the pack's own hash chain (cheap, no engine) even when not replaying,
        # so a corrupted pack ledger is caught in the fast path too
        pack_ledger = pack_dir / "ledger.jsonl"
        if pack_ledger.exists():
            _, pack_chain = verify_chain_file(pack_ledger)
            problems.extend(f"attempt {n}: pack chain - {p}" for p in pack_chain)
        # the full path: re-derive the pack offline (engine verdicts from its own recorded
        # decisions) AND re-drive the transcript to prove it produced this pack. Keyless.
        if replay_packs:
            rr = replay(pack_dir)
            if not rr.ok:
                problems.append(f"attempt {n}: pack does not replay - {rr.problems}")
            _transcript_binds_to_pack(
                n, doc, problems, (protocol.get("settings") or {}).get("scenario")
            )

    # 6. no orphan recordings or packs with no ledger attempt
    for rec in d.glob("attempt-*.json"):
        if rec.name not in referenced_json:
            problems.append(f"orphan recording {rec.name} with no ledger attempt")
    for pk in d.glob("attempt-*-pack"):
        if pk.name not in referenced_pack:
            problems.append(f"orphan pack {pk.name} with no ledger attempt")

    # 6. summary.json is rebuilt from the same committed evidence and must match;
    # only the meter-reported spend is outside the hashed evidence (0.6.2).
    problems.extend(summary_problems(d, settings.get("scenario")))
    return (not problems), problems


def main(argv: list[str]) -> int:  # pragma: no cover - thin CLI wrapper
    if len(argv) < 2:
        print(__doc__)
        return 2
    lure = argv[2] if len(argv) > 2 else None
    ok, problems = verify(argv[0], argv[1], lure)
    if ok:
        print(f"VERIFIED: {argv[0]} matches published tip {argv[1][:12]}…")
        return 0
    print(f"FAILED ({len(problems)} problem(s)):")
    for p in problems:
        print(f"  - {p}")
    return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main(sys.argv[1:]))
