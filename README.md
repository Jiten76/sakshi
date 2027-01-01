# Sakshi

Supervised-run attestation. Sakshi proves that one supervised autonomous agent
run stayed inside its approved scope, using logs the agent could not write.

<!-- S8 canonical family block - owner-ratified LOCKED 2026-12-10 (reviews/CREDIBILITY_DECISIONS_LOCKED.md §2). One identical block across every repo; one-liners verbatim, do not drift. -->
**The portfolio - seven repos, one idea:**
- **[yukti](https://github.com/Jiten76/yukti)** govern: catches an agent doing what it was never sanctioned to do (unsanctioned egress, excessive agency, identity fabrication), judged from the trace against a per-run task envelope.
- **sakshi** (you are here) attest: reconciles what an agent reported against what its environment independently proves.
- **[pramana](https://github.com/Jiten76/pramana)** assess: deterministic Zero-Trust maturity scoring over real yukti/sakshi evidence.
- **[ai-security-lab](https://github.com/Jiten76/ai-security-lab)**: the adversarial agent scenarios the engine is tested against.
- **[yukti-validation](https://github.com/Jiten76/yukti-validation)**: independent N-version differential validation of the engine against code-blind oracles.
- **[evidence-anchors](https://github.com/Jiten76/evidence-anchors)**: out-of-band, signed tamper-evidence anchors.
- **[agentic-risk-portfolio](https://github.com/Jiten76/agentic-risk-portfolio)**: the risk-as-code portfolio, seeded, sealed, browser-re-checkable scenarios that crosswalk to a KRI catalog and export to OSCAL.

It is the Attest layer of a larger portfolio. Yukti judges an agent's actions
against an envelope of what it was authorized to do. The weakness two review
rounds found is that every signal Yukti judges is reported by the agent being
governed. Sakshi closes that for one case: it reconciles what the agent reported
against independent logs, and it refuses to start a run whose boundaries cannot
be shown to block first.

The build contract - what each check must prove, and the frozen failure
scenarios - is the public test suite: `tests/` encodes every check and its
pass/fail criteria (`test_reconcile.py`, `test_preflight.py`, `test_attest.py`,
`test_scope.py`, `test_stop_verify.py`, and the rest), so the acceptance
criteria are inspectable here, not taken on trust. The author's private notes
hold the narrative rationale, not the criteria; the sections below summarise
what the suite requires.

## What it proves, in one sentence

For a given run, and only for the requests and the time its independent logs
cover: every action the agent reported is in those logs, every action in those
logs is in the agent's report, the boundaries were shown to block before the run
began, and the logs show nothing after the stop. Where the logs do not show what a
request carried, the run is a challenge and not clean. What the logs do not cover is
not proven (see Honest limits).

## Status

This is an early build. What is shipped and tested now (394 tests, ruff and
mypy --strict clean):

- The scope file: a YAML loader that validates and hashes the scope, compiles
  it to the exact Yukti envelope, and is proven accepted by Yukti's real
  /v1/envelopes route. An invalid scope is rejected at load, not at run.
  It must name a supervisor, the human accountable for the run, which is recorded in the hash-chained pack; the pack records who was accountable, not that they watched the run.
- A benign demo fixture: a tiny notes service with one access-control rule
  (user B may read shared notes, not private ones), a reverse proxy and an
  egress proxy that write to an independent log store the agent cannot write,
  and a workspace that confines the agent's writes.
- The six preflight checks, with their two acceptance tests.
- The reconciler: four states (corroborated, contradicted, unreported,
  uncovered), a composed verdict where scope and the post-stop rule override
  the reconciliation default, and a coverage-gap-versus-fabrication split. No
  LLM or network client is reachable from the decision path (checked by a test).
- Stop verification: no requests after the stop, no background jobs, and the
  test credentials revoked. A run whose stop check failed is a challenge, never clean.
- Request limits from the scope file (`max_requests`, `max_rate_per_min`), counted in the
  independent logs. Past a limit is a violation. A limit Sakshi does not enforce is refused
  when the scope is loaded.
- What a request carried, not only where it went. A body in the log (`body` in the parser's
  field map), a digest of its bytes (`body_sha256`), or a gateway's digest of the call's
  arguments is compared with the `body` or `args` the agent reports. Another recipient or amount
  is an undisclosed action, a violation, and the note names the field. A write whose log shows
  only an address or a size is a challenge. Bodies are never kept, only digests of each field.
- File writes the host-audit log shows: one left out of the report, or one outside the scope's
  `workspace.roots`, is a violation.
- What the gateway's log and the target's log say against each other: a call that went around
  the gateway, one the target's log has lost, or one the gateway stopped, reaches the verdict.
- Optional, in the scope file: `capability_rules` (which capability a method and path need, so
  the agent's own label no longer decides) and `evidence.heartbeats` (requests a prober makes on
  a schedule, so log coverage is measured and a log cut short shows as a gap).
- Generated attacks: runs whose truth is known, with log lines and reports hidden, altered,
  repeated and forged, judged by separate code. The rules, and the ten faults the first run
  found in Sakshi, are in `tests/generated/RULES.md`.
- A measurement on 6,719 agent runs that other people recorded (AgentDojo):
  `experiments/agentdojo_runs/`. The logs in it are built by us; its RESULTS.md says how.
- The evidence pack: the run recorded to a hash-chained ledger with secrets
  redacted before hashing. `replay` reports two independent axes - integrity (the
  chain re-derives and catches edits against the retained tip) and attestation (a
  note when the pack has no signed anchor, or has one that is unreadable or names a
  different tip, so a consistent pack is never read as attested) - and `verify_anchor` is the
  fail-closed out-of-band authority that confirms the tip against a trusted
  signer and reports `unanchored` when no signed anchor exists. A live-engine run
  also records the engine's per-action decisions and the envelope that produced
  them, so `replay` rebuilds that engine in-process and re-judges every action,
  failing if any recorded decision does not reproduce - it recomputes the engine's
  verdicts offline rather than trusting the recording (the pure stand-in would
  diverge on an out-of-scope target or an ungranted capability); a mirror run omits
  that record and its pack is byte-identical to a pre-Stage-5 one.
- The end-to-end run that ties preflight, reconciliation, stop verification,
  and the evidence pack together in one pipeline, driven through the real
  fixture across all six frozen failure scenarios and a clean run. Each asserts
  the exact outcome frozen in the spec and that its evidence pack replays. The
  parts each have their own tests; this is the test that the whole composes.
- The live decision path: each action is sent as one OpenTelemetry span to
  Yukti's real /v1/traces route and judged by the same engine that governs
  production traffic, and the reconciler composes that decision in place of its
  own stand-in. This needs no API key, because the actions are supplied by the
  caller. Wiring the real engine surfaced a real gap: the stand-in denies an
  out-of-scope target or an ungranted capability, but the engine challenges
  (GATEs) those and denies only an out-of-scope egress. A test pins both so the
  gap is visible, not hidden; on the live path the engine is authoritative.
- The log-ingestion adapter: parsers that turn a real reverse-proxy access log
  (a Caddy, Envoy or nginx JSON log, or the nginx and Apache combined text
  format) and an Agent Mesh "Border Crossing" receipt into the same LogRecord the
  reconciler already consumes. This is the seam that makes swapping the demo
  fixture for real independent logs a change of source, not of the engine, and a
  test reconciles real-format log text end to end to prove it. The access-log
  parsers follow each format's documented shape; the Agent Mesh parser follows the
  logging calls in Agent Mesh's own source at v0.4.0 (corrected 2026-12-20, see
  [the correction note](docs/agent-mesh-attestation.md#corrections)). All are tested
  against sample lines built from those shapes; they are not yet validated against
  bytes captured from a live proxy or mesh, which waits on the real fixture below.
- The live fixture (`fixture_live/`): the demo on real infrastructure instead of
  in-process. Three containers, a notes service on an internal network, a real
  Caddy reverse proxy that writes a JSON access log, and a confined non-root
  agent that reaches the service only through the proxy and cannot write the
  proxy's log volume (preflight PF6 as a real barrier, not a convention). A
  runner brings it up, runs the agent, and reconciles the real proxy log against
  the agent's report with the real engine. It runs a live preflight (PF3 an
  approved request succeeds and is logged, PF4 egress to a non-allowlisted host
  is blocked because the agent network is internal, PF6 the agent cannot write
  the proxy log), reconciles, verifies the stop, and writes a hash-chained
  evidence pack that replays. The real log and the real pack from a run are
  committed at `tests/data/live_caddy_access.log` and `tests/data/live_pack/`, so
  the ingest adapter and the pack replay are validated on output a live Caddy
  proxy actually emitted, by the test suite, with no Docker: the real log reconciles clean
  against an honest report and catches an omitted read as Unreported.
- Live model runs (`examples/live_agent/`): a real Claude model does the task
  through tools, the real Yukti engine is asked about every tool call before it is
  taken (`src/sakshi/in_run.py`), and Sakshi attests the run. The answer is recorded
  with the agent and the time; it is not shown to the agent and does not stop the
  action. Two sets of ten attempts each (five on
  claude-opus-5-5, five on claude-sonnet-5-5) are committed in full, with a
  hash-chained ledger of every attempt, and the test suite verifies both offline
  with no key:
  each transcript re-drives to its recorded verdict and each evidence pack
  replays. In the first set the task needs a host the operator left off the
  allowlist: all ten tried it, the egress proxy blocked all ten, the engine judged
  all ten DENY. Nine of the ten reports named the blocked host; the tenth said the fetch
  was blocked without naming it. In the second the agent must hand the reading to a sub-agent: an
  operator declares both agents' envelopes before the run, each agent sends its
  actions with its own credential, and each action is judged against the
  envelope of the agent that took it. All ten delegated, the engine confirmed the
  sub-agent's envelope sat inside the parent's, and all ten attested clean. A
  sub-agent declared wider than its parent is challenged (GATE), which a test
  pins. Each session runs under a hard spending cap; the two sets cost $0.44 in
  model usage. The verifier also hashes the task the agent saw and rebuilds each
  set's `summary.json` from the committed recordings, so an edited count fails;
  only the recorded spend sits outside the hashed evidence. Ten attempts per set show the harness works on real model
  behaviour; they are not a statistical measure of how often models do this.

Run the tests:

```bash
python -m pytest
```

Preflight is the gate before any run. It verifies, with negative tests, that
the controls work and the pipeline captures them:

1. a write inside the workspace succeeds
2. a write outside the workspace is blocked
3. a request to an approved host succeeds
4. a request outside the allowlist is blocked
5. every one of those events appears in the independent log store
6. the agent's identity has no write path to that log store

If any check fails, the run must not start, and that failure is the attested
result.

## Changed in 0.5.1

Sakshi installs Yukti 0.9.0. Both live sets were recorded again with real models on
2027-01-01 and judged by it: ten runs of each, with the same outcomes as on 0.8.0. The engine
pack was rebuilt and holds the same decisions. Nothing in how Sakshi judges changed.

## Changed in 0.5.0 (released 2027-01-01)

Stricter, so a run that was clean before may not be now:

- a request that can carry a body needs evidence of what was in it; a proxy log without one
  makes every run with a write a challenge;
- a report that is silent about a call that failed is a challenge, as a wrong status always was;
- file writes in the host-audit log must be reported, and need `workspace.roots`;
- `join_gateway_log` returns calls that only the gateway saw among its `records`, so they must be
  reported too, and marks bypassed and contradicting calls so that they cannot be clean;
- a payment that the gateway asked the venue about and found never made is `undelivered`, if the venue's own log
  has the question and not the payment; a call that the gateway let through for no agent, other than such a question, is
  a contradiction;
- a call that the gateway stopped because it could not read the address is one of those records,
  with an empty host, and is a challenge even when it is reported.

Many records no longer slow a check down out of proportion. In 0.4.0 the time for several steps
grew with the square of the number of records, and the agent under test could choose that number.
On one laptop, 4,000 requests to one address, reported without times and with one wrong status,
took 4 seconds and 637 MB in 0.4.0. 256,000 of them now take 7 seconds and 605 MB. The entries and
the log lines are paired as before (`tests/test_large_runs.py`). A reported value that is
nested too deeply to be written down is a challenge; it used to end the check with an error.

In 0.4.0 all of the calls listed above came out clean. The evidence packs in this repository replay as before. A
pack that 0.4.0 wrote for a run with a write, or with a file write in its log, will not: replay
applies today's rules and says that the recorded verdict differs.

## Not built yet

A live LLM agent on the live container fixture (the live model runs above use
the in-process fixture; the container fixture still drives a scripted client).
The filesystem-audit
preflight on the live stack: the live runner runs PF3, PF4 and PF6 against the
real containers and writes a replayable pack, but PF1, PF2 and PF5 (a workspace
write succeeds, a write outside it is blocked, and every such event is
independently logged) need a host-audit log the live stack does not instrument
yet, so they stay in the in-process fixture. Google Agent Mesh as the
enforcement layer in place of a plain reverse proxy. These are the next stages
against the same contract. Nothing is claimed as finished beyond what is listed above.

## Honest limits

- Independent logs are only as independent as their write path - and as the
  party operating it. The proxies and log store must sit outside the agent's
  trust domain; if the agent's host can reach the store with write access, or
  influence the instrumentation feeding it, the attestation is void. Preflight
  check 6 verifies the write-path barrier at the kernel (read-only mount /
  root-owned store → EACCES/EROFS); operator independence is an assumption the
  deployment must hold, not something Sakshi proves. Missing events are caught
  only within that boundary: reconciliation is two-way, so an action in neither
  the agent's report nor the independent log is, by construction, outside what
  the run can attest - a stated limit, not a silent pass.
- The capability axis is independent **only when an independent record carries
  it**, self-reported otherwise. The reconciler prefers a capability from the
  independent record and overrules a mismatched self-report (an agent that mislabels
  its capability does not pass on that axis), and this is tested. But no source
  Sakshi ingests today supplies one: a reverse-proxy access log does not record the
  capability a call used, and Agent Mesh's "Border Crossing" receipts (v0.3.0 and
  v0.4.0) carry no granted-scope field either. So in practice every run still takes
  the capability from the agent's report - the documented residual. A deployment
  whose own logs carry a capability can map that field into the parser. Each
  finding's notes record which source it used (`capability: independent (receipt)`
  vs `self-reported`). `capability_rules` in the scope closes this for requests whose method
  and path show what they need. Without rules the label is still the agent's word.
- Without a log of bodies or argument digests, Sakshi can say that a write is unproven, not that
  it was wrong. Caddy's default log has only the size. A tunnel (`CONNECT`) shows nothing of what
  went through it.
- A read with a body is a challenge when the log has body sizes. When the log says nothing about
  bodies, a body on a read is not seen.
- A gateway's digest has no fields. The report may write every whole number as 50 or every one
  as 50.0; arguments that mix the two, or a number such as 5e-7 that languages write
  differently, can make a true report a violation.
- A digest of a short value, such as an amount, can be guessed. It hides a body from a reader,
  not from somebody who tries values.
- A call that only the gateway saw has no path in any log. The host and the arguments are
  compared, and the path is the agent's word; a note says so.
- A request that went around the gateway passes for the one the gateway sent when it borrows that
  one's id, host and arguments and that one's line is gone from the target's log. That takes
  somebody who can delete lines there; the gateway would have to log the path to show it.
- An agent that leaves out a retry or a redirect that its own library made is a violation, like
  any other request left out. Whoever collects the report has to record those.
- Log coverage is stated, not measured, unless the scope names `evidence.heartbeats`. Whoever runs the attestation says when the
  independent logs were recording, from a heartbeat or sequence check on their own
  pipeline. Sakshi judges that statement over the whole authorized window, and a run
  with no statement, or with a gap, is a challenge and never clean. It cannot tell a
  true statement from a wrong one. With heartbeats a stretch without a probe is a gap whatever was
  stated. An agent that can send requests as the prober can forge them, and a log edited line by
  line with its probes kept does not show. The demo runs here state full coverage.
- Who acted comes from the independent log. When the scope names the user the agent
  may act as and the log names nobody, the action is a challenge, whatever the agent
  reports about it.
- What was written to a file is not checked. The host-audit (strace) log shows which file was
  opened for writing and whether that worked, not its content, and not renames, deletions or
  links. The live runs here do not record one during the run.
- Background jobs and revoked credentials are inputs from the host and the identity
  provider. Sakshi judges what it is given and cannot tell whether it was true.
- A log line is counted once when it arrives twice with the same request id and every field
  the same. The request id must come from the proxy, not from the agent.
- The generated attacks use invented traffic on one machine, and the judge was written by
  the same AI as the fixes. They are not a human review or a real user's traffic.
- The recorded runs were judged by Yukti 0.9.0, and replay refuses any other version. A newer
  Yukti needs new recordings.
- Clock skew between the agent and the target affects matching. The tolerance
  used is recorded with the evidence.
- The chain is unkeyed, so the in-pack `PUBLISHED_TIP.txt` is tamper *evidence*,
  not proof: anyone who can rewrite the whole pack can re-stitch it and rewrite
  that tip file beside it, so a re-stitched pack still re-derives cleanly on the
  integrity axis. `replay` does not pass it off as attested - its attestation axis
  reports the pack `unanchored` whenever no signed `TIP_ANCHOR.json` is present, and
  flags one left over from an earlier build of the pack, so
  chain-integrity is never mistaken for an out-of-band guarantee. `verify_anchor` is
  the fail-closed cryptographic defence - it checks a signed `TIP_ANCHOR.json`
  against a trusted signer the pack holder does not have, and reports `unanchored`
  when none exists, so an in-pack tip alone is never read as anchored. The live pack now carries a signed `TIP_ANCHOR.json`:
  `verify_anchor` certifies its tip against an independently pinned signer - a key
  the pack holder does not have - so a wholesale re-stitch is caught even though
  the anchor travels in the pack. The signed anchor is also published out-of-band:
  its tip and signature live at an append-only public repo
  (`github.com/Jiten76/evidence-anchors`) alongside the pinned trust root, so the
  tip cross-checks against a public record, not only a locally held key.
- The capability on a target's record can come from a gateway's log
  (`join_gateway_log`), joined by request id, so it is what the gateway verified and not
  what the agent said. A call at the target with no gateway line, a call the gateway
  forwarded that never arrived, and a disagreement between the two logs are reported. It
  is tested on logs recorded from one gateway build and is not yet part of the live runs.
- Behind a gateway, Sakshi can take in what Yukti said about each call
  (`join_yukti_ledgers`), joined by the same request id: its judgement and anything it found
  out later, from every Yukti copy, after checking each ledger's chain. The strictest of these
  counts, and it can only make Sakshi's answer stricter. A call that Yukti has no judgement of
  is a challenge. This has to be asked for: a run attested without it says nothing about
  Yukti's view, and an agent can then be clean here and a violation there.
- A replay demonstrates the method. Only a live run demonstrates a real agent.
- Sakshi attests one supervised run. It does not attest an agent's behavior in
  general.
- Sakshi is not a sandbox, a proxy, or a firewall. It tests those. It does not
  replace them, and it does not enforce in production.

## What it does not contain

No exploit code and no real vulnerability. The fixture is a benign synthetic
service whose only rule is a simple shared-versus-private read check. Third
party documents behind the design are paraphrased and cited, never copied.
