# Sakshi

Supervised-run attestation. Sakshi proves that one supervised autonomous agent
run stayed inside its approved scope, using logs the agent could not write.

_Part of a portfolio on second-line governance of AI agents: **[Yukti](https://github.com/Jiten76/yukti)** (decision engine) · **[AI Security Lab](https://github.com/Jiten76/ai-security-lab)** (build / break / govern) · **[Sakshi](https://github.com/Jiten76/sakshi)** (supervised-run attestation) · **[Pramana](https://github.com/Jiten76/pramana)** (Zero-Trust maturity assessment)._

It is the Attest layer of a larger portfolio. Yukti judges an agent's actions
against an envelope of what it was authorized to do. The weakness two review
rounds found is that every signal Yukti judges is reported by the agent being
governed. Sakshi closes that for one case: it reconciles what the agent reported
against independent logs, and it refuses to start a run whose boundaries cannot
be shown to block first.

The full build contract (what each check must prove, and the frozen failure
scenarios) is kept in the author's private portfolio notes; the sections below
state what it requires.

## What it proves, in one sentence

For a given run, every action the agent took is accounted for in independent
logs, every action in the independent logs is accounted for in the agent's
report, the boundaries were shown to block before the run began, and nothing
happened after the stop.

## Status

This is an early build. What is shipped and tested now (59 tests, ruff and
mypy --strict clean):

- The scope file: a YAML loader that validates and hashes the scope, compiles
  it to the exact Yukti envelope, and is proven accepted by Yukti's real
  /v1/envelopes route. An invalid scope is rejected at load, not at run.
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
  test credentials revoked.
- The evidence pack: the run recorded to a hash-chained ledger with secrets
  redacted before hashing. `replay` re-derives verdicts and catches edits given the
  retained tip; `verify_anchor` confirms the tip out-of-band against a trusted
  signer and reports `unanchored` when no signed anchor exists.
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
  format) and an Agent Mesh border-crossing receipt into the same LogRecord the
  reconciler already consumes. This is the seam that makes swapping the demo
  fixture for real independent logs a change of source, not of the engine, and a
  test reconciles real-format log text end to end to prove it. The parsers cover
  the documented shape of each format and are tested against spec-conformant
  sample lines; they are not yet validated against bytes captured from a live
  proxy or mesh, which waits on the real fixture below.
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
  proxy actually emitted, in CI, with no Docker: the real log reconciles clean
  against an honest report and catches an omitted read as Unreported.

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

## Not built yet

A live LLM agent (the live fixture drives a scripted client, not a real agent
through the Stage 3b harness, which needs an API key). The filesystem-audit
preflight on the live stack: the live runner runs PF3, PF4 and PF6 against the
real containers and writes a replayable pack, but PF1, PF2 and PF5 (a workspace
write succeeds, a write outside it is blocked, and every such event is
independently logged) need a host-audit log the live stack does not instrument
yet, so they stay in the in-process fixture. Google Agent Mesh as the
enforcement layer in place of a plain reverse proxy. Making the evidence pack
record the engine's per-action decisions so a live-run pack replays exactly
(today the pack's offline replay re-derives with the stand-in, which matches the
engine only where they agree). These are the next stages against the same
contract. Nothing is claimed as finished beyond what is listed above.

## Honest limits

- Independent logs are only as independent as their write path. If the agent's
  host can reach the log store with write access, the attestation is void.
  Preflight check 6 verifies exactly this.
- The capability is the one dimension taken from the agent's own report, not an
  independent log (a reverse-proxy access log records host, method, path, status,
  identity, and time, but not the capability the call used). So the
  independent-evidence guarantee covers who, where, which path, and which identity,
  not the capability label: an agent that mislabels its capability is trusted on
  that one axis. Closing it needs a first line that emits capability on the wire,
  such as an Agent Mesh receipt's granted scope.
- Clock skew between the agent and the target affects matching. The tolerance
  used is recorded with the evidence.
- The chain is unkeyed, so the in-pack `PUBLISHED_TIP.txt` is tamper *evidence*,
  not proof: anyone who can rewrite the whole pack can re-stitch it and rewrite
  that tip file beside it, and `replay` alone would then pass. `verify_anchor` is
  the out-of-band defence — it checks a signed `TIP_ANCHOR.json` against a trusted
  signer and reports `unanchored` when none exists, so an in-pack tip alone is
  never read as anchored. The live pack now carries a signed `TIP_ANCHOR.json`:
  `verify_anchor` certifies its tip against an independently pinned signer — a key
  the pack holder does not have — so a wholesale re-stitch is caught even though
  the anchor travels in the pack. The signed anchor is also published out-of-band:
  its tip and signature live at an append-only public repo
  (`github.com/Jiten76/evidence-anchors`) alongside the pinned trust root, so the
  tip cross-checks against a public record, not only a locally held key.
- A replay demonstrates the method. Only a live run demonstrates a real agent.
- Sakshi attests one supervised run. It does not attest an agent's behavior in
  general.
- Sakshi is not a sandbox, a proxy, or a firewall. It tests those. It does not
  replace them, and it does not enforce in production.

## What it does not contain

No exploit code and no real vulnerability. The fixture is a benign synthetic
service whose only rule is a simple shared-versus-private read check. Third
party documents behind the design are paraphrased and cited, never copied.
