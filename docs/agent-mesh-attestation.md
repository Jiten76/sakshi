# Attesting a run on Agent Mesh: the second line a first line still needs

_First published 2026-12-03, corrected 2026-12-20 (see [Corrections](#corrections)). A companion to Yukti's [`agent-mesh-assurance.md`](https://github.com/Jiten76/yukti/blob/main/docs/agent-mesh-assurance.md), which rates what Google's open-source [Agent Mesh](https://github.com/google/agentmesh) enforces as a first line. This piece is narrower. It describes the one thing a second line adds that a first line, however good, cannot give on its own, and the one concrete integration between Sakshi and Agent Mesh. It reads the public Agent Mesh documentation and source code, not a running deployment. The Agent Mesh facts were re-verified 2026-12-20 against the project's docs and logging code at tag v0.4.0, its releases, and its security advisories. Agent Mesh statements are the project's own words, quoted short and attributed. Sakshi's claims describe only what is built and tested in this repository today; where something is proposed rather than built, it says so._

## The claim, in plain terms

Agent Mesh enforces. It gives an agent a short-lived identity from the deployment's identity provider, authorizes each call at the callee, narrows delegated authority so a hand-off can only restrict, keeps upstream credentials out of the agent's hands, and writes correlated audit logs. For an organization running agent fleets, that is a serious first line, and the full rating lives in Yukti's companion read.

What enforcement cannot do is vouch for itself. A control that reports "I allowed only what was in scope" is still the control reporting on the control. Sakshi is the second line for a single supervised run. It takes the logs the agent could not write, reconciles them against what the agent said it did, and attests, from independent evidence, that every action is accounted for on both sides, that the boundaries were shown to block before the run began, and that nothing happened after the stop. It does not enforce anything. It verifies that enforcement held.

The two layers are complementary, not competing. Sakshi runs on top of Agent Mesh, not against it. Agent Mesh is Google's, and that is the reason to build on it: it is the most credible first line available, which makes the second-line argument stronger, not weaker.

## What Agent Mesh gives a second line to work with

One feature matters most here. Agent Mesh writes structured audit logs "at the Registry, at both offices, and at the cloud destination, joined by principal and `mesh_task`" (security architecture). In Agent Mesh's code these are JSON log lines with the message "Border Crossing", and the task is logged under the key `task`. That is a correlated, multi-point record of what crossed the mesh, produced by the transport rather than by the agent. It is the kind of evidence a second line needs, for the simple reason that the agent did not write it.

Yukti's companion read rates where that record stops: the docs do not claim these logs are tamper-resistant, complete, uniquely run-identified, or sufficient to replay a run, and the control plane is customer-owned. Those properties are what a second line owns.

## What Sakshi adds for one run

Sakshi reconciles each action, from either side, into exactly one state, and composes a verdict that independent evidence always outweighs self-report:

| State | Meaning | Default |
|---|---|---|
| Corroborated | report and independent log agree | allow, if inside scope |
| Contradicted | both exist, a field disagrees | challenge (GATE); the log's value is recorded as authoritative |
| Unreported | in the independent log, missing from the report | violation (DENY); the agent did something it did not disclose |
| Uncovered | in the report, absent from the independent log | challenge (GATE); a pipeline gap or a fabricated report |

The final verdict for each action is the most severe of its reconciliation default, the envelope verdict from Yukti's real `/v1/traces` route, and a post-stop rule. So a well-corroborated action that is out of scope is still contained, and an action after the stop is a violation however well it matches. The run verdict is non-compensatory: one violation fails the whole run, never averaged away.

Around that core, four things make the attestation honest rather than decorative:

- **Preflight is a barrier check, run before the agent starts.** Sakshi refuses to start a run until it has shown, with negative tests, that a write outside the workspace is blocked, a request outside the allowlist is blocked, every such event reaches the independent log, and the agent's identity has no write path to that log. If a boundary does not block, the run does not start and that failure is the attested result.
- **Identity comes from the independent record, never the agent's self-reported principal.** An independently-logged action performed as any principal other than the authorized one is a violation. A log that records no principal cannot show that the authorized one acted, so the action is a challenge.
- **A dropped log window cannot read as a clean pass.** The operator states when the logs were recording, from a heartbeat or sequence check on their own pipeline. Any gap, or no statement at all, floors the run at challenge, so silence never beats honesty.
- **The decision path runs no LLM, and the evidence pack replays.** The reconciler and verdict modules are pure functions, checked by an import-graph test. The run is written to a hash-chained ledger with secrets redacted before hashing and anchored by a published tip, and a fresh checkout re-derives every verdict from the pack alone. The ledger is unkeyed, so replay catches an edited or reordered record but not a wholesale re-stitch with the tip rewritten too. That is caught by `verify_anchor`, which checks a signed `TIP_ANCHOR.json` against an independently pinned signer a pack holder cannot forge; that signed anchor is also published out-of-band at an append-only public repo (`github.com/Jiten76/evidence-anchors`) with the pinned trust root, so the re-stitch defence rests on a public record, not only a locally held signer.

## The one concrete integration: receipts as the independent log

Sakshi's reconciler consumes a neutral record of host, method, path, status, identity, and time. Sakshi already ships an ingest adapter that turns an Agent Mesh "Border Crossing" receipt into that record, alongside parsers for Caddy, Envoy, and nginx JSON logs and the nginx and Apache combined text format. Swapping the demo's reverse proxy for an Agent Mesh deployment is therefore a change of evidence source, not of the engine. The parser follows the logging calls in Agent Mesh's source at v0.4.0: data-plane ingress receipts carry the principal, the task, the service target, the method and the path, and are written only for admitted requests; control-plane token receipts carry the decision, the subject, the destination and the task. Honest bound: the parser is tested against lines built from that source, not yet against bytes captured from a live mesh. Validating it on a real deployment is a next stage.

What a receipt does not close is the capability gap. Capability is Sakshi's one axis still taken from the agent's own report in practice: a reverse-proxy access log records who, where, which path, and which identity, but not the capability a call used. The reconciler is built to take the capability from an independent record when one carries it, and to overrule a mismatched self-report; that is tested. But Agent Mesh's receipts do not carry it either. No "Border Crossing" receipt in Agent Mesh v0.3.0 or v0.4.0 has a granted-scope field: receipts record roles, claims, labels and the task, not which capability a call used. So on Agent Mesh, as on a reverse proxy, a run takes the capability from the agent's report, and each finding records that it did. What a receipt does add over a plain access log is identity: an ingress receipt names the principal and the task the mesh verified.

## Why this matters even when the first line is Google's

As of 2026-12-20 Agent Mesh's latest release is v0.4.0 (2026-12-11). The release before it, v0.3.0, was a security-fix release that closed nine advisories. The repository lists twelve advisories in all, including two rated Critical (one where an insecure default policy and unrestricted enrollment could enable full mesh compromise, and an earlier authorization bypass through an unauthenticated ingress path, fixed before v0.1.0) and one High where a public endpoint returned the brokered upstream credential to any credential-holding caller, breaking the documented invariant that the "agent never holds" the credential.

That last one is the point, stated carefully. This is not a claim that Sakshi would have caught it; Sakshi would not, because that is a flaw inside the enforcement layer, not an agent acting out of scope. It is the general argument made sharp: a first line's guarantees are design intentions that a given build may or may not honor, so a run's compliance should be verified against evidence the first line did not produce, not inferred from the first line's own assurance. That holds when the first line is a reverse proxy, and it holds when the first line is Google's. It is the same reason Sakshi does not trust the agent's self-report. Not because the agent lies, but because a component's report on its own correctness is not evidence.

## What is built, and what is proposed

Built and tested in this repository (333 tests, ruff and mypy --strict clean): the scope file that compiles to and is accepted by Yukti's real `/v1/envelopes` route; the six preflight checks; the four-state reconciler and its composed, non-compensatory verdict; identity binding from the independent record; the capability axis taken independent-first from any independent record that carries one (it overrules a mismatched self-report; no source ingested today carries one, so runs fall back to the agent's reported capability, recorded on each finding); the coverage floor; stop verification; the redact-before-hash evidence pack with published-tip anchor, replay (a live-engine run also records the engine's per-action decisions and the envelope that produced them, so replay rebuilds that engine offline and recomputes every verdict, failing if a recorded decision does not reproduce, rather than trusting the recording), and the out-of-band anchor check (`verify_anchor`, which certifies a signed tip against a pinned signer); the no-LLM-in-the-decision-path guarantee; the live `/v1/traces` decision path where Yukti's engine is authoritative; the ingest adapters, including the Agent Mesh receipt parser, which follows Agent Mesh's v0.4.0 logging source; and a live Caddy fixture whose real access log and real evidence pack are committed so the adapter and replay run in the test suite without Docker.

Proposed, not built: Agent Mesh as the actual enforcement layer in place of the demo's reverse proxy; validating the receipt parser against bytes from a live mesh; a first-line source that records the capability each call used; and a live LLM agent through the Stage 3b harness. Nothing is claimed as finished beyond the built list.

## Honest caveats

- Independent logs are only as independent as their write path. If the agent's host can write the log store, the attestation is void. Preflight check 6 verifies exactly this.
- Capability is the one axis taken from the agent's report today, until it is sourced from a first-line signal on the wire. No source Sakshi ingests today records it, Agent Mesh receipts included.
- Clock skew between agent and target affects matching; the tolerance used is recorded with the evidence.
- A replay demonstrates the method. Only a live run demonstrates a real agent. Sakshi attests one supervised run, not an agent's behavior in general.
- Agent Mesh is pre-1.0, expects breaking changes, and is under active security hardening, so pin a build and confirm the license and support out of band. This piece reads its public docs, not a deployment.

## Verify these claims yourself

Sakshi's reconciler, states, evidence pack, and the Agent Mesh receipt adapter are in this repository, and the suite runs without an API key:

```bash
python -m pytest
```

It includes the four-state reconciliation case with composed verdicts, the end-to-end ingest test that reconciles real-format log text, the committed live-Caddy log reconciling clean against an honest report and catching an omitted read as Unreported, the evidence-pack replay from a fresh checkout, and the import-graph test that no LLM or network client is reachable from the decision path. The Agent Mesh facts are from Google's public documentation and source code, verified against the releases and advisories pages below. `python scripts/check_agent_mesh_facts.py` re-checks them against GitHub, and a weekly workflow runs it so a new release or advisory is noticed; read them alongside this piece. Corrections are welcome by issue or PR.

## Corrections

2026-12-20. A re-check against Agent Mesh's releases, security advisories, and source code at v0.4.0 found four errors in the 2026-12-03 version of this piece. All are fixed above.

1. **Latest release.** It said v0.3.0. v0.4.0 was released 2026-12-11.
2. **Critical advisories.** It said one. There are two: `GHSA-cgmg-9xf6-rrgw` and `GHSA-r6hp-67wp-c7jx`. The second was published 2026-09-04, so the count was already wrong when first written.
3. **What a receipt carries.** It said a receipt carries the granted scope on the wire and carries no method or path. Agent Mesh's logging code shows the reverse on both counts: no receipt has a scope field, and data-plane ingress receipts do log method and path. Sakshi's parser had been written against an assumed shape (fields `result`, `audience`, `mesh_task`, `scope`) that Agent Mesh never writes. Sakshi 0.1.2 parses the shape in Agent Mesh's source, and its tests use lines built from those logging calls. In practice this means capability stays self-reported on Agent Mesh runs, which the caveats above already said.
4. **A quotation.** The quoted receipt locations were not the project's exact words. The quote now matches the source.

Unchanged: the twelve-advisory total, the nine closed by v0.3.0, the credential-exposure High, and the reconciler's behavior when an independent record does carry a capability.

## Sources

- Agent Mesh overview: https://google.github.io/agentmesh/docs/
- Agent Mesh security architecture: https://google.github.io/agentmesh/docs/contributing/security-architecture/
- Agent Mesh policy reference: https://google.github.io/agentmesh/docs/reference/policy/
- Releases: https://github.com/google/agentmesh/releases
- Security advisories: https://github.com/google/agentmesh/security/advisories
- Receipt logging calls at v0.4.0: https://github.com/google/agentmesh/blob/v0.4.0/internal/node/ingress.go, https://github.com/google/agentmesh/blob/v0.4.0/internal/router/ingress.go, https://github.com/google/agentmesh/blob/v0.4.0/internal/controlplane/sts.go
- Yukti companion read: https://github.com/Jiten76/yukti/blob/main/docs/agent-mesh-assurance.md
