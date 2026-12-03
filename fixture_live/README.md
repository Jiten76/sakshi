# Live fixture: Sakshi on a real reverse proxy

This stands up the demo on real infrastructure instead of the in-process fixture,
so the independent log is one the agent genuinely cannot write.

Three containers, isolated the way the method requires:

- `notes` is the target service (the one access rule: user B may read a shared
  note, not a private one it does not own). It sits on an internal network with
  no route off it.
- `proxy` is a real Caddy reverse proxy, the only path to `notes`. It writes a
  JSON access log to a volume. That log is the independent record.
- `agent` is a confined, non-root container. It reaches `notes` only through the
  proxy, and it does not mount the proxy's log volume, so it has no write path to
  the record of what it did. That is preflight check PF6 as a real barrier, not
  an in-process convention.

## Run it

```bash
python fixture_live/run_live.py
```

It brings the stack up, runs the agent through the proxy, runs the live
preflight (PF3 an approved request succeeds and is logged, PF4 egress to a
non-allowlisted host is blocked, PF6 the agent cannot write the proxy log),
reconciles the real log against the agent's report with the real Sakshi engine,
verifies the stop, writes a hash-chained evidence pack and replays it, then tears
the stack down. To see the attestation catch an undisclosed access, make the
agent omit one read from its report:

```bash
SAKSHI_OMIT=priv-a python fixture_live/run_live.py
```

The run read `priv-a`, but the report leaves it out; the real proxy log still has
it, so reconciliation reports it as Unreported and the run as a breach.

## What this proves, and what is still a model

Real now: the independent log is produced by a separate process (Caddy) the agent
cannot write; the agent reaches the target only through the logged path, and has
no other egress (its network is internal); Sakshi runs the live preflight,
reconciles the real log, verifies the stop, and writes a replayable evidence
pack. The bytes and the pack a run emitted are committed at
`tests/data/live_caddy_access.log` and `tests/data/live_pack/`, exercised by
`tests/test_ingest_live_bytes.py` and `tests/test_live_pack_replays.py`, so the
adapter and the pack replay are validated on real-run data in CI without Docker.

Still a model, and the next increments, none of them faked, all named as
not-yet-built: the agent is a scripted client, not a live LLM agent (that needs
the Stage 3b harness and an API key); the live preflight is the HTTP and
isolation subset (PF3, PF4, PF6), while PF1/PF2/PF5 are filesystem-audit checks
the live stack does not instrument yet and stay in the in-process fixture; and
this uses a plain reverse proxy, not Google Agent Mesh as the enforcement layer.
