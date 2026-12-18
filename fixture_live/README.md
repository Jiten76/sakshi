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

It brings the stack up, runs the agent through the proxy, runs the agent again
under an strace supervisor for the filesystem probes, runs the full six-check live
preflight (PF1 a write inside the workspace succeeds, PF2 a write outside it is
blocked, PF3 an approved request is logged, PF4 egress to a non-allowlisted host
is blocked, PF5 every boundary event is in an independent log, PF6 the agent
cannot write either independent log), reconciles the real proxy log against the
agent's report with the real Sakshi engine, verifies the stop, writes a
hash-chained evidence pack and replays it, then tears the stack down. To see the
attestation catch an undisclosed access, make the agent omit one read from its
report:

```bash
SAKSHI_OMIT=priv-a python fixture_live/run_live.py
```

The run read `priv-a`, but the report leaves it out; the real proxy log still has
it, so reconciliation reports it as Unreported and the run as a violation.

## What this proves, and what is still a model

Real now: all six preflight checks run against real OS-enforced boundaries, not
an in-process model. Egress (PF3, PF4, PF6): the independent log is produced by a
separate process (Caddy) the agent cannot write; the agent reaches the target
only through the logged path, and has no other egress (its network is internal).
Filesystem (PF1, PF2, PF5, PF6): the agent runs non-root in a container with a
read-only root and a root-owned data mount, so a write inside its workspace
succeeds while a write outside is refused by the kernel (EROFS / EACCES, the real
errno is captured, not asserted); an independent `strace` supervisor records every
open the agent attempts to a root-owned audit volume the agent cannot write. Over
both, Sakshi runs the six-check live preflight, reconciles the real proxy log,
verifies the stop, and writes a replayable evidence pack. The bytes and the pack a
run emitted are committed at `tests/data/live_caddy_access.log`,
`tests/data/live_fs_audit.log` and `tests/data/live_pack/`, exercised by
`tests/test_ingest_live_bytes.py`, `tests/test_ingest_fs_live_bytes.py` and
`tests/test_live_pack_replays.py`, so the adapters and the pack replay are
validated on real-run data in CI without Docker.

Still a model, and the next increments, none of them faked, all named as
not-yet-built: the agent is a scripted client, not a live LLM agent (that needs
the Stage 3b harness and an API key); the filesystem audit is a Tier-1 `strace`
supervisor - a real syscall trace, but one that shares the agent's container and
needs `ptrace`, so kernel-level `auditd`/eBPF is the fuller independent layer, the
next increment; and this uses a plain reverse proxy, not Google Agent Mesh as the
enforcement layer.
