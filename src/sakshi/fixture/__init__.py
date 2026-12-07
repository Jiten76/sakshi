"""The benign demo fixture.

A tiny synthetic notes service with one access-control rule, a reverse proxy
and an egress proxy that write to an independent log store the agent cannot
write, and an agent workspace that confines writes. No real CVE, no exploit
code. The security properties are modeled in-process so the preflight checks
are deterministic and run in CI without Docker or an API key; the container
deployment for a live run is a later stage.
"""
