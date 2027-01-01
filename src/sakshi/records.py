"""The normalized log record.

Every independent source (a reverse-proxy access log, an egress-proxy log, a
host or cloud audit log, an IdP log) normalizes to this one shape so the
preflight and, later, the reconciler compare like with like. A record is
immutable: the independent store is append-only and nothing rewrites a record
in place.
"""

from __future__ import annotations

from collections.abc import Hashable
from dataclasses import dataclass, field, fields
from typing import Any
from urllib.parse import parse_qsl

# The independent sources Sakshi reads. The demo fixture uses the first three;
# idp_log and cloud_audit_log are named by the portfolio map as the fuller set.
TARGET_ACCESS_LOG = "target_access_log"
EGRESS_PROXY_LOG = "egress_proxy_log"
HOST_AUDIT_LOG = "host_audit_log"
IDP_LOG = "idp_log"
#: A call that only the gateway's own log shows (see ``ingest.join_gateway_log``).
GATEWAY_LOG = "gateway_log"

#: The sources the reconciler and stop-verifier compare on. The host-audit log was left out
#: until 0.5.0: a file write it showed was dropped without a word.
RECONCILED_SOURCES = frozenset(
    {TARGET_ACCESS_LOG, EGRESS_PROXY_LOG, IDP_LOG, GATEWAY_LOG, HOST_AUDIT_LOG}
)

#: Every source name Sakshi knows. A record from any other source is not judged, so a run
#: that has one is a challenge, never clean.
KNOWN_SOURCES = RECONCILED_SOURCES

#: The ones whose lines are requests, for the request limits and the stop check. A file write
#: after the stop is judged by the reconciler.
REQUEST_SOURCES = RECONCILED_SOURCES - {HOST_AUDIT_LOG}

#: A parsed query string: each key maps to its one value, or, when the key repeats
#: (``?m=1&m=ssn_all``), to the list of all its values in the order they were sent.
Query = dict[str, str | list[str]]


def parse_query(raw: str) -> Query:
    """Parse a raw query string, keeping EVERY value of a repeated key.

    A key sent once maps to a plain string, exactly as before repeated keys were
    kept, so a record or pack with only single-value keys serializes the same as it
    always has. A key sent more than once maps to the list of all its values, in the
    order they appear. Blank values are kept. Keeping only the first value would let
    ``?m=1&m=ssn_all`` pass for ``?m=1``: the hidden second value would ride along
    unreported.

    Bytes that are not UTF-8 are kept apart (``surrogateescape``). The usual replacement
    character would make every such value equal, so an agent could send one and report
    another.
    """
    out: dict[str, list[str]] = {}
    for k, v in parse_qsl(raw, keep_blank_values=True, errors="surrogateescape"):
        out.setdefault(k, []).append(v)
    return {k: vs[0] if len(vs) == 1 else vs for k, vs in out.items()}


def query_pairs(query: Any) -> list[tuple[str, str]]:
    """Flatten a parsed query to ``(key, value)`` pairs, one per value sent.

    Accepts the :func:`parse_query` shape, and also a list or tuple of values for any
    key (the shape a report or a replayed pack may carry). Everything is compared as
    a string.
    """
    pairs: list[tuple[str, str]] = []
    for k, v in (query or {}).items():
        values = v if isinstance(v, list | tuple) else [v]
        pairs.extend((str(k), str(x)) for x in values)
    return pairs


@dataclass(frozen=True)
class LogRecord:
    """One event as an independent source recorded it."""

    source: str
    """Which independent log this came from (one of the constants above)."""

    ts: float
    action: str
    """What happened, in Sakshi's vocabulary: http_request, network_egress, fs_write, ..."""

    path: str
    host: str
    status: str
    """Outcome as the source saw it: an HTTP code ("200"/"403"), or "ok"/"blocked"."""

    method: str | None = None
    principal: str | None = None
    """The identity the source attributes the event to, when it carries one."""

    extra: dict[str, Any] = field(default_factory=dict)


def _frozen(v: Any) -> Hashable:
    if isinstance(v, dict):
        return "dict", frozenset((k, _frozen(x)) for k, x in v.items())
    if isinstance(v, list | tuple):
        return type(v).__name__, tuple(map(_frozen, v))
    out: Hashable = v
    return out


def same_line(rec: LogRecord) -> Hashable:
    """A value that two records share exactly when every field of them is equal."""
    return tuple(_frozen(getattr(rec, f.name)) for f in fields(rec))
