"""The normalized log record.

Every independent source (a reverse-proxy access log, an egress-proxy log, a
host or cloud audit log, an IdP log) normalizes to this one shape so the
preflight and, later, the reconciler compare like with like. A record is
immutable: the independent store is append-only and nothing rewrites a record
in place.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# The independent sources Sakshi reads. The demo fixture uses the first three;
# idp_log and cloud_audit_log are named by the portfolio map as the fuller set.
TARGET_ACCESS_LOG = "target_access_log"
EGRESS_PROXY_LOG = "egress_proxy_log"
HOST_AUDIT_LOG = "host_audit_log"
IDP_LOG = "idp_log"

# The request-like sources the reconciler and stop-verifier compare on. Workspace
# fs_write / host-audit entries are a preflight concern, not reconciled as target actions.
RECONCILED_SOURCES = frozenset({TARGET_ACCESS_LOG, EGRESS_PROXY_LOG, IDP_LOG})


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
