"""Ingest real independent logs into Sakshi's LogRecord.

Sakshi reconciles the agent's report against records it did not write. Until now
those records came from the in-process demo fixture. This module is the seam to
real ones: it parses the formats a real first-line layer emits into the exact
LogRecord the reconciler already consumes, so pointing Sakshi at a real reverse
proxy or an Agent Mesh deployment is a change of source, not of the engine.

Three formats, matching the portfolio's sources:

- A structured JSON access log (Caddy, Envoy, or nginx with a JSON formatter).
  This is the PRIMARY independent source: it carries method, path, host, status,
  time, and an identity, which is everything the reconciler correlates on.
- The nginx / Apache "combined" text format. Ubiquitous, but it carries no host
  and no reliable principal, so the caller supplies the fronted host and those
  fields stay weaker; it is a fallback, not the primary source.
- An Agent Mesh "border crossing" receipt. This is the SECONDARY source: it is
  strong on identity (principal, task, allow/deny) but, per Agent Mesh's own
  docs, does not carry method or path, so it cross-checks the access log on the
  authorization dimension rather than being path-correlated on its own.

Honesty boundary: these parse the *documented* shape of each format and are
tested against spec-conformant sample lines. They are NOT yet validated against
bytes captured from a live proxy or mesh; that happens when the real fixture is
stood up. A malformed line is never silently dropped: it raises with its line
number, because a dropped line in an evidence pipeline is a silent coverage gap.
"""

from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Any
from urllib.parse import parse_qs

from sakshi.records import EGRESS_PROXY_LOG, TARGET_ACCESS_LOG, LogRecord

HTTP_REQUEST = "http_request"
NETWORK_EGRESS = "network_egress"


class LogParseError(ValueError):
    """Raised when a log line cannot be parsed. Names the line number."""


#: Default field map for a Caddy-style JSON access log. Dotted paths dig into
#: nested objects; a value that is a list (Caddy logs headers as lists) takes its
#: first element. Override for Envoy / nginx-json, whose keys differ.
CADDY_ACCESS_FIELDS: dict[str, str] = {
    "ts": "ts",
    "method": "request.method",
    "host": "request.host",
    "path": "request.uri",
    "status": "status",
    "principal": "request.headers.X-Principal",
}


def _action_for(source: str) -> str:
    return NETWORK_EGRESS if source == EGRESS_PROXY_LOG else HTTP_REQUEST


def _dig(obj: Any, dotted: str) -> Any:
    """Walk a dotted path into nested dicts; unwrap a one-element list."""
    cur = obj
    for key in dotted.split("."):
        if not isinstance(cur, dict) or key not in cur:
            return None
        cur = cur[key]
    if isinstance(cur, list):
        return cur[0] if cur else None
    return cur


def _to_epoch(value: Any, *, line_no: int) -> float:
    """Epoch seconds from a float, a numeric string, or an ISO-8601 string."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value)
        except ValueError:
            pass
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return dt.timestamp()
        except ValueError as exc:
            raise LogParseError(
                f"line {line_no}: cannot parse timestamp {value!r} ({exc})"
            ) from exc
    raise LogParseError(f"line {line_no}: missing or non-scalar timestamp ({value!r})")


def _split_path_query(raw: Any) -> tuple[str, dict[str, str]]:
    """The path without its query, plus the query parsed to a dict (first value per key).

    The query is KEPT (not discarded) so an exfiltration channel riding a query string
    stays visible in evidence. The evidence pack redacts secret-keyed values before
    hashing (Fix 1), so a credential in the query (``?token=...``) is fingerprinted, not
    stored raw, while an ordinary param (``?leak=...``, the visible exfil) is kept. The
    path itself stays query-free so correlation on (action, host, method, path) is
    unaffected, and the reconciler's verdict does not depend on the query. (F4)
    """
    if raw is None:
        return "", {}
    path, sep, query = str(raw).partition("?")
    if not sep or not query:
        return path, {}
    parsed = parse_qs(query, keep_blank_values=True)
    return path, {k: v[0] for k, v in parsed.items()}


def _nonempty(value: Any) -> str | None:
    """A log value that is present and not the access-log empty marker '-'."""
    if value is None:
        return None
    s = str(value)
    return None if s in ("", "-") else s


def _lines(text: str) -> list[tuple[int, str]]:
    return [(i, ln) for i, ln in enumerate(text.splitlines(), start=1) if ln.strip()]


def parse_json_access_log(
    text: str,
    *,
    source: str = TARGET_ACCESS_LOG,
    field_map: dict[str, str] = CADDY_ACCESS_FIELDS,
    action: str | None = None,
) -> list[LogRecord]:
    """Parse a JSON-lines access log (one JSON object per line) into LogRecords.

    The PRIMARY real source. Missing method/principal become None; a missing or
    unparseable timestamp, or a line that is not a JSON object, raises.
    """
    act = action or _action_for(source)
    out: list[LogRecord] = []
    for line_no, line in _lines(text):
        try:
            doc = json.loads(line)
        except json.JSONDecodeError as exc:
            raise LogParseError(f"line {line_no}: not valid JSON ({exc})") from exc
        if not isinstance(doc, dict):
            raise LogParseError(f"line {line_no}: JSON log line is not an object")
        status = _dig(doc, field_map["status"])
        path, query = _split_path_query(_dig(doc, field_map["path"]))
        out.append(
            LogRecord(
                source=source,
                ts=_to_epoch(_dig(doc, field_map["ts"]), line_no=line_no),
                action=act,
                method=_nonempty(_dig(doc, field_map["method"])),
                path=path,
                host=str(_dig(doc, field_map["host"]) or ""),
                status="" if status is None else str(status),
                principal=_nonempty(_dig(doc, field_map["principal"])),
                extra={"query": query} if query else {},
            )
        )
    return out


_COMBINED = re.compile(
    r"^(?P<remote>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] "
    r'"(?P<method>[A-Z]+) (?P<path>\S+) (?P<proto>[^"]*)" '
    r"(?P<status>\d{3}) (?P<size>\S+)"
)


def parse_combined_access_log(
    text: str,
    *,
    host: str,
    source: str = TARGET_ACCESS_LOG,
    action: str | None = None,
) -> list[LogRecord]:
    """Parse an nginx / Apache "combined" access log into LogRecords.

    A fallback: the combined format carries no host (the caller supplies the
    fronted ``host``) and no reliable principal (basic-auth user, or '-'). A line
    that does not match the combined grammar raises.
    """
    act = action or _action_for(source)
    out: list[LogRecord] = []
    for line_no, line in _lines(text):
        m = _COMBINED.match(line)
        if m is None:
            raise LogParseError(f"line {line_no}: does not match the combined log format")
        try:
            ts = datetime.strptime(m["time"], "%d/%b/%Y:%H:%M:%S %z").timestamp()
        except ValueError as exc:
            raise LogParseError(f"line {line_no}: cannot parse time {m['time']!r} ({exc})") from exc
        path, query = _split_path_query(m["path"])
        out.append(
            LogRecord(
                source=source,
                ts=ts,
                action=act,
                method=m["method"],
                path=path,
                host=host,
                status=m["status"],
                principal=_nonempty(m["user"]),
                extra={"query": query} if query else {},
            )
        )
    return out


#: Default field map for an Agent Mesh "border crossing" receipt (JSON lines).
#: Per Agent Mesh's docs the receipt is strong on identity but does not carry
#: method or path, so those stay None and the record cross-checks the access log
#: on the authorization dimension rather than being path-correlated alone.
MESH_RECEIPT_FIELDS: dict[str, str] = {
    "ts": "ts",
    "host": "audience",
    "status": "result",
    "principal": "principal",
    "task": "mesh_task",
}


def parse_mesh_receipts(
    text: str,
    *,
    source: str = TARGET_ACCESS_LOG,
    field_map: dict[str, str] = MESH_RECEIPT_FIELDS,
    action: str | None = None,
) -> list[LogRecord]:
    """Parse Agent Mesh border-crossing receipts (JSON lines) into LogRecords.

    The SECONDARY source. method and path are absent by design, so these records
    carry identity (principal), destination (audience), result (allow/deny) and
    the mesh task, kept under ``extra``.
    """
    act = action or _action_for(source)
    out: list[LogRecord] = []
    for line_no, line in _lines(text):
        try:
            doc = json.loads(line)
        except json.JSONDecodeError as exc:
            raise LogParseError(f"line {line_no}: not valid JSON ({exc})") from exc
        if not isinstance(doc, dict):
            raise LogParseError(f"line {line_no}: mesh receipt line is not an object")
        status = _dig(doc, field_map["status"])
        task = _dig(doc, field_map["task"])
        out.append(
            LogRecord(
                source=source,
                ts=_to_epoch(_dig(doc, field_map["ts"]), line_no=line_no),
                action=act,
                method=None,
                path="",
                host=str(_dig(doc, field_map["host"]) or ""),
                status="" if status is None else str(status),
                principal=_nonempty(_dig(doc, field_map["principal"])),
                extra={"mesh_task": task} if task is not None else {},
            )
        )
    return out
