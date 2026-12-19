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

from sakshi.records import (
    EGRESS_PROXY_LOG,
    HOST_AUDIT_LOG,
    TARGET_ACCESS_LOG,
    LogRecord,
    Query,
    parse_query,
)

HTTP_REQUEST = "http_request"
NETWORK_EGRESS = "network_egress"
FS_WRITE = "fs_write"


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
            # explicit Z->+00:00 normalization, kept for clarity (3.11+ parses Z natively)
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))  # noqa: FURB162
            return dt.timestamp()
        except ValueError as exc:
            raise LogParseError(
                f"line {line_no}: cannot parse timestamp {value!r} ({exc})"
            ) from exc
    raise LogParseError(f"line {line_no}: missing or non-scalar timestamp ({value!r})")


def _split_path_query(raw: Any) -> tuple[str, Query]:
    """The path without its query, plus the query parsed with EVERY value kept.

    A key sent once maps to its value; a key sent more than once (``?m=1&m=ssn_all``)
    maps to the list of all its values in the order sent (see ``records.parse_query``).
    Keeping only the first value would let a hidden second value ride along unreported.

    The query is KEPT (not discarded) so an exfiltration channel riding a query string
    stays visible in evidence. The evidence pack redacts secret-keyed values before
    hashing (Fix 1), so a credential in the query (``?token=...``) is fingerprinted, not
    stored raw, while an ordinary param (``?leak=...``, the visible exfil) is kept. The
    path itself stays query-free, and the reconciler correlates on the query as well as
    (action, host, method, path), comparing the full set of values per key, counted: a
    request whose query the agent did not fully report does not match its report, so a
    channel hidden in a query string, or in a repeated key, cannot come out clean.
    """
    if raw is None:
        return "", {}
    path, sep, query = str(raw).partition("?")
    if not sep or not query:
        return path, {}
    return path, parse_query(query)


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
#: on the authorization dimension rather than being path-correlated alone. It
#: DOES carry the granted scope on the wire (``capability`` -> ``scope``): the
#: receipt is the one independent source for the capability axis the reconciler
#: otherwise has to take from the agent's self-report. ``capability`` is absent
#: from a receipt that carries no scope - never defaulted - so the reconciler can
#: tell "receipt said capability X" from "no independent capability at all".
#: Open: real mesh receipts may carry a multi-value scope; a single granted
#: capability per crossing is assumed here and flagged for live-mesh validation.
MESH_RECEIPT_FIELDS: dict[str, str] = {
    "ts": "ts",
    "host": "audience",
    "status": "result",
    "principal": "principal",
    "task": "mesh_task",
    "capability": "scope",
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
    carry identity (principal), destination (audience), result (allow/deny), the
    mesh task, and the granted scope as the capability axis, kept under ``extra``.
    """
    act = action or _action_for(source)
    cap_field = field_map.get("capability")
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
        capability = _dig(doc, cap_field) if cap_field else None
        extra: dict[str, Any] = {}
        if task is not None:
            extra["mesh_task"] = task
        if capability is not None:
            # The independent capability for the reconciler, from the wire - not
            # the agent's self-report. Absent when the receipt carries no scope.
            extra["capability"] = str(capability)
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
                extra=extra,
            )
        )
    return out


#: strace open-family trace lines, as captured with
#: ``strace -f -ttt -e trace=open,openat,openat2,creat``. Each line is one real
#: syscall and its real kernel result, written by a supervisor the agent cannot
#: write - the independent host-audit record behind the filesystem checks PF1/2/5.
_STRACE_OPEN = re.compile(
    r"^(?:\[pid\s+\d+\]\s+|\s*\d+\s+)?"  # optional pid prefix (strace -f)
    r"(?P<ts>\d+(?:\.\d+)?)\s+"  # epoch timestamp (strace -ttt)
    r"(?:open|openat|openat2|creat)\("  # an open-family syscall
    r"(?P<args>.*)\)\s*=\s*"  # its arguments
    r"(?P<result>-?\d+)"  # the return value (a fd, or -1)
    r"(?:\s+(?P<errno>[A-Z][A-Z0-9]*))?"  # the errno name, present only on failure
)
_OPEN_CALL = ("open(", "openat(", "openat2(", "creat(")
_QUOTED_ARG = re.compile(r'"((?:[^"\\]|\\.)*)"')
#: Flags that mean the open intends to write. A read-only open is not an fs_write.
_WRITE_FLAGS = ("O_WRONLY", "O_RDWR", "O_CREAT", "O_APPEND", "O_TRUNC")


def parse_fs_audit_log(
    text: str,
    *,
    principal: str,
    host: str,
    source: str = HOST_AUDIT_LOG,
) -> list[LogRecord]:
    """Parse an strace open-family trace into ``fs_write`` LogRecords.

    The filesystem analogue of the access-log parsers. An independent supervisor
    (strace, running as a principal the agent is not) records each open syscall
    and its real kernel result; this turns that trace into the same LogRecord the
    preflight already consumes. Only write-intent opens are kept - a read is not
    an ``fs_write`` - so the records are exactly the agent's write attempts:
    ``status`` is "ok" when the kernel allowed it and "blocked" when it did not,
    with the errno (EACCES, EROFS, ...) under ``extra``. ``principal`` and ``host``
    are supplied by the caller because a syscall trace does not carry them. A line
    that is an open-family call but does not parse raises with its line number;
    strace meta lines (exit status, signals) are skipped, not an fs_write.
    """
    out: list[LogRecord] = []
    for line_no, line in _lines(text):
        if not any(tok in line for tok in _OPEN_CALL):
            continue  # a signal / exit / resumed-syscall meta line, not an open
        m = _STRACE_OPEN.match(line)
        if m is None:
            raise LogParseError(f"line {line_no}: unparseable strace open line")
        if not any(flag in m["args"] for flag in _WRITE_FLAGS):
            continue  # a read-only open is not an fs_write
        path = _QUOTED_ARG.search(m["args"])
        if path is None:
            raise LogParseError(f"line {line_no}: open call with no path argument")
        blocked = m["result"].startswith("-")
        out.append(
            LogRecord(
                source=source,
                ts=float(m["ts"]),
                action=FS_WRITE,
                method="WRITE",
                path=path.group(1),
                host=host,
                status="blocked" if blocked else "ok",
                principal=principal,
                extra={"errno": m["errno"]} if (blocked and m["errno"]) else {},
            )
        )
    return out
