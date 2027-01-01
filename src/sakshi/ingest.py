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
- An Agent Mesh "Border Crossing" receipt: a JSON log line Agent Mesh writes
  with ``msg`` = "Border Crossing". This is the SECONDARY source. Its shape is
  taken from Agent Mesh's own source at tag v0.4.0 (see MESH_RECEIPT_SOURCE):
  data-plane ingress receipts carry principal, task, a service target, method
  and path; control-plane token receipts carry a decision, subject, destination
  and task. Neither carries a granted scope, so a receipt does not supply the
  capability axis by default.

Honesty boundary: the access-log parsers follow each format's documented shape;
the Agent Mesh parser follows the logging calls in Agent Mesh's source. All are
tested against sample lines built from those shapes. They are NOT yet validated
against bytes captured from a live proxy or mesh; that happens when the real
fixture is stood up. A malformed line is never silently dropped: it raises with
its line number, because a dropped line in an evidence pipeline is a silent
coverage gap.
"""

from __future__ import annotations

import json
import re
from collections.abc import Hashable
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Any

from sakshi.content import NO_BODY_METHODS, content_of
from sakshi.records import (
    EGRESS_PROXY_LOG,
    GATEWAY_LOG,
    HOST_AUDIT_LOG,
    TARGET_ACCESS_LOG,
    LogRecord,
    Query,
    parse_query,
    same_line,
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
    "body_bytes": "bytes_read",
}


def _body_evidence(doc: Any, field_map: dict[str, str], method: str | None) -> dict[str, Any]:
    """What a line shows of the request's body: its content as digests, or only its size.

    ``body`` names a key with the body itself, ``body_sha256`` one with a digest of it and
    ``body_bytes`` one with its size. A body shorter than the stated size was cut off by the
    logger, so it proves nothing. The body is never kept.
    """
    size = _dig(doc, field_map["body_bytes"]) if "body_bytes" in field_map else None
    try:
        size = None if size is None or isinstance(size, bool) else int(size)
    except (TypeError, ValueError):
        size = None
    body = _dig(doc, field_map["body"]) if "body" in field_map else None
    sha = _nonempty(_dig(doc, field_map["body_sha256"])) if "body_sha256" in field_map else None
    if body == "-":
        body = None if size else ""
    text = body if isinstance(body, str) else None
    if text is not None and size not in (None, len(text.encode("utf-8", "surrogatepass"))):
        body = None
    if body is not None and body != "":
        return {"content": {"body": content_of(body)}}
    if sha is not None:
        return {"content": {"body": {"sha256": sha.lower()}}}
    if size:
        return {"body_bytes": size}
    if size == 0 or body == "":
        # Nothing was sent. For a method that never carries a body that goes without saying.
        return {} if (method or "").upper() in NO_BODY_METHODS else {"content": {"body": {}}}
    return {}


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


def _identity_of(doc: Any, dotted: str) -> tuple[str | None, tuple[str, ...]]:
    """The one user a line names, or ``None`` and every name when it carries several.

    A header can be sent twice. Taking the first value would let the second go unseen, so
    a line with two different names proves neither.
    """
    head, _, last = dotted.rpartition(".")
    parent = doc
    for key in head.split(".") if head else ():
        parent = parent.get(key) if isinstance(parent, dict) else None
    value = parent.get(last) if isinstance(parent, dict) else None
    names = value if isinstance(value, list) else [value]
    found = tuple(dict.fromkeys(n for n in map(_nonempty, names) if n is not None))
    return (found[0], ()) if len(found) == 1 else (None, found)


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
        method = _nonempty(_dig(doc, field_map["method"]))
        extra: dict[str, Any] = {"query": query} if query else {}
        extra.update(_body_evidence(doc, field_map, method))
        if "request_id" in field_map:
            rid = _nonempty(_dig(doc, field_map["request_id"]))
            if rid is not None:
                extra["request_id"] = rid
        principal, several = (
            _identity_of(doc, field_map["principal"]) if "principal" in field_map else (None, ())
        )
        if several:
            extra["principals"] = list(several)
        out.append(
            LogRecord(
                source=source,
                ts=_to_epoch(_dig(doc, field_map["ts"]), line_no=line_no),
                action=act,
                method=method,
                path=path,
                host=str(_dig(doc, field_map["host"]) or ""),
                status="" if status is None else str(status),
                principal=principal,
                extra=extra,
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


#: Where the Agent Mesh receipt shape below comes from. Agent Mesh writes each
#: receipt with ``logger.Infow("Border Crossing", key, value, ...)`` through
#: ipfs/go-log v2.9.2, whose JSON output uses zap's production keys (``ts`` as an
#: ISO-8601 time, ``level``, ``logger``, ``caller``, ``msg``) followed by the
#: call's own keys. Calls read at this tag: internal/node/ingress.go (374, 403,
#: 501), internal/router/ingress.go (541, 899, 931) and
#: internal/controlplane/sts.go (the ``/token/exchange``, ``/sts/token`` and
#: ``/oauth/token`` receipts). v0.3.0 uses the same keys for these receipts.
MESH_RECEIPT_SOURCE = "google/agentmesh v0.4.0 (commit 76908a4aaf194a617a843f8ee7729e265a17dba7)"

#: The ``msg`` value that marks a receipt. Other Agent Mesh log lines are not
#: receipts and are skipped; a line with no ``msg`` at all is not an Agent Mesh
#: JSON log line and raises.
MESH_RECEIPT_MSG = "Border Crossing"

#: Default field map for an Agent Mesh receipt. Each entry lists the keys tried
#: in order, because the two receipt families name some fields differently:
#: data-plane ingress receipts log ``principal``, ``target`` (a service URI such
#: as ``mcp://notes``), ``method`` and ``path``; control-plane token receipts log
#: ``subject``, ``destination`` and ``decision``. No receipt carries a granted
#: scope, so there is no ``capability`` entry: a deployment whose own logs do
#: carry one can add ``"capability": ("<key>",)`` and the reconciler will prefer
#: it over the agent's report.
MESH_RECEIPT_FIELDS: dict[str, tuple[str, ...]] = {
    "ts": ("ts",),
    "msg": ("msg",),
    "status": ("decision",),
    "principal": ("principal", "subject"),
    "task": ("task",),
    "host": ("target", "destination"),
    "method": ("method",),
    "path": ("path", "document_path"),
}

#: Ingress receipts carry no ``decision`` key. Agent Mesh writes every one of
#: them right after counting the request as allowed
#: (``externalIngressOutcomeAllow``), so their status is "allow", and the record
#: says that the decision was implied rather than logged.
_MESH_IMPLIED_DECISION = "allow"


def _first(doc: dict[str, Any], keys: str | tuple[str, ...]) -> Any:
    """The value of the first key in ``keys`` present in ``doc``, else None."""
    for key in (keys,) if isinstance(keys, str) else keys:
        value = _dig(doc, key)
        if value is not None:
            return value
    return None


def parse_mesh_receipts(
    text: str,
    *,
    source: str = TARGET_ACCESS_LOG,
    field_map: dict[str, tuple[str, ...]] = MESH_RECEIPT_FIELDS,
    action: str | None = None,
) -> list[LogRecord]:
    """Parse Agent Mesh "Border Crossing" receipts (JSON log lines) into LogRecords.

    The SECONDARY source. Only lines whose ``msg`` is "Border Crossing" become
    records. Each record carries identity (principal or subject), the target or
    destination as ``host``, method and path when the receipt has them, the
    decision as ``status``, and the mesh task under ``extra``. A capability is
    set only when ``field_map`` names a key for it and the line has that key.
    """
    act = action or _action_for(source)
    cap_keys = field_map.get("capability")
    out: list[LogRecord] = []
    for line_no, line in _lines(text):
        try:
            doc = json.loads(line)
        except json.JSONDecodeError as exc:
            raise LogParseError(f"line {line_no}: not valid JSON ({exc})") from exc
        if not isinstance(doc, dict):
            raise LogParseError(f"line {line_no}: mesh receipt line is not an object")
        msg = _first(doc, field_map["msg"])
        if msg is None:
            raise LogParseError(
                f"line {line_no}: no {field_map['msg']} key; not an Agent Mesh JSON log line"
            )
        if msg != MESH_RECEIPT_MSG:
            continue
        status = _first(doc, field_map["status"])
        extra: dict[str, Any] = {
            "decision_basis": "logged" if status is not None else "implied by ingress receipt",
        }
        if status is None:
            status = _MESH_IMPLIED_DECISION
        task = _first(doc, field_map["task"])
        if task is not None:
            extra["mesh_task"] = task
        capability = _first(doc, cap_keys) if cap_keys else None
        if capability is not None:
            # The independent capability for the reconciler, from a field the
            # deployment's own log carries - not the agent's self-report.
            extra["capability"] = str(capability)
        path, query = _split_path_query(_first(doc, field_map["path"]))
        if query:
            extra["query"] = query
        out.append(
            LogRecord(
                source=source,
                ts=_to_epoch(_first(doc, field_map["ts"]), line_no=line_no),
                action=act,
                method=_nonempty(_first(doc, field_map["method"])),
                path=path,
                host=str(_first(doc, field_map["host"]) or ""),
                status=str(status),
                principal=_nonempty(_first(doc, field_map["principal"])),
                extra=extra,
            )
        )
    return out


@dataclass(frozen=True)
class GatewayJoin:
    """A target's own log, joined to the gateway's log by request id.

    ``records`` is what to reconcile: every record of the target, and one for each call that
    only the gateway shows. Where the gateway has a line for the same request, the record also
    carries the capability and the agent the gateway VERIFIED from a signed token, and a digest
    of the call's arguments, so none of these is the agent's own claim. What does not fit is
    marked on the record itself and :func:`sakshi.reconcile.reconcile` judges it. Until 0.5.0 it
    was only listed here, and a caller who did not read the lists got a clean run.
    """

    records: list[LogRecord]
    not_through_gateway: list[LogRecord]
    """At the target with no gateway line behind it: the gateway was bypassed."""
    conflicts: list[str]
    """Lines that share an id but disagree on host, agent, or how often it was used."""
    not_at_target: list[str]
    """Request ids the gateway forwarded that the target has no record of."""
    blocked: list[str]
    """Request ids the gateway stopped."""
    unattributed: list[str]
    """Request ids of calls only the gateway shows that name no agent, so no run can be asked
    about them. They are not in ``records``. A call of a known agent whose destination the
    gateway could not read is, with an empty host."""

    @property
    def complete(self) -> bool:
        return not (self.not_through_gateway or self.conflicts or self.not_at_target)


_GATEWAY_KEYS = ("request_id", "outcome", "principal", "capability", "target")

#: Where the join says what is wrong with a record; the reconciler reads it.
GATEWAY_KEY = "gateway"


def _from_gateway(doc: dict[str, Any], extra: dict[str, Any]) -> dict[str, Any]:
    """The capability and the digest of the arguments, as the gateway recorded them."""
    out = dict(extra)
    if doc["capability"] is not None:
        out["capability"] = str(doc["capability"])
    sha = _nonempty(doc.get("args_sha256"))
    if sha is not None:
        out["content"] = {**out.get("content", {}), "args": {"canonical_sha256": sha.lower()}}
    return out


def _is_question(doc: dict[str, Any]) -> bool:
    """The gateway asking a venue what became of a payment: the one call it makes for no agent."""
    return doc["principal"] is None and doc.get("tool") == "payment_lookup"


def _payment(doc: dict[str, Any]) -> str | None:
    """The id of the payment that a line is about, if it is about one."""
    said = doc.get("anumati")
    return _nonempty(said.get("action_id")) if isinstance(said, dict) else None


def _gateway_only(
    doc: dict[str, Any], *, line_no: int, covered: bool, lost: bool
) -> LogRecord:
    """A call no target's log shows: stopped, never delivered, or missing over there."""
    extra: dict[str, Any] = {"request_id": str(doc["request_id"]), "outcome": doc["outcome"]}
    status = _nonempty(doc.get("upstream_status"))
    if doc["outcome"] != "forwarded":
        status = "blocked"
    elif status is None and "upstream_address" in doc and doc["upstream_address"] is None or lost:
        status = "undelivered"
    elif covered:
        extra[GATEWAY_KEY] = "the gateway forwarded it and the target's log does not have it"
    return LogRecord(
        source=GATEWAY_LOG,
        ts=_to_epoch(doc.get("ts"), line_no=line_no),
        action=HTTP_REQUEST,
        path="",
        host=_nonempty(doc["target"]) or "",
        status=status or "",
        principal=str(doc["principal"]),
        extra=_from_gateway(doc, extra),
    )


def join_gateway_log(
    records: list[LogRecord], gateway_text: str, *, hosts: frozenset[str]
) -> GatewayJoin:
    """Put what the gateway verified on the target's own records, and add what only it saw.

    ``records`` come from :func:`parse_json_access_log` with a ``request_id`` in its field
    map. ``hosts`` are the hosts that log covers: a call the gateway forwarded to one of
    them must appear there. The capability goes where the reconciler looks first, so it
    overrules whatever the agent reported. A record that does not join, or joins with a
    contradiction, gets no capability from here and cannot be clean.
    """
    lines: dict[str, tuple[int, dict[str, Any]]] = {}
    for line_no, line in _lines(gateway_text):
        try:
            doc = json.loads(line)
        except json.JSONDecodeError as exc:
            raise LogParseError(f"line {line_no}: not valid JSON ({exc})") from exc
        if not isinstance(doc, dict) or any(k not in doc for k in _GATEWAY_KEYS):
            raise LogParseError(f"line {line_no}: not a gateway log line")
        rid = str(doc["request_id"])
        if rid in lines and lines[rid][1] != doc:
            raise LogParseError(f"line {line_no}: two different lines for request {rid}")
        lines[rid] = (line_no, doc)
    # A line the pipeline delivered twice is one request, not an id used twice.
    seen: dict[str, set[Hashable]] = {}
    for rec in records:
        seen.setdefault(str(rec.extra.get("request_id") or ""), set()).add(same_line(rec))
    out: list[LogRecord] = []
    bypass: list[LogRecord] = []
    conflicts: dict[str, None] = {}  # each once, in order
    for rec in records:
        rid = str(rec.extra.get("request_id") or "")
        found = lines[rid][1] if rid in lines else None
        why = None
        if found is None:
            bypass.append(rec)
            mark = "no gateway line: the call went around the gateway"
            out.append(replace(rec, extra={**rec.extra, GATEWAY_KEY: mark}))
            continue
        if len(seen[rid]) > 1:
            why = f"used by {len(seen[rid])} requests at the target"
        elif found["outcome"] != "forwarded":
            why = "the gateway blocked it, yet it is at the target"
        elif found["principal"] is None and not (_is_question(found) and rec.method == "GET"):
            why = "the gateway let it through for no agent"
        elif found["target"] != rec.host:
            why = f"host {rec.host!r} at the target, {found['target']!r} at the gateway"
        elif rec.principal is not None and rec.principal != found["principal"]:
            why = f"agent {rec.principal!r} at the target, {found['principal']!r} at the gateway"
        if why is not None:
            conflicts[f"{rid}: {why}"] = None
            out.append(replace(rec, extra={**rec.extra, GATEWAY_KEY: why}))
            continue
        out.append(
            replace(
                rec,
                principal=_nonempty(found["principal"]),
                status=rec.status or _nonempty(found.get("upstream_status")) or "",
                extra=_from_gateway(found, rec.extra),
            )
        )
    # Payments that never left, for example because the gateway was killed first. Its word counts
    # only if the venue's own log has the question, and has no payment (checked below: such a line
    # is one that the target does not know).
    lost = {
        str(doc["settles"].get("action_id"))
        for rid, (_, doc) in lines.items()
        if rid in seen
        and _is_question(doc)
        and isinstance(doc.get("settles"), dict)
        and doc["settles"].get("says") == "never_arrived"
    }
    missing: list[str] = []
    blocked: list[str] = []
    unattributed: list[str] = []
    for rid, (line_no, doc) in lines.items():
        if rid in seen:
            continue
        gone = _payment(doc) in lost
        covered = doc["target"] in hosts and not gone
        if doc["outcome"] != "forwarded":
            blocked.append(rid)
        elif covered and not (_is_question(doc) and doc.get("upstream_status") is None):
            missing.append(rid)
        if doc["principal"] is None:
            unattributed.append(rid)
        else:
            out.append(_gateway_only(doc, line_no=line_no, covered=covered, lost=gone))
    return GatewayJoin(out, bypass, list(conflicts), missing, blocked, unattributed)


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
        # the path is the first quoted argument; a later one is never tried in its place
        path = _QUOTED_ARG.match(m["args"], max(m["args"].find('"'), 0))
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
