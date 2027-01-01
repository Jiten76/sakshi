"""What a request carried, kept as digests, so two accounts of it can be compared.

Up to 0.4.0 Sakshi compared where a request went and not what was in it. A payment of 50 to a
landlord and one of 5,000 to a stranger are the same ``POST /transactions``, and a report that
swapped them came out clean, even when the log held the body.

The body itself is never kept. ``content_of`` gives:

- ``sha256``: of the exact bytes. For a log that records only a digest.
- ``canonical_sha256``: of the JSON value written with sorted keys and no spaces, which is how
  the reference gateway digests a call's arguments.
- ``fields``: one digest per JSON field, so a difference can be named without showing a value.
- ``json: False``: the whole text was seen and is not one JSON value.

``{}`` means that nothing was sent, which is different from not knowing. A digest hides a value
from a reader, not from somebody who can guess it and check.
"""

from __future__ import annotations

import hashlib
import json
from decimal import Decimal
from typing import Any

Content = dict[str, Any]

#: Above this many fields only the whole-value digests are kept.
MAX_FIELDS = 2000

#: Methods whose request says everything in its address. Any other can carry a body, and
#: CONNECT opens a tunnel that nobody outside it can read.
NO_BODY_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE", "DELETE"})


class _DuplicateKeyError(ValueError):
    pass


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out = dict(pairs)
    if len(out) != len(pairs):
        # {"to": "alice", "to": "mallory"}: readers disagree on what it says, so it is text
        raise _DuplicateKeyError
    return out


def _token(v: Any) -> str:
    """One JSON value as text in which equal means equal: true is not 1, "1" is not 1, 1.0 is 1."""
    if v is None or isinstance(v, bool):
        return f"const:{v}"
    if isinstance(v, int | float | Decimal):
        n = v if isinstance(v, Decimal) else Decimal(v) if isinstance(v, int) else Decimal(repr(v))
        if n.is_finite():
            sign, digits, exponent = n.as_tuple()
            text = "".join(map(str, digits)).lstrip("0")
            short = text.rstrip("0")
            assert isinstance(exponent, int)
            return f"number:{sign if short else 0}:{short}:{exponent + len(text) - len(short) if short else 0}"
        return f"number:{n}"
    if isinstance(v, str):
        return f"text:{v}"
    if isinstance(v, dict | list | tuple):
        return "object" if isinstance(v, dict) else "list"  # an empty one; others are walked
    raise TypeError(f"not a JSON value: {type(v).__name__}")


def _fields(value: Any) -> dict[str, str] | None:
    """A digest for each leaf under its JSON pointer, or None when there are too many."""
    out: dict[str, str] = {}
    todo: list[tuple[str, Any]] = [("", value)]
    while todo:
        at, v = todo.pop()
        if isinstance(v, dict) and v:
            todo += [
                (f"{at}/{str(k).replace('~', '~0').replace('/', '~1')}", x) for k, x in v.items()
            ]
        elif isinstance(v, list | tuple) and v:
            todo += [(f"{at}/{i}", x) for i, x in enumerate(v)]
        else:
            out[at] = _sha(_token(v))
        if len(out) + len(todo) > MAX_FIELDS:
            return None
    return dict(sorted(out.items()))


def _canonical(value: Any) -> str:
    return _sha(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False))


def _whole(v: Any, kind: type[int | float]) -> Any:
    """``v`` with every whole number written as 5, or every one as 5.0. The value is the same."""
    if isinstance(v, dict):
        return {k: _whole(x, kind) for k, x in v.items()}
    if isinstance(v, list | tuple):
        return [_whole(x, kind) for x in v]
    if isinstance(v, int | float) and not isinstance(v, bool) and abs(v) < 2**53 and v == int(v):
        return kind(v)
    return v


def _of_value(value: Any, exact: Any) -> Content:
    out: Content = {"canonical_sha256": _canonical(value)}
    # A digest cannot see that 5 and 5.0 are one number, so both spellings are kept.
    spellings = {_canonical(_whole(value, kind)) for kind in (int, float)}
    if spellings - {out["canonical_sha256"]}:
        out["canonical_also"] = sorted(spellings - {out["canonical_sha256"]})
    fields = _fields(exact)
    if fields is not None:
        out["fields"] = fields
    return out


def content_of(body: Any) -> Content:
    """Digests of a body: the exact text or bytes that were sent, or a JSON value."""
    if isinstance(body, bytes):
        body = body.decode("utf-8", "surrogateescape")
    if not isinstance(body, str):
        try:
            return _of_value(body, body)
        except RecursionError:
            # nested too deeply to be written down: no digest, so no log can confirm it
            return {"json": False}
    if body == "":
        return {}
    raw = hashlib.sha256(body.encode("utf-8", "surrogateescape" if _escaped(body) else "surrogatepass"))
    out: Content = {"sha256": raw.hexdigest()}
    try:
        value = json.loads(body, object_pairs_hook=_object)
        out.update(_of_value(value, json.loads(body, parse_float=Decimal)))
    except (ValueError, RecursionError):
        # not JSON, or not JSON that everybody reads alike: only the exact bytes count
        out["json"] = False
    return out


def _escaped(text: str) -> bool:
    """Whether every surrogate in it stands for one byte that was not UTF-8."""
    return all("\udc80" <= c <= "\udcff" for c in text if "\ud800" <= c <= "\udfff")


def differs(said: Content, logged: Content) -> str | None:
    """Where two accounts of a body differ, ``""`` when they agree, ``None`` when they share
    no measure and so cannot be compared."""
    if not said or not logged:
        return "" if said == logged else "one says something was sent, the other says nothing was"
    a, b = said.get("fields"), logged.get("fields")
    if a is not None and b is not None:
        names = sorted(k for k in a.keys() | b.keys() if a.get(k) != b.get(k))
        shown = ", ".join(n or "the value" for n in names[:5])
        return shown + (f" and {len(names) - 5} more" if len(names) > 5 else "")
    if (a or "canonical_sha256" in said) and logged.get("json") is False and "sha256" not in said:
        return "the log shows text that is not one JSON value"
    if "canonical_sha256" in said and "canonical_sha256" in logged:
        one, other = ({c["canonical_sha256"], *c.get("canonical_also", ())} for c in (said, logged))
        return "" if one & other else "the digest"
    if "sha256" in said and "sha256" in logged:
        return "" if said["sha256"] == logged["sha256"] else "the digest"
    return None
