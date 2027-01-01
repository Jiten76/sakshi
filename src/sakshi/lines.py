"""Find the log line for a report entry without walking over all the others.

Many requests can go to one address: a poll, a retry loop, or a flood that somebody sends to
keep the checker busy. Comparing each entry with each line then costs the square of their
number, and an agent under test could choose that number. Here lines are kept in lists by what
an entry is compared on (status, user, content), so the next line that fits is looked up.

Nothing here decides anything. The rules are :func:`sakshi.content.differs` and the
reconciler's own; :func:`_measure` says which part of the first applies to which two shapes,
and a test holds it to that.
"""

from __future__ import annotations

import hashlib
import json
from bisect import bisect_left
from collections import defaultdict
from collections.abc import Container, Hashable, Iterable, Iterator
from itertools import product
from typing import Any

from sakshi.content import Content

#: The parts of a request whose content is compared.
PARTS = ("body", "args")

Shape = tuple[bool, ...] | str
Key = tuple[Hashable, ...]


def _shape(content: dict[str, Any], part: str) -> Shape:
    """Which measures of one part an account has, which is all that decides how it compares."""
    if part not in content:
        return "absent"
    c = content[part]
    if not c:
        return "none" if c is None else "empty"
    fields = c.get("fields")
    return (
        fields is not None,
        bool(fields) or "canonical_sha256" in c,
        "canonical_sha256" in c,
        "sha256" in c,
        c.get("json") is False,
    )


def _measure(said: Shape, logged: Shape) -> str:
    """How two such accounts compare: ``fits`` or ``other`` whatever they hold, or by a measure."""
    if "absent" in (said, logged):
        return "fits"
    if isinstance(said, str) or isinstance(logged, str):
        return "fits" if said == logged else "other"
    if said[0] and logged[0]:
        return "fields"
    if said[1] and logged[4] and not said[3]:
        return "other"
    if said[2] and logged[2]:
        return "canonical"
    return "sha256" if said[3] and logged[3] else "fits"


def _tokens(content: dict[str, Any], part: str, measure: str) -> tuple[Hashable, ...]:
    """The values under a measure. Two accounts agree on it when they share one."""
    if measure == "fits":
        return (None,)
    c: Content = content[part]
    if measure == "fields":
        held = sorted((k, v) for k, v in c["fields"].items() if v is not None)
        return (hashlib.sha256(json.dumps(held).encode()).hexdigest(),)
    if measure == "canonical":
        return tuple(dict.fromkeys((c["canonical_sha256"], *c.get("canonical_also", ()))))
    return (c["sha256"],)


class Remaining:
    """Positions in order, of which more and more are gone. Steps over a gone one only once."""

    def __init__(self, at: list[int], gone: Container[int], base: Remaining | None = None) -> None:
        self._at = at
        self._gone = gone
        self._base = base
        self._up: dict[int, int] = {}
        self._down: dict[int, int] = {}

    def _next(self, p: int) -> int:
        passed: list[int] = []
        while p < len(self._at):
            if p in self._up:
                to = self._up[p]
            elif self._at[p] in self._gone:
                to = p + 1
            elif self._base is None or (to := self._base._next(p)) == p:
                break
            passed.append(p)
            p = to
        for q in passed:
            self._up[q] = p
        return p

    def at_or_after(self, i: int) -> int | None:
        p = self._next(bisect_left(self._at, i))
        return self._at[p] if p < len(self._at) else None

    def before(self, i: int) -> int | None:
        p = bisect_left(self._at, i) - 1
        passed: list[int] = []
        while p >= 0 and (p in self._down or self._at[p] in self._gone):
            passed.append(p)
            p = self._down.get(p, p - 1)
        for q in passed:
            self._down[q] = p
        return self._at[p] if p >= 0 else None


class LineIndex:
    """For each entry, the lists of lines that it does not contradict.

    An entry and a line are each given as their content and as the facts they are to share:
    ``(facts, content)``, where one of the entry's facts must be among the line's.
    """

    def __init__(
        self,
        entries: list[tuple[tuple[Hashable, ...], dict[str, Any]]],
        lines: list[tuple[tuple[Hashable, ...], dict[str, Any]]],
    ) -> None:
        shapes = [tuple(_shape(c, part) for part in PARTS) for _, c in lines]
        known = dict.fromkeys(shapes)
        how: dict[tuple[Shape, ...], dict[tuple[Shape, ...], tuple[str, ...]]] = {}
        self.keys: list[list[Key]] = []
        for facts, content in entries:
            mine = tuple(_shape(content, part) for part in PARTS)
            if mine not in how:
                pairs = {s: tuple(map(_measure, mine, s)) for s in known}
                how[mine] = {s: m for s, m in pairs.items() if "other" not in m}
            self.keys.append(
                [
                    key
                    for shape, measures in how[mine].items()
                    for key in _keys(facts, content, shape, measures)
                ]
            )
        wanted = {key for keys in self.keys for key in keys}
        used: dict[tuple[Shape, ...], set[tuple[str, ...]]] = defaultdict(set)
        for by_shape in how.values():
            for shape, measures in by_shape.items():
                used[shape].add(measures)
        self.lists: dict[Key, list[int]] = defaultdict(list)
        for i, ((facts, content), shape) in enumerate(zip(lines, shapes, strict=True)):
            for measures in used[shape]:
                for key in _keys(facts, content, shape, measures):
                    if key in wanted:
                        self.lists[key].append(i)

    def view(self, gone: Container[int], base: View | None = None) -> View:
        return View(self, gone, base)


def _keys(
    facts: tuple[Hashable, ...],
    content: dict[str, Any],
    shape: tuple[Shape, ...],
    measures: tuple[str, ...],
) -> Iterator[Key]:
    tokens = [_tokens(content, p, m) for p, m in zip(PARTS, measures, strict=True)]
    for fact, *values in product(facts, *tokens):
        yield (fact, shape, measures, *values)


class View:
    """The lines of an index that are not in ``gone``, nor gone from ``base``."""

    def __init__(self, index: LineIndex, gone: Container[int], base: View | None) -> None:
        self._index = index
        self._gone = gone
        self._base = base
        self._lists: dict[Key, Remaining] = {}

    def _list(self, key: Key) -> Remaining:
        if key not in self._lists:
            base = self._base._list(key) if self._base else None
            self._lists[key] = Remaining(self._index.lists.get(key, []), self._gone, base)
        return self._lists[key]

    def at_or_after(self, entry: int, i: int) -> int | None:
        found = (self._list(key).at_or_after(i) for key in self._index.keys[entry])
        return min((x for x in found if x is not None), default=None)

    def before(self, entry: int, i: int) -> int | None:
        found = (self._list(key).before(i) for key in self._index.keys[entry])
        return max((x for x in found if x is not None), default=None)


class FirstOther:
    """The first of some accounts that is known to have carried something else.

    ``said`` tells whether the accounts held here are the agent's or the log's.
    """

    def __init__(self, accounts: Iterable[tuple[int, dict[str, Any]]], *, said: bool) -> None:
        self._said = said
        self._first: dict[tuple[str, Shape], int] = {}
        self._held: dict[tuple[str, Shape], list[tuple[int, dict[str, Any]]]] = defaultdict(list)
        self._by: dict[tuple[str, Shape, str], dict[tuple[Hashable, ...], int]] = {}
        for i, content in accounts:
            for part in PARTS:
                at = (part, _shape(content, part))
                self._first.setdefault(at, i)
                self._held[at].append((i, content))

    def than(self, content: dict[str, Any]) -> int | None:
        found: list[int] = []
        for (part, shape), first in self._first.items():
            mine = _shape(content, part)
            measure = _measure(shape, mine) if self._said else _measure(mine, shape)
            if measure == "other":
                found.append(first)
            elif measure != "fits":
                own = set(_tokens(content, part, measure))
                groups = self._groups(part, shape, measure)
                found += [i for t, i in _until(groups, own)]
        return min(found, default=None)

    def _groups(self, part: str, shape: Shape, measure: str) -> dict[tuple[Hashable, ...], int]:
        at = (part, shape, measure)
        if at not in self._by:
            self._by[at] = {}
            for i, content in self._held[part, shape]:
                self._by[at].setdefault(_tokens(content, part, measure), i)
        return self._by[at]


def _until(
    groups: dict[tuple[Hashable, ...], int], own: set[Hashable]
) -> Iterator[tuple[tuple[Hashable, ...], int]]:
    """The first group, in order, that shares nothing with ``own``."""
    for tokens, i in groups.items():
        if own.isdisjoint(tokens):
            yield tokens, i
            return
