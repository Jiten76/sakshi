"""Sakshi's matching up to 28 December 2026, kept as the answer the faster one must give.

It walks over the lines for every entry, so it is easy to follow and too slow for a large run.
Nothing but the tests uses it.
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from math import inf

from sakshi.reconcile import ReportedAction, Scope
from sakshi.reconcile import _disagreements as disagreements
from sakshi.reconcile import _other_content as other_content
from sakshi.records import LogRecord


def nearest(
    reps: list[ReportedAction], inds: list[LogRecord], window: float, taken: dict[int, int]
) -> dict[int, int]:
    """Give each report entry still without one the log line closest in time."""
    pairs = dict(taken)
    n = len(inds)
    times = [rec.ts for rec in inds]  # sorted by the caller
    # Where the next free line is, to the right and to the left. Following these instead of
    # walking over the used ones keeps a flood of one repeated request from taking hours.
    after, before = list(range(n + 1)), list(range(n + 1))  # ``before`` is shifted by one

    def follow(to: list[int], i: int) -> int:
        while to[i] != i:
            to[i] = to[to[i]]
            i = to[i]
        return i

    def use(i: int) -> None:
        after[i] = i + 1
        before[i + 1] = i

    for i in taken.values():
        use(i)
    for j, r in enumerate(reps):
        if j in pairs:
            continue
        ts = r.ts
        start = 0 if ts is None else bisect_left(times, ts)
        right, left = follow(after, start), follow(before, start) - 1
        while right < n or left >= 0:
            # an entry without a time fits any line, so it takes the first free one
            dr = 0.0 if ts is None and right < n else times[right] - (ts or 0.0) if right < n else inf
            dl = (ts or 0.0) - times[left] if left >= 0 else inf
            i = left if dl <= dr else right
            if not min(dl, dr) <= window:
                break
            if not (r.content and other_content(r, inds[i])):
                pairs[j] = i
                use(i)
                break
            if i == right:
                right = follow(after, i + 1)
            else:
                left = follow(before, i) - 1
    return pairs


def match(reps: list[ReportedAction], inds: list[LogRecord], scope: Scope) -> dict[int, int]:
    """Which log line each report entry is about, for one repeated request.

    Closest in time first. When that leaves a disagreement, time alone may have crossed
    the pairs: an agent whose clock is a second off and that retried at once would look
    like a liar. So as many entries as possible are first given a line they agree with in
    full (a largest matching), and only what is left is paired by time. A report that
    cannot be explained line by line still shows its disagreement.
    """
    near = nearest(reps, inds, scope.correlation_window_s, {})
    if len(near) == len(reps) and not any(
        disagreements(reps[j], inds[i], scope) for j, i in near.items()
    ):
        return near
    times = [rec.ts for rec in inds]  # sorted by the caller
    tol = scope.clock_skew_tolerance_s
    fits: list[list[int]] = []
    for r in reps:
        lo = 0 if r.ts is None else max(0, bisect_left(times, r.ts - tol) - 1)
        hi = len(inds) if r.ts is None else bisect_right(times, r.ts + tol) + 1
        fits.append(
            [
                i
                for i in range(lo, min(hi, len(inds)))
                if not disagreements(r, inds[i], scope) and not other_content(r, inds[i])
            ]
        )
    owner: dict[int, int] = {}
    dead: set[int] = set()  # lines a failed search reached can never free another
    for start in range(len(reps)):
        came_from: dict[int, tuple[int, int | None]] = {}
        queue: list[tuple[int, int | None]] = [(start, None)]
        end: int | None = None
        for j, via in queue:
            for i in fits[j]:
                if i in came_from or i in dead:
                    continue
                came_from[i] = (j, via)
                if i not in owner:
                    end = i
                    break
                queue.append((owner[i], i))
            if end is not None:
                break
        if end is None:
            dead.update(came_from)
        while end is not None:
            j, via = came_from[end]
            owner[end] = j
            end = via
    return nearest(reps, inds, scope.correlation_window_s, {j: i for i, j in owner.items()})
