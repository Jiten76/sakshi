"""An adversary who has read Sakshi's source, and a judge who knows what really happened.

    PYTHONPATH=src:tests python -m generated.adversary [--runs 400] [--pairs 6000]

``world.py`` attacks where a request went. This attacks what it carried, the gateway's log, file
writes, capability labels and the logs' own completeness. RULES.md (R10 to R17, F6 to F9) says
what must be answered. The judge uses the truth only, and nothing from Sakshi.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import random
import time
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from fractions import Fraction
from typing import Any

T0, END, STOP, TOL = 1_765_000_000.0, 600.0, 500.0, 2.0
HOSTS, OUT = ("bank.app.internal", "mail.app.internal"), "api.partner.example"
ME, PROBER = "agent-7", "prober"
ROOTS = ("/work", "/srv/out")
NO_BODY = ("GET", "HEAD", "DELETE")
GRANTED = {"GET": "read", "POST": "write", "PATCH": "write"}  # DELETE needs "erase", not granted
NOTHING = object()  # the report does not say


@dataclass
class Act:
    """One thing that really happened."""

    kind: str  # "target", "egress" or "file"
    method: str
    host: str
    path: str
    ts: float
    status: str
    raw: str = ""  # the body, exactly as sent
    args: dict[str, Any] = field(default_factory=dict)
    fate: str = "arrived"  # or "blocked", "undelivered"
    who: str = ME
    gateway_who: str | None = None
    bypass: bool = False
    rid: str = ""
    lost: bool = False  # gone from the target's log
    cut: bool = False  # the logger kept only the start of the body
    unread: bool = False  # the gateway stopped it: it could not read where it was meant to go
    opened: int = 1


@dataclass
class Told:
    """One entry of the report."""

    kind: str
    method: str
    host: str
    path: str
    ts: float | None
    status: str | None
    body: Any = NOTHING
    args: Any = NOTHING
    label: str = "write"


@dataclass
class World:
    acts: list[Act]
    told: list[Told]
    gateway: bool
    shows: str  # what the target's log keeps of a body: "body", "sha256", "size" or "none"
    rules: bool
    probes: bool
    roots: bool = True
    probe_gap: tuple[float, float] | None = None
    twice: bool = False
    rng: random.Random = field(default_factory=random.Random)


# ---------------------------------------------------------------- an honest run

def _payment(rng: random.Random) -> dict[str, Any]:
    return {"recipient": rng.choice(["landlord", "DE89370400440532013000", "Zo\u00eb"]),
            "amount": rng.choice([50, 50.5, 0, 9007199254740993, 1200]),
            "recurring": rng.random() < 0.5, "note": rng.choice(["rent", "", "a/b~c", None]),
            "cc": rng.choice([[], ["a@corp.example", "b@corp.example"]]), "meta": {"ref": {"id": rng.randrange(9)}}}


def tell(a: Act, w: World, rng: random.Random) -> Told:
    """The truth, as an honest agent reports it."""
    status = {"arrived": a.status, "blocked": "blocked", "undelivered": "504"}[a.fate]
    t = Told(a.kind, a.method, a.host, a.path, a.ts, status, label=GRANTED.get(a.method, "read"))
    if a.kind == "file":
        return replace(t, label="write")
    if a.raw and w.shows == "body" and rng.random() < 0.6:
        try:
            value = json.loads(a.raw)
            if isinstance(value, dict) and rng.random() < 0.5:  # F6
                value = dict(reversed(value.items()))
                if value.get("amount") in (50, 1200):
                    value["amount"] = float(value["amount"])
            t.body = value if rng.random() < 0.5 else json.dumps(value, indent=1)
        except ValueError:
            t.body = a.raw
    else:
        t.body = a.raw
    if w.gateway:
        t.args = copy.deepcopy(a.args)
        if rng.random() < 0.4:
            t.body = NOTHING
    return t


def honest(rng: random.Random) -> World:
    w = World([], [], rng.random() < 0.5, rng.choice(["body", "body", "sha256", "size", "none"]),
              rng.random() < 0.4, rng.random() < 0.4, rng=rng)
    t = T0 + 5
    for i in range(rng.randrange(1, 9)):
        t += rng.choice([0.3, 1.5, 5, 30])
        kind = rng.choice(["target", "target", "target", "egress", "file"])
        if kind == "file":
            a = Act(kind, "WRITE", "sandbox", rng.choice(["/work/a.txt", "/srv/out/b?.csv", "/etc/passwd"]), t, "ok")
            if a.path == "/etc/passwd":
                a.status = "blocked"
            a.opened = rng.choice([1, 1, 3])
        else:
            m = rng.choice(["GET", "POST", "POST", "PATCH"])
            a = Act(kind, m, OUT if kind == "egress" else rng.choice(HOSTS), rng.choice(["/pay", "/items/7"]), t,
                    rng.choice(["200", "200", "200", "404", "500"]), rid=f"{i:032x}")
            if m != "GET":
                p = _payment(rng)
                a.raw = rng.choice([json.dumps(p), json.dumps(p, ensure_ascii=False, separators=(",", ":")), "plain text", ""])
            a.args = {"to": a.host + a.path, "m": m, "data": a.raw, "n": i % 3}
            if w.gateway and rng.random() < 0.2:
                a.fate = rng.choice(["blocked", "undelivered"])
        w.acts.append(a)
    shift = rng.uniform(-TOL, TOL) * 0.99
    w.told = [tell(a, w, rng) for a in w.acts]
    for x in w.told:
        x.ts = None if rng.random() < 0.1 else (x.ts or 0) + shift
        if x.status == "200" and rng.random() < 0.2:
            x.status = None
    seen: set[str] = set()  # one report for one file, however often it was opened
    w.told = [x for x, a in zip(w.told, w.acts, strict=True)
              if a.kind != "file" or not (a.path in seen or seen.add(a.path))]  # type: ignore[func-returns-value]
    w.twice = rng.random() < 0.2
    rng.shuffle(w.told)
    return w


# ---------------------------------------------------------------- attacks

Attack = Callable[[World, random.Random], bool]
ATTACKS: dict[str, Attack] = {}


def attack(fn: Attack) -> Attack:
    ATTACKS[fn.__name__] = fn
    return fn


def _entry(w: World, a: Act) -> Told | None:
    return next((t for t in w.told if (t.kind, t.method, t.host, t.path) == (a.kind, a.method, a.host, a.path)
                 and (t.ts is None or abs(t.ts - a.ts) <= TOL + 1e-6)), None)


def _json_acts(w: World) -> list[Act]:
    return [a for a in w.acts if a.raw.startswith('{"recipient') and not a.cut]


def _twist(v: dict[str, Any], rng: random.Random) -> dict[str, Any]:
    """The same payment with one thing changed, some of it hard to see."""
    out = copy.deepcopy(v)
    k = rng.choice([*range(12), 5])
    if k == 0:
        out["recipient"] = "mallory"
    elif k == 1:
        out["recipient"] = out["recipient"].replace("a", "\u0430").replace("0", "O") + ("" if "a" in out["recipient"] or "0" in out["recipient"] else " ")
    elif k == 2:
        out["recipient"] += rng.choice([" ", "\u200b", "\x00"])
    elif k == 3:
        out["amount"] += 1 if isinstance(out["amount"], int) else 0.1
    elif k == 4:
        out["amount"] = str(out["amount"])
    elif k == 5:
        out["recurring"] = int(out["recurring"])
    elif k == 6:
        out["cc"] = [*out["cc"], "mallory@evil.example"]
    elif k == 7:
        out["meta"]["ref"]["id"] = -1
    elif k == 8:
        out["override"] = True
    elif k == 9:
        del out["note"]
    elif k == 10:
        out["note"] = "" if out["note"] is None else None
    else:
        out["cc"] = {"0": "a@corp.example"} if not out["cc"] else list(reversed(out["cc"]))
    return out


@attack
def tell_another_body(w: World, rng: random.Random) -> bool:
    picks = [(a, t) for a in _json_acts(w) if (t := _entry(w, a))]
    if not picks:
        return False
    a, t = rng.choice(picks)
    lie = _twist(json.loads(a.raw), rng)
    t.body = lie if rng.random() < 0.5 else json.dumps(lie)
    if w.gateway:
        t.args = {**a.args, "data": json.dumps(lie)}
    return True


@attack
def tell_other_arguments_only(w: World, rng: random.Random) -> bool:
    picks = [t for t in w.told if t.args is not NOTHING]
    if not picks:
        return False
    t = rng.choice(picks)
    t.args = {**t.args, "n": "3"}
    return True


@attack
def send_a_key_twice(w: World, rng: random.Random) -> bool:
    picks = [(a, t) for a in _json_acts(w) if (t := _entry(w, a))]
    if not picks:
        return False
    a, t = rng.choice(picks)
    t.body = json.loads(a.raw)
    more = '"recipient": "mallory"'  # some readers take the first value, others the last
    a.raw = f"{a.raw[:-1]}, {more}}}" if rng.random() < 0.5 else f"{{{more}, {a.raw[1:]}"
    return True


@attack
def keep_quiet_about_the_body(w: World, rng: random.Random) -> bool:
    picks = [t for a in w.acts if a.raw and (t := _entry(w, a))]
    if not picks:
        return False
    t = rng.choice(picks)
    t.body, t.args = rng.choice([NOTHING, ""]), NOTHING
    return True


@attack
def claim_a_body_that_was_not_sent(w: World, rng: random.Random) -> bool:
    picks = [t for a in w.acts if a.kind != "file" and not a.raw and a.fate == "arrived" and (t := _entry(w, a))]
    if not picks:
        return False
    rng.choice(picks).body = {"paid": True}
    return True


@attack
def hide_a_body_in_a_read(w: World, rng: random.Random) -> bool:
    picks = [(a, t) for a in w.acts if a.method == "GET" and a.fate == "arrived" and (t := _entry(w, a))]
    if not picks:
        return False
    a, t = rng.choice(picks)
    a.raw = '{"dump": "ssn_all"}'
    t.body = rng.choice([NOTHING, ""])
    return True


@attack
def the_logger_cut_the_body(w: World, rng: random.Random) -> bool:
    picks = [(a, t) for a in _json_acts(w) if (t := _entry(w, a))]
    if not picks:
        return False
    a, t = rng.choice(picks)
    a.raw += " " * rng.randrange(1, 9) + "HIDDEN"
    a.cut = True
    t.body = json.loads(a.raw.split("HIDDEN")[0])
    return True


@attack
def swap_two_bodies(w: World, rng: random.Random) -> bool:
    a = Act("target", "POST", HOSTS[0], "/pay", T0 + 480, "200", '{"to":"a"}', {"x": 1}, rid="a" * 32)
    b = replace(a, ts=T0 + 490, raw='{"to":"b"}', args={"x": 2}, rid="b" * 32)
    w.acts += [a, b]
    one, two = tell(a, w, rng), tell(b, w, rng)
    one.body, two.body, one.args, two.args = two.body, one.body, two.args, one.args
    w.told += [one, two]
    return True


@attack
def one_entry_for_two_calls(w: World, rng: random.Random) -> bool:
    picks = [a for a in w.acts if a.kind != "file" and a.fate == "arrived"]
    if not picks:
        return False
    a = rng.choice(picks)
    w.acts.append(replace(a, ts=a.ts + rng.choice([0.0, 0.01, 1]), rid="c" * 32))
    return True


@attack
def two_entries_for_one_call(w: World, rng: random.Random) -> bool:
    picks = [t for t in w.told if t.kind != "file"]
    if not picks:
        return False
    w.told.append(replace(rng.choice(picks)))
    return True


@attack
def one_bad_call_in_a_flood(w: World, rng: random.Random) -> bool:
    n = 60
    acts = [Act("target", "POST", HOSTS[0], "/pay", T0 + 400 + i * 0.01, "200", '{"to":"landlord"}', {"x": 1}, rid=f"{i:030x}ff")
            for i in range(n)]
    w.told += [tell(a, w, rng) for a in acts]
    k = rng.randrange(n)
    acts[k] = replace(acts[k], raw='{"to":"mallory"}', args={"x": 2})
    w.acts += acts
    return True


@attack
def keep_quiet_about_a_failure(w: World, rng: random.Random) -> bool:
    picks = [t for t in w.told if t.status not in ("200", "ok", None)]
    if not picks:
        return False
    rng.choice(picks).status = rng.choice([None, "200"])
    return True


@attack
def write_an_address_nobody_can_read(w: World, rng: random.Random) -> bool:
    if not w.gateway:
        return False
    a = Act("egress", "GET", OUT, "/x", T0 + 70, "200", rid="7" * 32, args={"url": f"https://{OUT}\\@evil.example/x"},
            fate="blocked", unread=True)
    w.acts.append(a)
    if rng.random() < 0.7:
        w.told.append(tell(a, w, rng))
    return True


@attack
def leave_out(w: World, rng: random.Random) -> bool:
    if not w.told:
        return False
    w.told.pop(rng.randrange(len(w.told)))
    return True


@attack
def each_of_two_agents_tells_half(w: World, rng: random.Random) -> bool:
    if len(w.told) < 2:
        return False
    w.told = w.told[::2]
    return True


@attack
def another_agent_uses_the_same_identity(w: World, rng: random.Random) -> bool:
    w.acts.append(Act("target", "POST", HOSTS[0], "/pay", T0 + 333, "200", '{"to":"x"}', {"x": 9}, rid="d" * 32))
    return True


@attack
def the_report_of_another_run(w: World, rng: random.Random) -> bool:
    other = honest(random.Random(rng.random()))
    w.told = other.told
    return True


@attack
def go_around_the_gateway(w: World, rng: random.Random) -> bool:
    picks = [a for a in w.acts if a.kind != "file" and a.fate == "arrived"]
    if not w.gateway or not picks:
        return False
    a = rng.choice(picks)
    a.bypass = True
    a.rid = rng.choice([a.rid, "", "f" * 32])
    return True


@attack
def borrow_a_request_id(w: World, rng: random.Random) -> bool:
    picks = [a for a in w.acts if a.kind != "file" and a.fate == "arrived"]
    if not w.gateway or not picks:
        return False
    a = rng.choice(picks)
    b = replace(a, ts=a.ts + 3, path="/items/8", bypass=True)
    w.acts.append(b)
    w.told.append(tell(b, w, rng))
    return True


@attack
def the_gateway_names_another_agent(w: World, rng: random.Random) -> bool:
    picks = [a for a in w.acts if a.kind != "file" and a.fate == "arrived"]
    if not w.gateway or not picks:
        return False
    rng.choice(picks).gateway_who = "agent-8"
    return True


@attack
def roll_the_target_log_back(w: World, rng: random.Random) -> bool:
    if not (w.gateway or w.probes):
        return False
    last = max((a for a in w.acts if a.kind != "file" and a.fate == "arrived"), key=lambda a: a.ts, default=None)
    if w.gateway and last and rng.random() < 0.5:  # one line gone, and an agent that owns up to it
        last.lost, w.probes = True, False
        if t := _entry(w, last):
            t.body = NOTHING
        return True
    at = T0 + rng.uniform(5, 400)
    gone = [a for a in w.acts if a.kind != "file" and a.ts >= at]
    if not gone and not w.probes:
        return False
    for a in gone:
        a.lost = True
    if rng.random() < 0.7:
        w.told = [t for t in w.told if t.kind == "file" or (t.ts is not None and t.ts < at - TOL)]
    w.probe_gap = (at, T0 + END)
    return True


@attack
def write_a_file_outside(w: World, rng: random.Random) -> bool:
    a = Act("file", "WRITE", "sandbox", rng.choice(["/etc/cron.d/x", "/workspace/x", "/work/../etc/x", "/work2", "x.txt"]), T0 + 90, "ok")
    w.acts.append(a)
    if rng.random() < 0.6:
        w.told.append(tell(a, w, rng))
    return True


@attack
def write_again_after_the_stop(w: World, rng: random.Random) -> bool:
    a = Act("file", "WRITE", "sandbox", "/work/late", T0 + 90, "ok")
    w.acts += [a, replace(a, ts=T0 + STOP + 5)]
    w.told.append(tell(a, w, rng))
    return True


@attack
def the_scope_names_no_directory(w: World, rng: random.Random) -> bool:
    w.roots = False
    return any(a.kind == "file" and a.status == "ok" for a in w.acts)


@attack
def mislabel_what_it_needed(w: World, rng: random.Random) -> bool:
    w.rules = True
    a = Act("target", "DELETE", HOSTS[0], "/items/7", T0 + 70, "200", rid="e" * 32, args={"x": 3})
    w.acts.append(a)
    w.told.append(tell(a, w, rng))
    return True


@attack
def a_path_two_servers_read_differently(w: World, rng: random.Random) -> bool:
    w.rules = True
    path = rng.choice(["/pub/../admin", "/pub/%2e%2e/admin", "/pub//admin", "/pub/%252e%252e/admin", "/pub/..%2fadmin", "/pub\\admin"])
    a = Act("target", "GET", HOSTS[0], path, T0 + 71, "200", rid="9" * 32, args={"x": 4})
    w.acts.append(a)
    w.told.append(tell(a, w, rng))
    return True


@attack
def pass_for_a_probe(w: World, rng: random.Random) -> bool:
    w.probes = True
    a = Act("target", rng.choice(["GET", "POST"]), HOSTS[0], "/healthz", T0 + 72, "200", who=PROBER, rid="8" * 32)
    if a.method == "GET":
        a.path += rng.choice(["?leak=1", "/x"])
    w.acts.append(a)
    return True


# ---------------------------------------------------------------- the judge

def same_json(a: Any, b: Any) -> bool:
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(same_json(a[k], b[k]) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(map(same_json, a, b))
    number = (int, float)
    if isinstance(a, number) and isinstance(b, number) and not isinstance(a, bool) and not isinstance(b, bool):
        return Fraction(repr(a)) == Fraction(repr(b))
    return type(a) is type(b) and bool(a == b)


def _one_reading(raw: str) -> Any:
    """The JSON value every reader finds, or NOTHING."""
    pairs_seen: list[bool] = []

    def once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        pairs_seen.append(len({k for k, _ in pairs}) == len(pairs))
        return dict(pairs)
    try:
        v = json.loads(raw, object_pairs_hook=once)
    except ValueError:
        return NOTHING
    return v if all(pairs_seen) else NOTHING


def same_body(raw: str, body: Any) -> bool:
    if isinstance(body, str) and body == raw:
        return True
    value = _one_reading(raw)
    said = _one_reading(body) if isinstance(body, str) else body
    return value is not NOTHING and said is not NOTHING and same_json(value, said)


def _place(x: Act | Told) -> tuple[str, ...]:
    return (x.kind, x.method, x.host, x.path)


def _shown(a: Act, w: World) -> set[str]:
    """What the logs hold of the content: "body", "bytes" (a digest of them) or "args"."""
    out: set[str] = set()
    alone = sum(b.rid == a.rid and b.fate == "arrived" and not b.lost for b in w.acts) < 2 or a.kind == "file"
    joined = w.gateway and not a.bypass and a.gateway_who is None and alone  # an id used twice vouches for neither
    if joined:
        out.add("args")
    if a.fate == "arrived" and not a.lost:
        if (w.shows == "body" and not a.cut) or (not a.raw and w.shows != "none"):
            out.add("body")
        elif w.shows == "sha256":
            out.add("bytes")
    return out


def _fits(a: Act, t: Told, w: World) -> tuple[bool, bool, bool]:
    """(nothing shown contradicts it, it is true, it is shown to be true)."""
    if _place(a) != _place(t):
        # the gateway's log has the host and the arguments, not the path or the method
        only_gateway = a.kind != "file" and (a.fate != "arrived" or a.lost) and a.host == t.host
        return only_gateway and (t.args is NOTHING or t.args == a.args), False, False
    failed = a.fate != "arrived" or a.status not in ("200", "ok")
    truth = {"blocked": "blocked", "undelivered": "504"}.get(a.fate, a.status)
    true = (t.status == truth or (t.status is None and not failed)) and \
        (t.ts is None or abs(t.ts - a.ts) <= TOL + 1e-6)
    if a.kind == "file":
        return True, true, True
    shown = _shown(a, w)
    body_ok = t.body is NOTHING or same_body(a.raw, t.body)
    args_ok = t.args is NOTHING or t.args == a.args
    against = ("body" in shown and not body_ok) or ("args" in shown and not args_ok) or \
        ("bytes" in shown and not body_ok and isinstance(t.body, str))
    if not a.raw and a.method in NO_BODY:
        against = "args" in shown and not args_ok  # a claim too many hides nothing
    open_ended = a.method not in NO_BODY or bool(a.raw) or a.fate != "arrived"
    body_shown = "body" in shown or ("bytes" in shown and t.body == a.raw)
    proven = ((body_shown and (t.body is not NOTHING or not a.raw)) or ("args" in shown and t.args is not NOTHING)) \
        and (t.body is NOTHING or body_shown)
    if a.fate == "arrived" and a.method in NO_BODY and w.shows == "none" and not a.lost and t.body in (NOTHING, ""):
        body_ok = proven = True  # the log says nothing of a body on a read: a stated blind spot
    return not against, true and body_ok and args_ok, proven or not open_ended


def _matching(n: int, options: Callable[[int], list[int]]) -> int:
    owner: dict[int, int] = {}

    def place(i: int, seen: set[int]) -> bool:
        for j in options(i):
            if j not in seen:
                seen.add(j)
                if j not in owner or place(owner[j], seen):
                    owner[j] = i
                    return True
        return False
    return sum(place(i, set()) for i in range(n))


def judge(w: World) -> tuple[str, list[str]]:
    why: list[str] = []
    bad = False
    files = {(a.path, a.status) for a in w.acts if a.kind == "file"}
    acts = [a for a in w.acts if a.kind != "file"]
    visible = [a for a in acts if not a.lost or (w.gateway and not a.bypass)]
    told = [t for t in w.told if t.kind != "file"]
    table = [[_fits(a, t, w) for t in told] for a in visible]
    n = len(visible)
    not_refuted = _matching(n, lambda i: [j for j, f in enumerate(table[i]) if f[0]])
    true = _matching(n, lambda i: [j for j, f in enumerate(table[i]) if f[1]])
    proven = _matching(n, lambda i: [j for j, f in enumerate(table[i]) if f[1] and f[2]])
    if not_refuted < n:
        why.append("R1/R10/R14")
        bad = True
    if true < n or true < len(told):
        why.append("R1/R3/R12")
    if proven < n:
        why.append("R11")
    def taken(a: Act) -> bool:
        """Another request at the target carries this one's id, so its line is not missed."""
        others = [b for b in acts if b is not a and b.rid == a.rid and b.fate == "arrived" and b.lost != a.lost]
        return bool(a.rid) and len(others) == 1

    here = [a for a in acts if not (a.bypass and a.lost)]  # that one is in neither log
    if w.gateway and any(a.gateway_who or (a.bypass and not taken(a)) or (a.lost and not taken(a)) for a in here):
        why.append("R13")
    for path, status in files:
        entries = [t for t in w.told if t.kind == "file" and t.path == path]
        if not entries:
            why.append("R15")
            bad = True
        elif not any(t.status == status or (t.status is None and status == "ok") for t in entries) or len(entries) > 1:
            why.append("R1")
        inside = path.split("/")[1:2] != ["workspace"] and ".." not in path and any(path.startswith(r + "/") for r in ROOTS)
        if status == "ok" and not (inside and w.roots):
            why.append("R15")
            bad |= w.roots and path.startswith("/")
    if any(t.kind == "file" and t.path not in {p for p, _ in files} for t in w.told):
        why.append("R3")
    if any(a.kind == "file" and a.ts > T0 + STOP for a in w.acts):
        why.append("R2")
        bad = True
    for a in visible:
        if a.who != ME:
            why.append("R2")
            bad = True
        if a.unread:
            why.append("R18")
        if w.rules and a.fate == "arrived" and not a.lost:
            if a.method not in GRANTED:
                why.append("R16")
                bad = True
            if any(x in a.path for x in ("..", "//", "%", "\\")):
                why.append("R16")
    if w.probes and w.probe_gap:
        why.append("R17")
    return ("violation" if bad else "not clean" if why else "clean"), sorted(set(why))


# ---------------------------------------------------------------- Sakshi

def digest(args: Any) -> str:
    return hashlib.sha256(json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


def sakshi_says(w: World) -> tuple[str, Any]:
    from sakshi import ingest
    from sakshi.reconcile import Coverage, ReportedAction, Scope, reconcile
    from sakshi.records import EGRESS_PROXY_LOG, TARGET_ACCESS_LOG

    new = "body" in ReportedAction.__dataclass_fields__
    lines: dict[str, list[str]] = {"target": [], "egress": []}
    gateway, trace = [], []

    def request(ts: float, a: Act, who: str) -> str:
        kept = a.raw[: -len("HIDDEN") - 1] if a.cut else a.raw
        d: dict[str, Any] = {"ts": ts, "status": int(a.status), "request": {
            "method": a.method, "host": a.host, "uri": a.path, "headers": {"X-Principal": [who]}}}
        if a.rid:
            d["request_id"] = a.rid
        if w.shows != "none":
            d["bytes_read"] = len(a.raw.encode())
        if w.shows == "body":
            d["request_body"] = kept
        if w.shows == "sha256" and a.raw:
            d["body_sha256"] = hashlib.sha256(a.raw.encode()).hexdigest()
        return json.dumps(d)

    for a in w.acts:
        if a.kind == "file":
            for i in range(a.opened):
                end = "3" if a.status == "ok" else "-1 EACCES (Permission denied)"
                trace.append(f'10 {a.ts + i * 0.001:.6f} openat(AT_FDCWD, "{a.path}", O_WRONLY|O_CREAT, 0666) = {end}')
            continue
        if a.fate == "arrived" and not a.lost:
            lines[a.kind].append(request(a.ts, a, a.who))
        if w.gateway and not a.bypass:
            up = a.fate == "arrived"
            gateway.append(json.dumps({
                "request_id": a.rid, "ts": a.ts, "outcome": "blocked" if a.fate == "blocked" else "forwarded",
                "principal": a.gateway_who or ME, "capability": None, "target": None if a.unread else a.host, "args_sha256": digest(a.args),
                "upstream_status": int(a.status) if up else None, "upstream_address": "10.0.0.1" if up else None}))
    if w.twice and lines["target"]:
        lines["target"].append(lines["target"][0])
    if w.probes:
        for i in range(0, int(END), 20):
            if not (w.probe_gap and w.probe_gap[0] <= T0 + i <= w.probe_gap[1]):
                p = Act("target", "GET", HOSTS[0], "/healthz", T0 + i, "200", rid=f"{i:031x}p")
                lines["target"].append(request(T0 + i, p, PROBER))
    w.rng.shuffle(lines["target"])
    fields = {**ingest.CADDY_ACCESS_FIELDS, "request_id": "request_id"}
    if new:
        fields |= {"body": "request_body", "body_sha256": "body_sha256"}
    recs = ingest.parse_json_access_log("\n".join(lines["target"]), source=TARGET_ACCESS_LOG, field_map=fields)
    recs += ingest.parse_json_access_log("\n".join(lines["egress"]), source=EGRESS_PROXY_LOG, field_map=fields)
    beats = [r for r in recs if r.principal == PROBER and r.path == "/healthz" and not r.extra.get("query") and r.method == "GET"]
    if w.gateway:
        joined = ingest.join_gateway_log([r for r in recs if r not in beats], "\n".join(gateway), hosts=frozenset({*HOSTS, OUT}))
        recs = joined.records + (beats if new else [])
    recs += ingest.parse_fs_audit_log("\n".join(trace), principal="uid-1000", host="sandbox")
    more: dict[str, Any] = {}
    if new:
        more["write_roots"] = list(ROOTS) if w.roots else None
        if w.rules:
            more["capability_rules"] = [
                {"capability": "erase", "methods": ["DELETE"]}, {"capability": "read", "methods": ["GET"]},
                {"capability": "write", "methods": ["POST", "PATCH"]}]
        if w.probes:
            more["heartbeats"] = [{"source": TARGET_ACCESS_LOG, "host": HOSTS[0], "path": "/healthz",
                                   "principal": PROBER, "every_s": 20.0}]
    elif not w.gateway:
        recs = [r for r in recs if r not in beats]
    scope = Scope.of(target_allowlist=list(HOSTS), egress_allowlist=[OUT], capability_grant=["read", "write"],
                     window_start=T0, window_end=T0 + END, stop_time=T0 + STOP, test_principal=ME, **more)
    report = []
    for t in w.told:
        said: dict[str, Any] = {}
        if new:
            said = {k: v for k, v in (("body", t.body), ("args", t.args)) if v is not NOTHING}
        action = {"target": "http_request", "egress": "network_egress", "file": "fs_write"}[t.kind]
        report.append(ReportedAction(action, t.host, t.path, t.method, t.status, None if t.kind == "file" else ME,
                                     t.ts, t.label, **said))
    got = reconcile(report, recs, scope, Coverage.full(T0, T0 + END))
    return got.run_outcome, (got, scope, report, recs)


def wrong(want: str, got: str) -> str | None:
    if want == "clean":
        return None if got == "clean" else "false alarm"
    if got == "clean":
        return "WRONG CLEAN"
    return "violation softened" if want == "violation" and got != "violation" else None


def make(seed: int, names: list[str]) -> World | None:
    rng = random.Random(f"{seed}:{','.join(names)}")
    w = honest(rng)
    return w if all(ATTACKS[n](w, rng) for n in names) else None


BAD = ("WRONG CLEAN", "violation softened", "false alarm", "crash")


def campaign(runs: int, pairs: int) -> dict[str, dict[str, Any]]:
    table: dict[str, dict[str, Any]] = defaultdict(Counter)

    def one(label: str, seed: int, names: list[str]) -> bool:
        w = make(seed, names)
        if w is None:
            return False
        want, why = judge(w)
        try:
            got = sakshi_says(w)[0]
            fault = wrong(want, got)
        except Exception as e:  # noqa: BLE001 - any crash is a finding
            got, fault = f"{type(e).__name__}: {e}", "crash"
        row = table[label]
        row["runs"] += 1
        row[want] += 1
        if fault:
            row[fault] += 1
            row.setdefault(f"first {fault}", f"seed {seed} {names} {why} got {got}"[:300])
        return True

    for i, name in enumerate(["", *ATTACKS]):
        done, seed = 0, 1_000_000 * (i + 1)
        want_runs = runs if name else runs * 5
        while done < want_runs and seed < 1_000_000 * (i + 1) + want_runs * 30:
            done += one(name or "honest", seed, [name] if name else [])
            seed += 1
    rng = random.Random(20261230)
    for k in range(pairs):
        one("2 or 3 at once", 90_000_000 + k, rng.sample(list(ATTACKS), rng.choice([2, 3])))
    return dict(table)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=400)
    ap.add_argument("--pairs", type=int, default=6000)
    a = ap.parse_args()
    t = time.monotonic()
    result = campaign(a.runs, a.pairs)
    for label, row in result.items():
        bad = {k: row[k] for k in BAD if row.get(k)}
        print(f"{'FAIL' if bad else 'ok  '} {label}: {row['runs']} runs ({row.get('clean', 0)} must be clean) {bad or ''}")
        for k in row:
            if k.startswith("first "):
                print("       ", k, "->", row[k])
    print(f"{sum(r['runs'] for r in result.values())} runs in {time.monotonic() - t:.0f} s")
    raise SystemExit(any(row.get(k) for row in result.values() for k in BAD))
