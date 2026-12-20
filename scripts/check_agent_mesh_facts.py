"""Re-check the Agent Mesh facts Sakshi states, against GitHub, not memory.

Run from the repository root:

    python scripts/check_agent_mesh_facts.py

It checks four things and exits non-zero if any has drifted:

1. Releases: the latest Agent Mesh release is the one docs/agent-mesh-attestation.md
   names.
2. Advisories: the total, the Critical set, and the credential-exposure High match
   what the doc states.
3. Receipt shape: at the tag the parser follows (sakshi.ingest.MESH_RECEIPT_SOURCE),
   every key the parser's default field map reads is a key Agent Mesh's
   "Border Crossing" logging calls actually write, and none of the keys the parser
   used to assume (result, mesh_task, scope, event) is written.
4. Quotations: every quotation of Agent Mesh in the doc appears in the project's
   docs source at that tag.

A failure means the doc or the parser needs updating, not that the check should be
loosened. Network access to api.github.com and raw.githubusercontent.com is needed;
set GITHUB_TOKEN to avoid the unauthenticated rate limit.
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.request
from pathlib import Path

REPO = "google/agentmesh"
ROOT = Path(__file__).resolve().parent.parent
DOC = ROOT / "docs" / "agent-mesh-attestation.md"

# The facts the doc states (Corrections, 2026-12-20). Change these only together with
# the doc, and record the change in the doc's Corrections section.
EXPECTED_LATEST_RELEASE = "v0.4.0"
EXPECTED_ADVISORY_TOTAL = 12
EXPECTED_CRITICAL = {"GHSA-cgmg-9xf6-rrgw", "GHSA-r6hp-67wp-c7jx"}
EXPECTED_HIGH_CREDENTIAL = "GHSA-2g97-3v45-p9f4"

RECEIPT_TAG = "v0.4.0"
RECEIPT_FILES = (
    "internal/node/ingress.go",
    "internal/router/ingress.go",
    "internal/controlplane/sts.go",
)
DOC_SOURCES = (
    "site/content/docs/_index.md",
    "site/content/docs/contributing/security-architecture.md",
    "site/content/docs/reference/policy.md",
)
# Keys zap's production JSON encoder adds to every line (go-log v2 uses it).
ZAP_KEYS = {"ts", "level", "logger", "caller", "msg"}
# The keys an earlier parser assumed. Agent Mesh writes none of them in a receipt.
RETIRED_KEYS = {"result", "mesh_task", "scope", "event"}
# Quoted phrases in the doc that are Sakshi's own words, not Agent Mesh's.
OWN_WORDS = {"I allowed only what was in scope", "Border Crossing"}


def _get(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "sakshi-facts-check"})
    token = os.environ.get("GITHUB_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        req.add_header("Authorization", f"Bearer {token}")
    # Only the two fixed https hosts above are ever requested.
    with urllib.request.urlopen(req, timeout=30) as resp:
        data: bytes = resp.read()
        return data


def _api(path: str) -> object:
    return json.loads(_get(f"https://api.github.com/repos/{REPO}/{path}"))


def _raw(tag: str, path: str) -> str:
    return _get(f"https://raw.githubusercontent.com/{REPO}/{tag}/{path}").decode()


def receipt_keys(go_source: str) -> set[str]:
    """Keys passed to each ``Infow("Border Crossing", ...)`` call in a Go file."""
    keys: set[str] = set()
    lines = go_source.splitlines()
    i = 0
    while i < len(lines):
        if 'Infow("Border Crossing"' in lines[i]:
            depth = lines[i].count("(") - lines[i].count(")")
            while depth > 0 and i + 1 < len(lines):
                i += 1
                depth += lines[i].count("(") - lines[i].count(")")
                m = re.match(r'\s*"([a-z_]+)",', lines[i])
                if m:
                    keys.add(m.group(1))
        i += 1
    return keys


def _norm(s: str) -> str:
    s = s.replace("\u2019", "'").replace("\u2018", "'")
    s = re.sub(r"[`*_]", "", s)
    s = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", s)
    return re.sub(r"\s+", " ", s).strip().lower().rstrip(".,")


def main() -> int:
    sys.path.insert(0, str(ROOT / "src"))
    from sakshi.ingest import MESH_RECEIPT_FIELDS, MESH_RECEIPT_SOURCE

    failures: list[str] = []

    def check(ok: bool, label: str, detail: str) -> None:
        print(f"{'PASS' if ok else 'FAIL'}  {label}: {detail}")
        if not ok:
            failures.append(label)

    latest = _api("releases/latest")
    assert isinstance(latest, dict)
    check(latest["tag_name"] == EXPECTED_LATEST_RELEASE, "latest release",
          f"GitHub {latest['tag_name']}, doc {EXPECTED_LATEST_RELEASE}")

    advisories = _api("security-advisories?per_page=100")
    assert isinstance(advisories, list)
    critical = {a["ghsa_id"] for a in advisories if a["severity"] == "critical"}
    sev = {a["ghsa_id"]: a["severity"] for a in advisories}
    check(len(advisories) == EXPECTED_ADVISORY_TOTAL, "advisory total",
          f"GitHub {len(advisories)}, doc {EXPECTED_ADVISORY_TOTAL}")
    check(critical == EXPECTED_CRITICAL, "critical advisories",
          f"GitHub {sorted(critical)}, doc {sorted(EXPECTED_CRITICAL)}")
    check(sev.get(EXPECTED_HIGH_CREDENTIAL) == "high", "credential-exposure advisory",
          f"{EXPECTED_HIGH_CREDENTIAL} is {sev.get(EXPECTED_HIGH_CREDENTIAL)}")

    check(RECEIPT_TAG in MESH_RECEIPT_SOURCE, "parser source tag",
          f"parser follows {MESH_RECEIPT_SOURCE!r}, check reads {RECEIPT_TAG}")
    written: set[str] = set()
    for path in RECEIPT_FILES:
        written |= receipt_keys(_raw(RECEIPT_TAG, path))
    written |= ZAP_KEYS
    read = {k for keys in MESH_RECEIPT_FIELDS.values() for k in keys}
    check(read <= written, "parser keys are written by Agent Mesh",
          f"read {sorted(read)}; not written: {sorted(read - written) or 'none'}")
    check(not (RETIRED_KEYS & written), "retired keys are absent",
          f"written: {sorted(RETIRED_KEYS & written) or 'none'}")
    check("capability" not in MESH_RECEIPT_FIELDS and not ({"scope", "granted_scope"} & written),
          "no receipt carries a scope", "default map has no capability entry")

    text = re.sub(r"\s+", " ", DOC.read_text())
    words = {"one": 1, "two": 2, "three": 3, "four": 4, "nine": 9, "ten": 10,
             "eleven": 11, "twelve": 12, "thirteen": 13}
    m = re.search(r"latest release is (v[0-9.]+)", text)
    stated_latest = m.group(1) if m else None
    check(stated_latest == latest["tag_name"], "doc states the latest release",
          f"doc says {stated_latest}, GitHub {latest['tag_name']}")
    m = re.search(r"lists (\w+) advisories in all", text)
    stated_total = words.get(m.group(1)) if m else None
    check(stated_total == len(advisories), "doc states the advisory total",
          f"doc says {stated_total}, GitHub {len(advisories)}")
    m = re.search(r"including (\w+) rated Critical", text)
    stated_crit = words.get(m.group(1)) if m else None
    check(stated_crit == len(critical), "doc states the Critical count",
          f"doc says {stated_crit}, GitHub {len(critical)}")

    source = _norm(" ".join(_raw(RECEIPT_TAG, p) for p in DOC_SOURCES))
    quotes = [q for q in re.findall(r'"([^"]{3,})"', text) if q not in OWN_WORDS]
    missing = [q for q in quotes if _norm(q) not in source]
    check(not missing, "doc quotations match Agent Mesh docs",
          f"{len(quotes) - len(missing)} of {len(quotes)} found; missing: {missing or 'none'}")

    print(f"\n{'OK' if not failures else 'DRIFT'}: {len(failures)} check(s) failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
