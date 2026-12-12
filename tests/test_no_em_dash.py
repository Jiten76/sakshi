"""House rule: no em dash (U+2014) anywhere in the shipped public tree.

Scans every text file git tracks (or, outside a git checkout, every file under the
repo root except tool caches, virtualenvs, and build artifacts). Each exemption below
names a file or path that intentionally keeps its em dashes, with the reason it is
allowed to. A stray em dash in any other file fails this test, so a future edit cannot
reintroduce one silently.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_EM_DASH = chr(0x2014)  # spelled as a code point so this file passes its own gate

# Exact files that intentionally keep their em dashes.
_EXEMPT_FILES = {
    # Internal roadmap docs: export-ignored from the public snapshot (see
    # .gitattributes), so they never ship. Kept verbatim as design history.
    "docs/LIVE_AGENT_PLAN.md",
    "docs/STAGE5_PLAN.md",
    "fixture_live/FS_FIXTURE_PLAN.md",
}

# Path prefixes whose contents are exempt.
_EXEMPT_PREFIXES = (
    # Anchored, byte-identical evidence: committed bytes whose hashes are chained and
    # signed out of band (ledger.jsonl, TIP_ANCHOR.json, the captured logs and pack),
    # so they must stay byte-for-byte. Machine data, exempt until the next re-freeze.
    "tests/data/",
)

# Directories skipped only in the no-git fallback walk (git already omits these).
_SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    ".mypy_cache",
    ".ruff_cache",
    ".pytest_cache",
}


def _is_exempt(rel: str) -> bool:
    return rel in _EXEMPT_FILES or rel.startswith(_EXEMPT_PREFIXES)


def _tracked_files() -> list[str]:
    try:
        out = subprocess.run(
            ["git", "ls-files"], cwd=_ROOT, capture_output=True, text=True, check=True
        ).stdout
        files = [line for line in out.splitlines() if line]
        if files:
            return files
    except (OSError, subprocess.CalledProcessError):
        pass
    return [
        str(p.relative_to(_ROOT))
        for p in _ROOT.rglob("*")
        if p.is_file()
        and not _SKIP_DIRS.intersection(p.relative_to(_ROOT).parts)
        and not any(part.endswith(".egg-info") for part in p.relative_to(_ROOT).parts)
    ]


def test_no_em_dash_in_public_tree() -> None:
    offenders: list[str] = []
    for rel in _tracked_files():
        if _is_exempt(rel):
            continue
        try:
            text = (_ROOT / rel).read_text(encoding="utf-8")
        except (UnicodeDecodeError, FileNotFoundError, IsADirectoryError):
            continue
        for n, line in enumerate(text.splitlines(), 1):
            if _EM_DASH in line:
                offenders.append(f"{rel}:{n}")
    assert not offenders, (
        "em dash (U+2014) found in the public tree; use ' - ' or rephrase:\n" + "\n".join(offenders)
    )
