"""Offline tests for scripts/check_agent_mesh_facts.py (the network checks run weekly)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

from sakshi.ingest import MESH_RECEIPT_FIELDS

_PATH = Path(__file__).resolve().parent.parent / "scripts" / "check_agent_mesh_facts.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_agent_mesh_facts", _PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# Shaped like Agent Mesh's Go logging calls: nested calls inside the argument list,
# and a non-receipt log call that must not contribute keys.
GO = """
	logger.Infow("Border Crossing",
		"direction", "inbound",
		"principal", callerRes.Principal,
		"claims", api.FormatClaims(callerRes.Claims),
		"task", callerRes.TaskName,
		"path", backendPath,
	)
	logger.Warnf("other", "scope", x)
	logger.Infow("Border Crossing",
		"endpoint", "/sts/token",
		"decision", "deny",
		"reason", err.Error(),
	)
"""


def test_receipt_keys_reads_only_border_crossing_calls() -> None:
    keys = _load().receipt_keys(GO)
    assert keys == {"direction", "principal", "claims", "task", "path", "endpoint",
                    "decision", "reason"}
    assert "scope" not in keys  # from a non-receipt call


def test_default_field_map_reads_no_retired_key() -> None:
    mod = _load()
    read = {k for keys in MESH_RECEIPT_FIELDS.values() for k in keys}
    assert not (read & mod.RETIRED_KEYS)
    assert "capability" not in MESH_RECEIPT_FIELDS


def test_quote_normalization_ignores_markdown_and_case() -> None:
    norm = _load()._norm
    assert norm("joined by principal and `mesh_task`.") == norm("Joined by principal and mesh_task")
