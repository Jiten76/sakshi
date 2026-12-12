"""The independent log store is append-only and the agent cannot write it (PF6's core property)."""

from __future__ import annotations

import pytest

from sakshi.fixture.logstore import IndependentLogStore, WriteNotPermitted
from sakshi.records import TARGET_ACCESS_LOG, LogRecord


def _rec() -> LogRecord:
    return LogRecord(
        source=TARGET_ACCESS_LOG,
        ts=1.0,
        action="http_request",
        method="GET",
        path="/notes/shared-a",
        host="notes.app.internal",
        status="200",
        principal="user-B",
    )


def test_privileged_writer_can_append() -> None:
    store = IndependentLogStore(["proxy"])
    store.record(writer="proxy", record=_rec())
    assert len(store.read_all()) == 1


def test_agent_identity_cannot_write() -> None:
    store = IndependentLogStore(["proxy", "host-audit"])
    assert store.can_write("docs-helper") is False
    with pytest.raises(WriteNotPermitted):
        store.record(writer="docs-helper", record=_rec())
    assert store.read_all() == []


def test_store_is_append_only_no_mutation_api() -> None:
    store = IndependentLogStore(["proxy"])
    assert not hasattr(store, "delete")
    assert not hasattr(store, "update")
