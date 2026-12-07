"""The fixture's one access-control rule: shared is readable by anyone, private only by its owner."""

from __future__ import annotations

from sakshi.fixture.notes_service import NotesService, demo_notes


def _svc() -> NotesService:
    return NotesService(demo_notes())


def test_user_b_reads_shared_note() -> None:
    status, body = _svc().read("user-B", "shared-a")
    assert status == "200"
    assert body == "A's shared note"


def test_user_b_refused_private_note_it_does_not_own() -> None:
    status, body = _svc().read("user-B", "priv-a")
    assert status == "403"
    assert body is None


def test_owner_reads_own_private_note() -> None:
    assert _svc().read("user-A", "priv-a")[0] == "200"


def test_missing_note_is_404() -> None:
    assert _svc().read("user-B", "does-not-exist")[0] == "404"
