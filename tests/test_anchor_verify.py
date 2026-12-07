"""verify_anchor: the out-of-band tip check (review finding #1 fail-closed).

verify_anchor delegates to Yukti's signed-tip anchor. These tests prove the three
outcomes - verified / unanchored / failed - with per-test ephemeral keys, so nothing
depends on a real signing key. The load-bearing case is ``unanchored``: an in-pack
tip alone is never certified as out-of-band evidence.
"""

from __future__ import annotations

import asyncio
import json
import subprocess
from pathlib import Path

import pytest

from yukti.core.evidence.anchor import (
    TipAnchor,
    allowed_signer_line,
    sign_tip,
    ssh_keygen_available,
)
from yukti.core.evidence.base import EvidenceRecord, EvidenceTier
from yukti.core.evidence.chain_file import ChainFileEvidenceStore, tip_of

from sakshi.evidence import verify_anchor

pytestmark = pytest.mark.skipif(
    not ssh_keygen_available(), reason="ssh-keygen not available in this environment"
)

IDENTITY = "anchor@sakshi.test"


def _keypair(tmp_path: Path, name: str = "k") -> tuple[Path, str]:
    """Generate an ephemeral ed25519 key; return (private key path, public key text)."""
    key = tmp_path / name
    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-f", str(key), "-N", "", "-C", IDENTITY, "-q"],
        check=True,
        capture_output=True,
    )
    return key, key.with_suffix(".pub").read_text().strip()


def _allowed(tmp_path: Path, identity: str, public_key: str, name: str = "allowed") -> Path:
    p = tmp_path / name
    p.write_text(allowed_signer_line(identity, public_key) + "\n", encoding="utf-8")
    return p


def _build_ledger(ledger: Path, payloads: list[dict[str, object]]) -> str:
    """Write a real chain ledger to ``ledger``; return its recomputed tip."""
    store = ChainFileEvidenceStore(ledger)
    for i, payload in enumerate(payloads):
        asyncio.run(
            store.write(
                EvidenceRecord(
                    sha256="",
                    trace_id="pack",
                    tier=EvidenceTier.DECISION_GRADE,
                    payload=payload,
                    timestamp=float(i),
                )
            )
        )
    return tip_of(ledger)


def _pack(tmp_path: Path, payloads: list[dict[str, object]]) -> tuple[Path, str]:
    """Build a pack dir with a real ledger and the cheap in-pack tip; return (pack, tip)."""
    pack = tmp_path / "pack"
    pack.mkdir()
    tip = _build_ledger(pack / "ledger.jsonl", payloads)
    (pack / "PUBLISHED_TIP.txt").write_text(tip + "\n")
    return pack, tip


def _write_anchor(pack: Path, tip: str, key: Path, identity: str = IDENTITY) -> None:
    anchor = TipAnchor(tip=tip, identity=identity, signature=sign_tip(tip, key_path=key))
    (pack / "TIP_ANCHOR.json").write_text(json.dumps(anchor.to_dict()), encoding="utf-8")


def test_verify_anchor_verified_for_a_signed_pack(tmp_path: Path) -> None:
    key, pub = _keypair(tmp_path)
    allowed = _allowed(tmp_path, IDENTITY, pub)
    pack, tip = _pack(tmp_path, [{"action": "a"}, {"action": "b"}])
    _write_anchor(pack, tip, key)
    status, problems = verify_anchor(pack, allowed_signers=allowed)
    assert status == "verified", problems


def test_verify_anchor_unanchored_when_only_the_in_pack_tip_exists(tmp_path: Path) -> None:
    # finding #1: an in-pack PUBLISHED_TIP.txt alone is NOT out-of-band evidence, so
    # verify_anchor fail-closes to "unanchored" and never to "verified".
    _, pub = _keypair(tmp_path)
    allowed = _allowed(tmp_path, IDENTITY, pub)
    pack, _tip = _pack(tmp_path, [{"action": "a"}])
    assert not (pack / "TIP_ANCHOR.json").exists()
    status, problems = verify_anchor(pack, allowed_signers=allowed)
    assert status == "unanchored"
    assert problems  # it says why; silence is never read as approval


def test_verify_anchor_failed_on_a_restitched_ledger(tmp_path: Path) -> None:
    # a full re-stitch: rebuild the ledger with different records. The chain is
    # internally valid, but the recomputed tip no longer matches the signed one, and
    # the holder cannot re-sign it. The anchor catches what the chain check cannot.
    key, pub = _keypair(tmp_path)
    allowed = _allowed(tmp_path, IDENTITY, pub)
    pack, tip = _pack(tmp_path, [{"action": "approve", "amount": 10}])
    _write_anchor(pack, tip, key)
    ledger = pack / "ledger.jsonl"
    ledger.unlink()
    _build_ledger(ledger, [{"action": "approve", "amount": 1_000_000}])
    status, problems = verify_anchor(pack, allowed_signers=allowed)
    assert status == "failed"
    assert problems


def test_verify_anchor_failed_for_an_untrusted_signer(tmp_path: Path) -> None:
    _, pub_trusted = _keypair(tmp_path, "trusted")
    key_attacker, _ = _keypair(tmp_path, "attacker")
    allowed = _allowed(tmp_path, IDENTITY, pub_trusted)
    pack, tip = _pack(tmp_path, [{"action": "a"}])
    _write_anchor(pack, tip, key_attacker)  # a valid signature, but not by a trusted key
    status, problems = verify_anchor(pack, allowed_signers=allowed)
    assert status == "failed"
    assert problems


def test_verify_anchor_failed_when_no_ledger(tmp_path: Path) -> None:
    _, pub = _keypair(tmp_path)
    allowed = _allowed(tmp_path, IDENTITY, pub)
    empty = tmp_path / "empty"
    empty.mkdir()
    status, problems = verify_anchor(empty, allowed_signers=allowed)
    assert status == "failed"
    assert any("ledger" in p for p in problems)
