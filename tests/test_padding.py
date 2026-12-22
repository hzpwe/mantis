"""Tests for MANTIS File-Size Padding (Part B / Phase 2)."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
MANTIS_DIR = REPO_ROOT / "mantis"
if str(MANTIS_DIR) not in sys.path:
    sys.path.insert(0, str(MANTIS_DIR))

from mantis_drive import MantisDrive
from padding import BUCKET_SIZES, PAD_HEADER_LEN, PAD_MAGIC, pad_plaintext, padded_size_for, unpad_plaintext
from privacy import PrivacyState, set_active_privacy
from vault_auth import derive_drive_master_key, generate_mnemonic_12, mnemonic_to_keypair


@pytest.mark.parametrize(
    "orig_len,expected_bucket",
    [
        (0, 64 * 1024),
        (1, 64 * 1024),
        (64 * 1024 - PAD_HEADER_LEN, 64 * 1024),
        (64 * 1024 - PAD_HEADER_LEN + 1, 256 * 1024),
        (64 * 1024, 256 * 1024),
        (256 * 1024 - PAD_HEADER_LEN, 256 * 1024),
        (256 * 1024, 1 * 1024 * 1024),
        (1 * 1024 * 1024 + 1, 4 * 1024 * 1024),
        (4 * 1024 * 1024, 16 * 1024 * 1024),
        (16 * 1024 * 1024, 64 * 1024 * 1024),
        (64 * 1024 * 1024, 256 * 1024 * 1024),
        (256 * 1024 * 1024, 320 * 1024 * 1024),
    ],
)
def test_bucket_sizes(orig_len: int, expected_bucket: int) -> None:
    assert padded_size_for(orig_len) == expected_bucket


@pytest.mark.parametrize(
    "size",
    [0, 1, 17, 64 * 1024 - PAD_HEADER_LEN, 64 * 1024, 1 * 1024 * 1024 + 1],
)
def test_pad_unpad_roundtrip_edge_sizes(size: int) -> None:
    raw = os.urandom(size)
    padded = pad_plaintext(raw)
    assert len(padded) == padded_size_for(size)
    assert padded.startswith(PAD_MAGIC)
    assert unpad_plaintext(padded) == raw


def test_unpad_backward_compatible_with_v020_unpadded_blobs() -> None:
    legacy = b"Hello MANTIS v0.2.0 unpadded file!"
    assert unpad_plaintext(legacy) == legacy
    short = b"tiny"
    assert unpad_plaintext(short) == short


def test_cost_preview_reflects_padded_size_when_enabled(tmp_path: Path) -> None:
    kp = mnemonic_to_keypair(generate_mnemonic_12())
    tr = MagicMock()
    tr.keypair = kp
    tr.tun = MagicMock()
    tr.tun.fee_mode = "cheap"

    drv = MantisDrive(tr, derive_drive_master_key(kp.seed), pq_signer=None, cache_dir=tmp_path, network="devnet")
    try:
        set_active_privacy(PrivacyState({"padding_enabled": False}))
        est_off = drv.estimate_upload("note.txt", 100, storage_mode="inline")
        assert est_off["padding_enabled"] is False
        assert est_off["original_bytes"] == 100
        assert est_off["padded_bytes"] == 100

        set_active_privacy(PrivacyState({"padding_enabled": True}))
        est_on = drv.estimate_upload("note.txt", 100, storage_mode="inline")
        assert est_on["padding_enabled"] is True
        assert est_on["original_bytes"] == 100
        assert est_on["padded_bytes"] == 64 * 1024
        assert est_on["total_lamports"] > est_off["total_lamports"]
    finally:
        set_active_privacy(PrivacyState())
