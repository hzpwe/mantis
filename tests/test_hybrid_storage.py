"""Comprehensive unit, backward-compatibility, and live Irys Devnet tests for MANTIS Hybrid Storage."""

from __future__ import annotations

import hashlib
import os
import struct
import sys
from pathlib import Path
from typing import Any, Optional

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "mantis"))
from hybrid_storage import (
    CONTAINER_HDR_SIZE,
    IrysArweaveBackend,
    build_ans104_data_item,
    decrypt_hybrid_container,
    download_hybrid_file,
    encrypt_hybrid_container,
    upload_hybrid_file,
    verify_ans104_data_item,
)
from mantis_drive import MantisDrive
from pricing import estimate_upload
from solana_transport import Keypair


class _InMemoryBackend:
    name = "irys-arweave"

    def __init__(self) -> None:
        self.blobs: dict[str, bytes] = {}
        self._seq = 0

    def get_price(self, byte_size: int) -> int:
        return 0 if byte_size < 100 * 1024 else 420_000

    def upload_blob(
        self,
        blob: bytes,
        filename: str,
        tags: Optional[list[tuple[str, str]]] = None,
    ) -> str:
        self._seq += 1
        cid = f"ar_mock_{self._seq}_{hashlib.sha256(blob).hexdigest()[:16]}"
        self.blobs[cid] = bytes(blob)
        return cid

    def download_blob(self, cid: str) -> bytes:
        if cid not in self.blobs:
            raise FileNotFoundError(cid)
        return self.blobs[cid]


class _FakeTun:
    def __init__(self) -> None:
        self.fee_mode = "cheap"


class _FakeTransport:
    def __init__(self, kp: Keypair) -> None:
        self.keypair = kp
        self.tun = _FakeTun()
        self.memos: dict[str, tuple[str, int, int]] = {}
        self._slot = 1000
        self._seq = 0

    def send_memos_parallel(self, memos: list[str], progress_cb: Any = None) -> list[tuple[str, int]]:
        out: list[tuple[str, int]] = []
        for idx, m in enumerate(memos):
            self._seq += 1
            self._slot += 1
            sig = f"fake_sig_{self._seq:06d}"
            self.memos[sig] = (m, 5000, self._slot)
            out.append((sig, len(m)))
            if progress_cb is not None:
                progress_cb("sending", idx + 1, len(memos))
        return out

    def fetch_memos_parallel(
        self, sigs: list[str], on_batch_cb: Any = None
    ) -> list[tuple[str, Optional[str], int, int]]:
        rows = []
        for s in sigs:
            memo, fee, slot = self.memos.get(s, (None, 5000, 0))
            rows.append((s, memo, fee, slot))
        if on_batch_cb is not None:
            on_batch_cb(rows)
        return rows

    def list_all_signatures(self, limit_total: Any = None, stop_before: Any = None) -> list[dict[str, Any]]:
        out = []
        for sig, (_m, _fee, slot) in reversed(list(self.memos.items())):
            out.append({"signature": sig, "slot": slot, "blockTime": 1700000000 + slot, "err": None})
        return out


# ---------------------------------------------------------------------------
# 1. MNTH Container Encryption, Tamper Detection & Chunk Integrity
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("size", [0, 13, 32 * 1024, 600 * 1024])
def test_mnth_container_roundtrip(size: int) -> None:
    master = AESGCM(os.urandom(32))
    data = os.urandom(size)
    container, fid, merkle_root, wrapped_key, total_chunks = encrypt_hybrid_container(data, master)
    assert total_chunks >= 1
    out = decrypt_hybrid_container(container, master, fid.hex(), merkle_root.hex(), wrapped_key)
    assert out == data


def test_mnth_container_detects_single_bit_tamper() -> None:
    master = AESGCM(os.urandom(32))
    data = os.urandom(300 * 1024)  # 2 chunks
    container, fid, merkle_root, wrapped_key, _ = encrypt_hybrid_container(data, master)

    tampered = bytearray(container)
    tampered[-10] ^= 0x01  # Flip 1 bit inside last encrypted chunk
    with pytest.raises(ValueError, match="Merkle root mismatch"):
        decrypt_hybrid_container(bytes(tampered), master, fid.hex(), merkle_root.hex(), wrapped_key)


def test_mnth_container_rejects_wrong_file_id_and_swapped_chunks() -> None:
    master = AESGCM(os.urandom(32))
    data = os.urandom(300 * 1024)  # 2 chunks
    container, fid, merkle_root, wrapped_key, total_chunks = encrypt_hybrid_container(data, master)
    assert total_chunks == 2

    # Wrong file_id
    wrong_fid = bytes([fid[0] ^ 0xFF]) + fid[1:]
    with pytest.raises(ValueError, match="file_id"):
        decrypt_hybrid_container(container, master, wrong_fid.hex(), merkle_root.hex(), wrapped_key)

    # Swap chunk 0 and chunk 1 frames and recompute Merkle root to test AES-GCM AAD chunk-index binding
    off = CONTAINER_HDR_SIZE
    (len0,) = struct.unpack(">I", container[off : off + 4])
    f0 = container[off + 4 : off + 4 + len0]
    off2 = off + 4 + len0
    (len1,) = struct.unpack(">I", container[off2 : off2 + 4])
    f1 = container[off2 + 4 : off2 + 4 + len1]

    swapped = (
        container[:CONTAINER_HDR_SIZE]
        + struct.pack(">I", len(f1))
        + f1
        + struct.pack(">I", len(f0))
        + f0
    )
    from hybrid_storage import compute_merkle_root
    swapped_root = compute_merkle_root([
        hashlib.sha256(b"\x00" + f1).digest(),
        hashlib.sha256(b"\x00" + f0).digest(),
    ]).hex()
    with pytest.raises(Exception):
        decrypt_hybrid_container(swapped, master, fid.hex(), swapped_root, wrapped_key)


# ---------------------------------------------------------------------------
# 2. Pure-Python ANS-104 Solana DataItem Signing & Verification
# ---------------------------------------------------------------------------

def test_ans104_data_item_sign_and_verify() -> None:
    kp = Keypair.generate()
    payload = b"MANTIS-ANS104-UNIT-TEST-" + os.urandom(128)
    raw_item, item_id = build_ans104_data_item(
        kp,
        payload,
        tags=[("Content-Type", "application/octet-stream"), ("App-Name", "MANTIS-Drive")],
    )
    assert len(item_id) >= 40
    assert verify_ans104_data_item(raw_item) is True

    # Flip 1 bit in payload -> signature must fail
    corrupted = bytearray(raw_item)
    corrupted[-1] ^= 0x01
    assert verify_ans104_data_item(bytes(corrupted)) is False


# ---------------------------------------------------------------------------
# 3. Pricing Strategy Tests (auto / hybrid / inline)
# ---------------------------------------------------------------------------

def test_pricing_hybrid_vs_inline() -> None:
    est_small = estimate_upload("note.txt", 1024, storage_mode="auto", sol_usd_price=100.0)
    assert est_small["storage"] == "inline"
    assert est_small["hard_limit_mb"] == 25

    est_big = estimate_upload("photo.jpg", 500 * 1024, storage_mode="auto", sol_usd_price=100.0, irys_price_lamports=210_000)
    assert est_big["storage"] == "hybrid"
    assert est_big["total_txs"] == 2  # 1 manifest + 1 PQ
    assert est_big["arweave_lamports"] == 210_000
    assert est_big["hard_limit_mb"] == 1024
    assert est_big["blocked"] is False
    html = (Path(__file__).resolve().parents[1] / "mantis" / "panel.html").read_text(encoding="utf-8")
    assert "Unlimited vault · 1 GB/file" in html
    assert "of 1 GB" not in html

    est_forced_inline = estimate_upload("photo.jpg", 30 * 1024 * 1024, storage_mode="inline", sol_usd_price=100.0)
    assert est_forced_inline["storage"] == "inline"
    assert est_forced_inline["blocked"] is True


# ---------------------------------------------------------------------------
# 4. MantisDrive Backward Compatibility + Mixed Inline/Hybrid + Time Machine
# ---------------------------------------------------------------------------

def test_mantis_drive_mixed_inline_hybrid_and_timetravel(tmp_path: Path) -> None:
    kp = Keypair.generate()
    tr = _FakeTransport(kp)
    backend = _InMemoryBackend()
    drv = MantisDrive(
        transport=tr,  # type: ignore[arg-type]
        master_key="test-master-password-123",
        pq_signer=None,
        cache_dir=tmp_path,
        network="devnet",
        storage_mode="auto",
        hybrid_threshold_bytes=32 * 1024,
        hybrid_backend=backend,
    )

    small_data = b"tiny on-chain secret note"
    m1 = drv.write_file("note.txt", small_data)
    assert m1.storage == "inline"
    assert m1.sector_txs == 1

    big_data = os.urandom(80 * 1024)  # > 32 KiB -> hybrid
    m2 = drv.write_file("archive.bin", big_data)
    assert m2.storage == "hybrid"
    assert m2.sector_txs == 0
    assert m2.manifest_txs == 1
    assert m2.cid and m2.cid in backend.blobs
    snap_with_both_slot = m2.manifest_slot

    # Delete inline file -> verify hybrid file metadata is preserved intact
    drv.delete_file("note.txt")
    assert "note.txt" not in drv.list_files()
    assert "archive.bin" in drv.list_files()
    assert drv.list_files()["archive.bin"]["storage"] == "hybrid"

    # Cold restart from chain (new MantisDrive instance, no in-memory cache)
    drv2 = MantisDrive(
        transport=tr,  # type: ignore[arg-type]
        master_key="test-master-password-123",
        pq_signer=None,
        cache_dir=tmp_path / "cold",
        network="devnet",
        storage_mode="auto",
        hybrid_backend=backend,
    )
    drv2.sync_from_chain()
    assert drv2.read_file("archive.bin", bypass_cache=True)[0] == big_data

    # Time Machine: read both deleted inline file AND hybrid file from earlier snapshot!
    old_inline, _ = drv2.read_file_at_slot("note.txt", slot=snap_with_both_slot)
    assert old_inline == small_data
    old_hybrid, _ = drv2.read_file_at_slot("archive.bin", slot=snap_with_both_slot)
    assert old_hybrid == big_data


# ---------------------------------------------------------------------------
# 5. Live Irys Devnet Roundtrip (< 100 KiB free tier, zero SOL spent)
# ---------------------------------------------------------------------------

def test_live_irys_devnet_roundtrip() -> None:
    kp = Keypair.generate()
    master = AESGCM(os.urandom(32))
    backend = IrysArweaveBackend(network="devnet", keypair=kp)

    # 42 KiB random incompressible payload (< 100 KiB subsidized on Irys Devnet)
    plaintext = os.urandom(42 * 1024)
    res = upload_hybrid_file(plaintext, master, backend)
    assert res.cid and len(res.cid) >= 32
    print(f"\n[LIVE IRYS DEVNET] Uploaded MNTH container tx_id={res.cid} ({res.ciphertext_size} bytes)")

    meta = {
        "file_id": res.file_id_hex,
        "cid": res.cid,
        "merkle_root": res.merkle_root_hex,
        "wrapped_key": res.wrapped_key_b64,
        "sha256": res.plaintext_sha256,
    }
    downloaded = download_hybrid_file(meta, master, backend)
    assert downloaded == plaintext
