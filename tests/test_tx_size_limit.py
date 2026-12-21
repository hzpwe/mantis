"""Regression tests for Solana 1232-byte raw tx limit, multi-chunk manifests, and 4 KiB auto-hybrid threshold."""

from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path
from typing import Any, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "mantis"))

from hybrid_storage import HYBRID_AUTO_THRESHOLD_BYTES
from mantis_drive import MantisDrive
from pricing import estimate_upload
from solana_transport import Keypair, b58encode, build_memo_transaction


class _MemBackend:
    name = "irys-arweave"

    def __init__(self) -> None:
        self.blobs: dict[str, bytes] = {}

    def get_price(self, byte_size: int) -> int:
        return 0

    def upload_blob(self, blob: bytes, filename: str, tags: Optional[list[tuple[str, str]]] = None) -> str:
        cid = f"ar_reg_{hashlib.sha256(blob).hexdigest()[:24]}"
        self.blobs[cid] = bytes(blob)
        return cid

    def download_blob(self, cid: str) -> bytes:
        return self.blobs[cid]


class _FakeTun:
    fee_mode = "fast"  # Worst-case overhead (+SetComputeUnitPrice instruction)


class _StrictSolanaTxTransport:
    """Transport that builds REAL serialized Solana transactions and enforces the 1232-byte limit."""

    def __init__(self, kp: Keypair, store: dict[str, tuple[str, int, int]]) -> None:
        self.keypair = kp
        self.tun = _FakeTun()
        self.store = store
        self._slot = 20000
        self._seq = len(store)
        self.max_tx_bytes = 0
        self._bh = b58encode(os.urandom(32))

    def send_memos_parallel(self, memos: list[str], progress_cb: Any = None) -> list[tuple[str, int]]:
        out = []
        for m in memos:
            # Build REAL legacy Solana tx in Fast mode (+priority fee) -> raises ValueError if > 1232B!
            tx_bytes = build_memo_transaction(
                self.keypair,
                self._bh,
                m,
                priority_micro_lamports=50_000,
            )
            assert len(tx_bytes) <= 1232, f"Serialized Solana tx exceeded 1232B: {len(tx_bytes)}"
            self.max_tx_bytes = max(self.max_tx_bytes, len(tx_bytes))
            self._seq += 1
            self._slot += 1
            sig = f"strict_sig_{self._seq:06d}"
            self.store[sig] = (m, 35000, self._slot)
            out.append((sig, len(tx_bytes)))
        return out

    def fetch_memos_parallel(self, sigs: list[str], on_batch_cb: Any = None) -> list[tuple[str, Optional[str], int, int]]:
        rows = [(s, *self.store.get(s, (None, 35000, 0))) for s in sigs]
        if on_batch_cb is not None:
            on_batch_cb(rows)
        return rows

    def list_all_signatures(self, limit_total: Any = None, stop_before: Any = None) -> list[dict[str, Any]]:
        return [
            {"signature": sig, "slot": slot, "blockTime": 1700000000 + slot, "err": None}
            for sig, (_m, _f, slot) in reversed(list(self.store.items()))
        ]


def test_18kb_inline_file_with_large_manifest_and_tags_stays_under_1232_bytes(tmp_path: Path) -> None:
    """Exact regression for 5e4e28b5e00afc56344dcab4a80df4ad.jpg (18.8 KB) in inline mode with busy manifest."""
    kp = Keypair.generate()
    store: dict[str, tuple[str, int, int]] = {}
    backend = _MemBackend()
    tr = _StrictSolanaTxTransport(kp, store)

    drv = MantisDrive(
        transport=tr,  # type: ignore[arg-type]
        master_key="regression-test-pw",
        pq_signer=None,
        cache_dir=tmp_path / "d1",
        network="devnet",
        storage_mode="auto",
        hybrid_backend=backend,
    )

    # Pre-populate 8 hybrid files so the compressed manifest exceeds 1 single Solana Memo tx (> 680B)!
    for i in range(8):
        drv.write_file(
            f"existing_asset_{i:02d}_{os.urandom(6).hex()}.jpg",
            os.urandom(12 * 1024),
            storage_mode="hybrid",
            tags=[f"batch{i}", "portfolio", "archive"],
        )

    # Now upload the exact 18.8 KB filename in forced INLINE mode with tags!
    jpg_bytes = os.urandom(19_251)  # 18.8 KiB incompressible
    m = drv.write_file(
        "5e4e28b5e00afc56344dcab4a80df4ad.jpg",
        jpg_bytes,
        storage_mode="inline",
        tags=["photo", "cover", "devnet"],
    )
    assert m.storage == "inline"
    assert tr.max_tx_bytes <= 1232

    # Confirm multi-chunk manifest was actually needed and reassembles cleanly on cold restart!
    manifest_chunks = drv.crypto.encrypt_manifest_chunks(drv._manifest)
    assert len(manifest_chunks) >= 2

    drv2 = MantisDrive(
        transport=_StrictSolanaTxTransport(kp, store),  # type: ignore[arg-type]
        master_key="regression-test-pw",
        pq_signer=None,
        cache_dir=tmp_path / "d2",
        network="devnet",
        storage_mode="auto",
        hybrid_backend=backend,
    )
    drv2.sync_from_chain()
    assert len(drv2.list_files()) == 9
    restored, _ = drv2.read_file("5e4e28b5e00afc56344dcab4a80df4ad.jpg", bypass_cache=True)
    assert restored == jpg_bytes
    assert drv2.list_files()["5e4e28b5e00afc56344dcab4a80df4ad.jpg"]["tags"] == ["cover", "devnet", "photo"]


def test_auto_mode_threshold_4kb_routes_18kb_to_arweave(tmp_path: Path) -> None:
    assert HYBRID_AUTO_THRESHOLD_BYTES == 4096

    # 18.8 KB routes to hybrid Arweave in auto mode
    est_18k = estimate_upload("5e4e28b5e00afc56344dcab4a80df4ad.jpg", 19_251, storage_mode="auto", sol_usd_price=100.0)
    assert est_18k["storage"] == "hybrid"

    # Tiny 1 KB note stays inline in auto mode
    est_1k = estimate_upload("note.txt", 1024, storage_mode="auto", sol_usd_price=100.0)
    assert est_1k["storage"] == "inline"

    kp = Keypair.generate()
    store: dict[str, tuple[str, int, int]] = {}
    backend = _MemBackend()
    drv = MantisDrive(
        transport=_StrictSolanaTxTransport(kp, store),  # type: ignore[arg-type]
        master_key="auto-4kb-pw",
        pq_signer=None,
        cache_dir=tmp_path,
        network="devnet",
        storage_mode="auto",
        hybrid_backend=backend,
    )
    m = drv.write_file("5e4e28b5e00afc56344dcab4a80df4ad.jpg", os.urandom(19_251))
    assert m.storage == "hybrid"
    assert m.sector_txs == 0
