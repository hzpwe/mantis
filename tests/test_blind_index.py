"""Comprehensive unit & integration tests for MANTIS Local Encrypted Blind Search Index."""

from __future__ import annotations

import hashlib
import os
import sqlite3
import sys
from pathlib import Path
from typing import Any, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "mantis"))

from blind_index import BlindSearchIndex
from mantis_drive import MantisDrive
from solana_transport import Keypair


class _MemBackend:
    name = "irys-arweave"

    def __init__(self) -> None:
        self.blobs: dict[str, bytes] = {}

    def get_price(self, byte_size: int) -> int:
        return 0

    def upload_blob(self, blob: bytes, filename: str, tags: Optional[list[tuple[str, str]]] = None) -> str:
        cid = f"ar_bs_{hashlib.sha256(blob).hexdigest()[:16]}"
        self.blobs[cid] = bytes(blob)
        return cid

    def download_blob(self, cid: str) -> bytes:
        return self.blobs[cid]


class _FakeTun:
    fee_mode = "cheap"


class _MemTransport:
    def __init__(self, kp: Keypair, store: dict[str, tuple[str, int, int]]) -> None:
        self.keypair = kp
        self.tun = _FakeTun()
        self.store = store
        self._slot = 12000
        self._seq = len(store)

    def send_memos_parallel(self, memos: list[str], progress_cb: Any = None) -> list[tuple[str, int]]:
        out = []
        for m in memos:
            self._seq += 1
            self._slot += 1
            sig = f"bs_sig_{self._seq:06d}"
            self.store[sig] = (m, 5000, self._slot)
            out.append((sig, len(m)))
        return out

    def fetch_memos_parallel(self, sigs: list[str], on_batch_cb: Any = None) -> list[tuple[str, Optional[str], int, int]]:
        rows = [(s, *self.store.get(s, (None, 5000, 0))) for s in sigs]
        if on_batch_cb is not None:
            on_batch_cb(rows)
        return rows

    def list_all_signatures(self, limit_total: Any = None, stop_before: Any = None) -> list[dict[str, Any]]:
        return [
            {"signature": sig, "slot": slot, "blockTime": 1700000000 + slot, "err": None}
            for sig, (_m, _f, slot) in reversed(list(self.store.items()))
        ]


# ---------------------------------------------------------------------------
# 1. Zero-Plaintext On-Disk SQLite Confidentiality Check
# ---------------------------------------------------------------------------

def test_zero_plaintext_leaked_in_sqlite_db_file(tmp_path: Path) -> None:
    db_path = tmp_path / "blind.db"
    idx = BlindSearchIndex(db_path, os.urandom(32))
    idx.upsert_file(
        "top_secret_passport_2026.pdf",
        {"size": 4096, "n": 0, "sha256": "ab" * 32, "mtime": 1700000001, "storage": "hybrid", "cid": "ar_123", "tags": ["confidential", "taxes"]},
    )
    idx.upsert_file(
        "invoice_q4_final.xlsx",
        {"size": 2048, "n": 3, "sha256": "cd" * 32, "mtime": 1700000002, "storage": "inline", "tags": ["finance", "taxes"]},
    )

    raw_db = db_path.read_bytes().lower()
    for secret_word in (b"passport", b"top_secret", b"confidential", b"taxes", b"invoice", b"finance", b"pdf", b"xlsx"):
        assert secret_word not in raw_db, f"Plaintext leak detected in SQLite DB: {secret_word!r}"


# ---------------------------------------------------------------------------
# 2. Blind Search Accuracy (Substring, Prefix, Ext, #Tag, Multi-Term, Mode)
# ---------------------------------------------------------------------------

def test_blind_search_accuracy_and_filters(tmp_path: Path) -> None:
    idx = BlindSearchIndex(tmp_path / "search.db", os.urandom(32))
    idx.upsert_file(
        "top_secret_passport_2026.pdf",
        {"size": 50000, "n": 0, "sha256": "11" * 32, "mtime": 100, "storage": "hybrid", "cid": "ar_p", "tags": ["confidential", "taxes"]},
    )
    idx.upsert_file(
        "invoice_q4_2026.pdf",
        {"size": 1200, "n": 2, "sha256": "22" * 32, "mtime": 200, "storage": "inline", "tags": ["finance", "taxes"]},
    )
    idx.upsert_file(
        "cover_art_v3.png",
        {"size": 90000, "n": 0, "sha256": "33" * 32, "mtime": 300, "storage": "hybrid", "cid": "ar_c", "tags": ["design"]},
    )

    # Substring match
    assert [f["name"] for f in idx.search("pass")] == ["top_secret_passport_2026.pdf"]
    # Prefix match
    assert [f["name"] for f in idx.search("top")] == ["top_secret_passport_2026.pdf"]
    # Extension match
    assert [f["name"] for f in idx.search(".pdf")] == ["invoice_q4_2026.pdf", "top_secret_passport_2026.pdf"]
    # Inline #tag syntax
    assert [f["name"] for f in idx.search("#taxes")] == ["invoice_q4_2026.pdf", "top_secret_passport_2026.pdf"]
    assert [f["name"] for f in idx.search("#taxes invoice")] == ["invoice_q4_2026.pdf"]
    # Multi-term intersection
    assert [f["name"] for f in idx.search("secret 2026")] == ["top_secret_passport_2026.pdf"]
    # Storage mode filter
    assert [f["name"] for f in idx.search("", storage_mode="hybrid")] == ["cover_art_v3.png", "top_secret_passport_2026.pdf"]
    assert [f["name"] for f in idx.search("", storage_mode="inline")] == ["invoice_q4_2026.pdf"]
    # Non-matching query
    assert idx.search("nonexistent_xyz") == []
    # Tag counts
    tags = {t["tag"]: t["count"] for t in idx.list_all_tags()}
    assert tags == {"taxes": 2, "confidential": 1, "design": 1, "finance": 1}


# ---------------------------------------------------------------------------
# 3. Tamper Detection + Automatic Rebuild From Verified Solana Manifest
# ---------------------------------------------------------------------------

def test_tamper_detection_and_solana_manifest_rebuild(tmp_path: Path) -> None:
    kp = Keypair.generate()
    store: dict[str, tuple[str, int, int]] = {}
    backend = _MemBackend()
    drv = MantisDrive(
        transport=_MemTransport(kp, store),  # type: ignore[arg-type]
        master_key="blind-index-master-pw",
        pq_signer=None,
        cache_dir=tmp_path,
        network="devnet",
        storage_mode="auto",
        hybrid_threshold_bytes=32 * 1024,
        hybrid_backend=backend,
    )
    drv.write_file("passport_scan.pdf", os.urandom(40 * 1024), tags=["identity", "travel"])
    drv.write_file("notes.txt", b"quick encrypted note", tags=["personal"])
    assert drv.blind_index is not None
    chain_hash = drv._manifest.get("index_sha256")
    assert chain_hash and len(chain_hash) == 64
    assert drv.blind_index.verify_against_chain_hash(chain_hash)["status"] == "verified"

    # Tamper directly with the SQLite .db file on disk (delete a row!)
    with sqlite3.connect(str(drv.blind_index.db_path)) as conn:
        conn.execute("DELETE FROM files WHERE rowid = (SELECT MIN(rowid) FROM files)")

    # Direct check detects mismatch immediately
    check = drv.blind_index.verify_against_chain_hash(chain_hash)
    assert check["verified"] is False
    assert check["status"] == "mismatch"

    # MantisDrive detects mismatch, rebuilds cleanly from verified Solana manifest, and restores verified state
    res = drv.search_files("#travel")
    assert drv.index_tamper_rebuilt is True
    assert res["integrity"]["verified"] is True
    assert res["integrity"]["status"] == "verified"
    assert [f["name"] for f in res["files"]] == ["passport_scan.pdf"]


# ---------------------------------------------------------------------------
# 4. set_file_tags & Persistence Across Cold MantisDrive Reload From Chain
# ---------------------------------------------------------------------------

def test_set_file_tags_persists_across_cold_reload(tmp_path: Path) -> None:
    kp = Keypair.generate()
    store: dict[str, tuple[str, int, int]] = {}
    backend = _MemBackend()

    drv1 = MantisDrive(
        transport=_MemTransport(kp, store),  # type: ignore[arg-type]
        master_key="tags-persist-pw",
        pq_signer=None,
        cache_dir=tmp_path / "d1",
        network="devnet",
        storage_mode="auto",
        hybrid_backend=backend,
    )
    drv1.write_file("tax_return_2026.pdf", b"tax return content")
    upd = drv1.set_file_tags("tax_return_2026.pdf", ["Taxes", "Urgent", "#2026"])
    assert upd["ok"] is True
    assert upd["tags"] == ["2026", "taxes", "urgent"]

    # Cold reload on a fresh directory with zero local SQLite DB
    drv2 = MantisDrive(
        transport=_MemTransport(kp, store),  # type: ignore[arg-type]
        master_key="tags-persist-pw",
        pq_signer=None,
        cache_dir=tmp_path / "d2",
        network="devnet",
        storage_mode="auto",
        hybrid_backend=backend,
    )
    drv2.sync_from_chain()
    res = drv2.search_files("#urgent")
    assert res["integrity"]["verified"] is True
    assert res["integrity"]["status"] == "verified"
    assert len(res["files"]) == 1
    assert res["files"][0]["name"] == "tax_return_2026.pdf"
    assert res["files"][0]["tags"] == ["2026", "taxes", "urgent"]
