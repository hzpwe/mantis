"""MANTIS-DISK Core Virtual Drive Engine: Time-Travel + PQ Falcon-512 + Pre-Upload Pricing/Guard + Zero-Trace Wipe."""

from __future__ import annotations

import hashlib
import json
import math
import os
import subprocess
import time
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from blind_index import BlindSearchIndex, normalize_tags
from burner_wallet import BurnerWallet, prepare_burner_transport
from stealth_chain import DEFAULT_GAP_LIMIT, StealthManifestChain, prepare_stealth_transport
from metadata_scrubber import scrub_metadata_bytes
from padding import pad_plaintext, padded_size_for, unpad_plaintext
from privacy import get_active_privacy
from crypto_engine import (
    DEFAULT_SECTOR_SIZE,
    KIND_MANIFEST,
    KIND_PQ_SIG,
    KIND_SECTOR,
    CryptoEngine,
    DecryptedManifestChunk,
    DecryptedPqSig,
    DecryptedSector,
    zero_bytearray,
)
from pq_signer import PqSigner
from encrypted_sharing import (
    ShareGrant,
    create_share_envelope,
    decrypt_share_envelope,
    decrypt_shared_container,
    ed25519_pubkey_to_x25519,
    try_decrypt_share_memo,
)
from hybrid_storage import (
    HYBRID_AUTO_THRESHOLD_BYTES,
    IrysArweaveBackend,
    StorageBackend,
    download_hybrid_file,
    DEFAULT_CHUNK_SIZE,
    encrypt_hybrid_container,
    unwrap_file_key,
)
from pricing import compress_payload, estimate_upload, resolve_storage_strategy
from solana_transport import LAMPORTS_PER_SOL, SolanaDevnetTransport, extract_inline_memo, b58decode


@dataclass
class SnapshotInfo:
    rev: int
    slot: int
    block_time: int
    manifest_sig: str
    manifest: dict[str, Any]
    pq_verified: bool = False
    pq_sig_tx: Optional[str] = None
    pq_verify_ms: float = 0.0

    def public_dict(self) -> dict[str, Any]:
        active_files = [
            {
                "name": k,
                "size": int(v.get("size", 0)),
                "sectors": int(v.get("n", len(v.get("sectors", [])))),
                "sha256": str(v.get("sha256", ""))[:12],
                "storage": str(v.get("storage", "inline")),
                "backend": str(v.get("backend", "solana-memo")),
                "cid": v.get("cid"),
            }
            for k, v in sorted(self.manifest.get("files", {}).items())
            if not v.get("deleted", False)
        ]
        return {
            "rev": self.rev,
            "slot": self.slot,
            "block_time": self.block_time,
            "manifest_sig": self.manifest_sig,
            "file_count": len(active_files),
            "files": active_files,
            "pq_verified": self.pq_verified,
            "pq_sig_tx": self.pq_sig_tx,
            "pq_verify_ms": round(self.pq_verify_ms, 3),
        }


def cleanup_legacy_disk_caches(cache_dir: Optional[str | Path]) -> int:
    """Remove any legacy v0.2.0 pubkey-named cache/DB files from ~/.mantis/ for Duress Vault plausible deniability."""
    if cache_dir is None:
        return 0
    base = Path(cache_dir)
    if not base.is_dir():
        return 0
    removed = 0
    patterns = (
        "tx_cache_*.json",
        "tx_cache_*.json.tmp",
        "mantis_blind_index_*.db",
        "mantis_blind_index_*.db-journal",
        "mantis_blind_index_*.db-wal",
        "mantis_blind_index_*.db-shm",
    )
    for pat in patterns:
        for fp in base.glob(pat):
            try:
                if fp.is_file():
                    fp.unlink()
                    removed += 1
            except OSError:
                pass
    return removed


@dataclass
class OpMetrics:
    op: str
    filename: str
    file_bytes: int
    sector_txs: int
    manifest_txs: int
    total_txs: int
    elapsed_s: float
    total_fee_lamports: int
    fee_mode: str = "cheap"
    tx_signatures: list[str] = field(default_factory=list)
    tx_sizes: list[int] = field(default_factory=list)
    pq_sig_tx: Optional[str] = None
    pq_sign_ms: float = 0.0
    manifest_slot: int = 0
    compressed_bytes: int = 0
    compression: str = "none"
    storage: str = "inline"
    cid: Optional[str] = None
    used_burner: bool = False
    burner_pubkey: str = ""
    burner_key_wiped: bool = False
    stealth_epoch: Optional[int] = None
    stealth_pubkey: str = ""
    metadata_stripped: bool = False
    metadata_bytes_removed: int = 0
    metadata_status: str = "clean"
    metadata_warning: Optional[str] = None

    @property
    def fee_sol(self) -> float:
        return self.total_fee_lamports / LAMPORTS_PER_SOL

    @property
    def fee_per_tx_lamports(self) -> float:
        return self.total_fee_lamports / self.total_txs if self.total_txs else 0.0


class MantisDrive:
    """Encrypted virtual filesystem stored purely as SPL Memo v2 transactions on Solana."""

    def __init__(
        self,
        transport: SolanaDevnetTransport,
        master_key: str,
        sector_size: int = DEFAULT_SECTOR_SIZE,
        pq_signer: Optional[PqSigner] = None,
        crypto: Optional[CryptoEngine] = None,
        cache_dir: Optional[str | Path] = None,
        network: str = "devnet",
        storage_mode: str = "auto",
        hybrid_threshold_bytes: int = HYBRID_AUTO_THRESHOLD_BYTES,
        hybrid_backend: Optional[StorageBackend] = None,
    ):
        self.transport = transport
        self.crypto = crypto if crypto is not None else CryptoEngine(master_key, transport.keypair.pubkey_bytes, sector_size=sector_size)
        self.sector_size = sector_size
        self.pq_signer: Optional[PqSigner] = pq_signer
        self._manifest: dict[str, Any] = {"v": 1, "rev": 0, "files": {}}
        self._snapshots: list[SnapshotInfo] = []
        self._pq_sigs_by_hash: dict[str, tuple[str, bytes]] = {}
        self._sector_sigs: dict[str, dict[int, str]] = {}
        self._file_cache: dict[str, bytearray] = {}
        self._seen_sigs: set[str] = set()
        self._snapshot_sigs: set[str] = set()
        self._manifest_chunks: dict[str, dict[int, tuple[bytes, str, int, int, int]]] = {}

        self.time_travel_slot: Optional[int] = None
        self.read_only: bool = False

        self.last_metrics: Optional[OpMetrics] = None
        self.last_estimate: Optional[dict[str, Any]] = None
        self.session_spent_lamports: int = 0
        self.session_tx_count: int = 0
        self.storage_mode: str = storage_mode if storage_mode in ("auto", "hybrid", "inline") else "auto"
        self.hybrid_threshold_bytes: int = max(0, int(hybrid_threshold_bytes))
        self.hybrid_backend: Optional[StorageBackend] = hybrid_backend
        self.mounted: bool = True
        self.last_read_bps: float = 0.0
        self.last_write_bps: float = 0.0
        self.latest_pq_verified: bool = False
        self.latest_pq_verify_ms: float = 0.0
        self.progress_cb = None
        self.network: str = "mainnet" if network == "mainnet" else "devnet"
        self.cache_dir: Optional[Path] = Path(cache_dir) if cache_dir is not None else None
        self._tx_cache: dict[str, dict[str, Any]] = {}
        self._history_complete: bool = False
        self.index_tamper_rebuilt: bool = False
        self._index_integrity: dict[str, Any] = {"verified": True, "local_hash": "", "chain_hash": None, "status": "unanchored", "rebuilt": False}
        self.stealth_chain: Optional[StealthManifestChain] = (
            StealthManifestChain(self.transport.keypair.seed)
            if getattr(getattr(self.transport, "keypair", None), "seed", None) and len(self.transport.keypair.seed) == 32
            else None
        )
        if self.cache_dir is not None:
            cleanup_legacy_disk_caches(self.cache_dir)
        self.blind_index: Optional[BlindSearchIndex] = None
        if not self.crypto.wiped:
            self.blind_index = BlindSearchIndex(":memory:", bytes(self.crypto.key_buf))

    def local_cache_bytes(self) -> int:
        return sum(len(buf) for buf in self._file_cache.values())

    def _get_hybrid_backend(self) -> StorageBackend:
        if self.hybrid_backend is None:
            self.hybrid_backend = IrysArweaveBackend(
                network=self.network,
                keypair=self.transport.keypair,
                transport=self.transport,
            )
        return self.hybrid_backend

    @staticmethod
    def _copy_manifest_entry(v: dict[str, Any]) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "id": v["id"],
            "size": v["size"],
            "mtime": v.get("mtime", 0),
            "sha256": v.get("sha256", ""),
            "n": v.get("n", len(v.get("sectors", []))),
            "deleted": False,
        }
        if v.get("cmp"):
            entry["cmp"] = v["cmp"]
        if v.get("sectors"):
            entry["sectors"] = list(v["sectors"])
        if v.get("storage") == "hybrid":
            for fk in (
                "file_id",
                "storage",
                "backend",
                "cid",
                "merkle_root",
                "wrapped_key",
                "chunk_size",
                "total_chunks",
                "ciphertext_size",
                "updated_at",
            ):
                if fk in v:
                    entry[fk] = v[fk]
        if v.get("tags"):
            entry["tags"] = normalize_tags(v.get("tags"))
        return entry


    def _sync_blind_index(self, force_rebuild: bool = False) -> dict[str, Any]:
        """Verify local SQLite blind index against Solana manifest index_sha256; rebuild on mismatch or drift."""
        if self.blind_index is None or self.crypto.wiped:
            return {"verified": False, "local_hash": "", "chain_hash": self._manifest.get("index_sha256"), "status": "unanchored", "rebuilt": False}
        chain_hash = self._manifest.get("index_sha256")
        res = self.blind_index.verify_against_chain_hash(chain_hash)
        active_count = len(self.list_files())
        indexed_count = len(self.blind_index.search()) if res.get("local_hash") != "corrupted" else -1
        needs_rebuild = force_rebuild or (res["status"] == "mismatch") or (indexed_count != active_count)
        if needs_rebuild:
            if res["status"] == "mismatch" and not force_rebuild:
                self.index_tamper_rebuilt = True
            self.blind_index.rebuild_from_manifest(self._manifest)
            res = self.blind_index.verify_against_chain_hash(chain_hash)
        self._index_integrity = {**res, "rebuilt": self.index_tamper_rebuilt}
        return self._index_integrity

    def search_files(
        self,
        query: str = "",
        tag: Optional[str] = None,
        storage_mode: Optional[str] = None,
        tags: Optional[list[str] | str] = None,
    ) -> dict[str, Any]:
        """Fast client-side blind search over encrypted SQLite index with Solana integrity verification."""
        integrity = self._sync_blind_index()
        if self.blind_index is None:
            active = self.list_files()
            files = [
                {
                    "name": k,
                    "size": int(v.get("size", 0)),
                    "sectors": int(v.get("n", len(v.get("sectors", [])))),
                    "sha256": str(v.get("sha256", ""))[:12],
                    "mtime": int(v.get("mtime", 0)),
                    "storage": str(v.get("storage", "inline")),
                    "backend": str(v.get("backend", "solana-memo")),
                    "cid": v.get("cid"),
                    "gateway_url": (f"https://gateway.irys.xyz/{v['cid']}" if v.get("cid") else None),
                    "tags": normalize_tags(v.get("tags")),
                }
                for k, v in sorted(active.items())
            ]
            return {"files": files, "total": len(files), "all_tags": [], "integrity": integrity}
        files = self.blind_index.search(query=query, tag=tag, storage_mode=storage_mode)
        all_tags = self.blind_index.list_all_tags()
        return {"files": files, "total": len(files), "all_tags": all_tags, "integrity": integrity}

    def set_file_tags(self, filename: str, tags: list[str] | str) -> dict[str, Any]:
        """Update tags on an existing file, recompute blind index SHA-256, and commit 1 Solana manifest tx."""
        if self.crypto.wiped:
            raise PermissionError("Key was wiped from this PC")
        if self.read_only:
            raise PermissionError("MANTIS-DISK is in read-only Time-Travel mode (EROFS)")
        clean_name = filename.lstrip("/")
        active = self.list_files()
        if clean_name not in active:
            raise FileNotFoundError(clean_name)

        clean_tags = normalize_tags(tags)
        new_files: dict[str, Any] = {}
        for k, v in self._manifest.get("files", {}).items():
            if v.get("deleted", False):
                continue
            entry = self._copy_manifest_entry(v)
            if k == clean_name:
                if clean_tags:
                    entry["tags"] = clean_tags
                else:
                    entry.pop("tags", None)
            new_files[k] = entry

        new_manifest: dict[str, Any] = {
            "v": 1,
            "rev": int(self._manifest.get("rev", 0)) + 1,
            "files": new_files,
        }
        if self.blind_index is not None:
            new_manifest["index_sha256"] = self.blind_index.rebuild_from_manifest(new_manifest)

        manifest_memos = self.crypto.encrypt_manifest_chunks(new_manifest)
        n_man = len(manifest_memos)
        extra_memos = list(manifest_memos)
        pq_digest_hex: Optional[str] = None
        pq_wire_sig: Optional[bytes] = None
        if self.pq_signer is not None:
            pq_res = self.pq_signer.sign_manifest(new_manifest)
            pq_digest_hex = pq_res.manifest_sha256.hex()
            pq_wire_sig = pq_res.wire_sig
            extra_memos.append(self.crypto.encrypt_pq_sig(pq_res.manifest_sha256, pq_res.wire_sig))

        extra_results = self.transport.send_memos_parallel(extra_memos)
        sig = extra_results[0][0]
        pq_sig_tx = extra_results[n_man][0] if len(extra_results) > n_man else None
        extra_sigs = [x for x, _sz in extra_results]
        fee_rows = self.transport.fetch_memos_parallel(extra_sigs)
        fee = sum(f for _s, _m, f, _sl in fee_rows)
        slot = next((sl for s_id, _m, _f, sl in fee_rows if s_id == sig), 0)

        now_ts = int(time.time())
        self._manifest = new_manifest
        for (e_sig, _e_sz), e_memo in zip(extra_results, extra_memos):
            self._tx_cache[e_sig] = {"m": e_memo, "s": slot, "t": now_ts}
        self.save_tx_cache()
        if pq_digest_hex and pq_sig_tx and pq_wire_sig:
            self._pq_sigs_by_hash[pq_digest_hex] = (pq_sig_tx, pq_wire_sig)
        self._snapshots.insert(
            0,
            SnapshotInfo(
                rev=new_manifest["rev"],
                slot=slot,
                block_time=now_ts,
                manifest_sig=sig,
                manifest=new_manifest,
                pq_verified=pq_sig_tx is not None,
                pq_sig_tx=pq_sig_tx,
            ),
        )
        for s_sig in extra_sigs:
            self._seen_sigs.add(s_sig)
        self._snapshot_sigs.add(sig)
        self.session_spent_lamports += fee
        self.session_tx_count += len(extra_sigs)
        self._sync_blind_index()
        return {
            "ok": True,
            "filename": clean_name,
            "tags": clean_tags,
            "index_sha256": new_manifest.get("index_sha256"),
            "tx_sig": sig,
        }

    def estimate_upload(
        self,
        filename: str,
        raw_bytes_or_size: bytes | bytearray | int,
        sol_usd_price: Optional[float] = None,
        storage_mode: Optional[str] = None,
        padding_enabled: Optional[bool] = None,
    ) -> dict[str, Any]:
        mode = storage_mode or self.storage_mode
        raw_len = len(raw_bytes_or_size) if isinstance(raw_bytes_or_size, (bytes, bytearray)) else int(raw_bytes_or_size)
        pad_on = bool(get_active_privacy().settings.get("padding_enabled", False)) if padding_enabled is None else bool(padding_enabled)
        eff_len = padded_size_for(raw_len) if pad_on else raw_len
        eff_input: bytes | bytearray | int = eff_len if pad_on else raw_bytes_or_size
        strategy = resolve_storage_strategy(eff_len, mode, self.hybrid_threshold_bytes)
        irys_lamports: Optional[int] = None
        if strategy == "hybrid":
            try:
                est_blob = eff_len + 21 + max(1, (eff_len + 262143) // 262144) * 32
                irys_lamports = self._get_hybrid_backend().get_price(est_blob)
            except Exception:
                irys_lamports = None
        est = estimate_upload(
            filename=filename,
            raw_bytes_or_size=eff_input,
            sector_size=self.sector_size,
            fast_mode=(self.transport.tun.fee_mode == "fast"),
            pq_enabled=(self.pq_signer is not None),
            sol_usd_price=sol_usd_price,
            storage_mode=mode,
            hybrid_threshold_bytes=self.hybrid_threshold_bytes,
            irys_price_lamports=irys_lamports,
        )
        est["padding_enabled"] = pad_on
        est["original_bytes"] = raw_len
        est["padded_bytes"] = eff_len
        self.last_estimate = est
        return est

    def compute_burner_required_lamports(
        self,
        size_bytes: int,
        storage_mode: Optional[str] = None,
        padding_enabled: Optional[bool] = None,
        op: str = "upload",
    ) -> dict[str, Any]:
        """Compute accurate required lamports for a one-time burner wallet (live Irys quote + 20% buffer + stealth manifest gas)."""
        stealth_gas_lamports = 1_500_000
        if op == "delete":
            est = self.estimate_upload("delete.bin", 1, storage_mode="inline", padding_enabled=False)
            req_lamports = stealth_gas_lamports
            return {
                "required_lamports": req_lamports,
                "required_sol": round(req_lamports / LAMPORTS_PER_SOL, 6),
                "estimate": est,
                "op": "delete",
            }
        est = self.estimate_upload(
            "pending.bin",
            max(1, int(size_bytes)),
            storage_mode=storage_mode,
            padding_enabled=padding_enabled,
        )
        base_total = int(est.get("total_lamports") or 0)
        buffered = int(math.ceil(base_total * 1.20)) + stealth_gas_lamports
        min_floor = 5_000_000 if est.get("storage") == "hybrid" else 1_500_000
        req_lamports = max(min_floor, buffered)
        return {
            "required_lamports": req_lamports,
            "required_sol": round(req_lamports / LAMPORTS_PER_SOL, 6),
            "estimate": est,
            "op": "upload",
        }

    def upload_with_guard(
        self,
        filename: str,
        data: bytes | int,
        confirm_heavy: bool = False,
        override_limit: bool = False,
        sol_usd_price: Optional[float] = None,
        storage_mode: Optional[str] = None,
        tags: Optional[list[str] | str] = None,
        use_burner: Optional[bool] = None,
        burner_wallet: Optional[BurnerWallet] = None,
        allow_main_wallet_funding: bool = False,
    ) -> dict[str, Any]:
        est = self.estimate_upload(filename, data, sol_usd_price=sol_usd_price, storage_mode=storage_mode)
        if est["blocked"] and not override_limit:
            return {"ok": False, "status": "blocked", "estimate": est}
        if est["requires_confirmation"] and not confirm_heavy:
            return {"ok": False, "status": "confirm_required", "estimate": est}
        if not isinstance(data, (bytes, bytearray)):
            raise ValueError("Actual upload requires raw bytes")
        m = self.write_file(
            filename,
            data if isinstance(data, bytes) else bytes(data),
            storage_mode=storage_mode,
            tags=tags,
            use_burner=use_burner,
            burner_wallet=burner_wallet,
            allow_main_wallet_funding=allow_main_wallet_funding,
        )
        return {
            "ok": True,
            "status": "uploaded",
            "estimate": est,
            "actual": {
                "filename": m.filename,
                "file_bytes": m.file_bytes,
                "compressed_bytes": m.compressed_bytes,
                "compression": m.compression,
                "total_txs": m.total_txs,
                "total_fee_lamports": m.total_fee_lamports,
                "total_fee_sol": m.fee_sol,
                "elapsed_s": round(m.elapsed_s, 3),
                "manifest_slot": m.manifest_slot,
                "tx_signatures": m.tx_signatures,
                "pq_sig_tx": m.pq_sig_tx,
                "pq_sign_ms": round(m.pq_sign_ms, 3),
                "storage": m.storage,
                "cid": m.cid,
                "used_burner": m.used_burner,
                "burner_pubkey": m.burner_pubkey,
                "burner_key_wiped": m.burner_key_wiped,
                "stealth_epoch": m.stealth_epoch,
                "stealth_pubkey": m.stealth_pubkey,
                "metadata_stripped": m.metadata_stripped,
                "metadata_bytes_removed": m.metadata_bytes_removed,
                "metadata_status": m.metadata_status,
                "metadata_warning": m.metadata_warning,
            },
            "metadata_warning": m.metadata_warning,
        }

    def wipe_local_cache(self) -> None:
        for buf in self._file_cache.values():
            zero_bytearray(buf)
        self._file_cache.clear()
        self._sector_sigs.clear()
        self._snapshots.clear()
        self._pq_sigs_by_hash.clear()
        self._manifest_chunks.clear()
        self._manifest = {"v": 1, "rev": 0, "files": {}}

    def wipe_zero_trace(self, mountpoint: Optional[str | Path] = None) -> dict[str, Any]:
        cached_bufs = list(self._file_cache.values())
        for buf in cached_bufs:
            zero_bytearray(buf)
        cache_all_zeroed = all(all(b == 0 for b in buf) for buf in cached_bufs)
        self._file_cache.clear()
        self._sector_sigs.clear()
        self._snapshots.clear()
        self._pq_sigs_by_hash.clear()
        self._manifest_chunks.clear()
        self._manifest = {"v": 1, "rev": 0, "files": {}}
        self._tx_cache.clear()
        if self.blind_index is not None:
            try:
                self.blind_index.close()
            except Exception:
                pass
            self.blind_index = None
        legacy_removed = cleanup_legacy_disk_caches(self.cache_dir)
        tx_cache_removed = legacy_removed > 0

        key_zeroed = self.crypto.wipe_key()
        if self.pq_signer is not None and hasattr(self.pq_signer, "wipe"):
            self.pq_signer.wipe()
        if self.stealth_chain is not None:
            self.stealth_chain.wipe()
        fuse_unmounted = True
        if mountpoint is not None:
            mp = str(mountpoint)
            try:
                with open("/proc/mounts", "r", encoding="utf-8") as f:
                    if mp in f.read():
                        subprocess.run(["fusermount3", "-u", mp], check=False)
                        time.sleep(0.25)
                with open("/proc/mounts", "r", encoding="utf-8") as f:
                    fuse_unmounted = mp not in f.read()
            except Exception:
                fuse_unmounted = False

        self.mounted = False
        return {
            "key_zeroed": key_zeroed,
            "key_len_bytes": len(self.crypto.key_buf),
            "cache_all_zeroed": cache_all_zeroed,
            "tx_cache_removed": tx_cache_removed,
            "cache_bytes_remaining": self.local_cache_bytes(),
            "fuse_unmounted": fuse_unmounted,
        }

    def tx_cache_path(self) -> Optional[Path]:
        # Strictly in-memory tx_cache: never write pubkey-named cache files to disk (Duress Vault plausible deniability).
        return None

    def save_tx_cache(self) -> None:
        # No-op: tx_cache lives strictly in RAM and is wiped on exit.
        return

    def _apply_entries(self, items: list[tuple[str, Optional[str], int, int]]) -> None:
        """Merge raw encrypted memo items into in-memory state atomically (never wipes existing snapshots)."""
        if not items or self.crypto.wiped:
            return
        snapshots: list[SnapshotInfo] = list(self._snapshots)
        snapshot_sigs: set[str] = set(self._snapshot_sigs)
        sector_index: dict[str, dict[int, str]] = {fid: dict(m) for fid, m in self._sector_sigs.items()}
        pq_by_hash: dict[str, tuple[str, bytes]] = dict(self._pq_sigs_by_hash)

        for sig, memo, slot, block_time in items:
            self._seen_sigs.add(sig)
            if not memo:
                continue
            decoded = self.crypto.decrypt_memo(memo)
            if decoded is None:
                continue
            kind, payload = decoded
            if kind == KIND_MANIFEST and isinstance(payload, DecryptedManifestChunk):
                mid_hex = payload.manifest_id.hex()
                bucket = self._manifest_chunks.setdefault(mid_hex, {})
                bucket[payload.chunk_idx] = (payload.data, sig, int(slot or 0), int(block_time or 0), payload.total_chunks)
                if len(bucket) == payload.total_chunks:
                    try:
                        assembled = b"".join(bucket[i][0] for i in range(payload.total_chunks))
                        man_obj = json.loads(zlib.decompress(assembled).decode("utf-8"))
                        rep_sig = bucket[0][1]
                        rep_slot = max(bucket[i][2] for i in range(payload.total_chunks))
                        rep_bt = max(bucket[i][3] for i in range(payload.total_chunks))
                        if rep_sig not in snapshot_sigs:
                            snapshot_sigs.add(rep_sig)
                            snapshots.append(
                                SnapshotInfo(
                                    rev=int(man_obj.get("rev", 0)),
                                    slot=rep_slot,
                                    block_time=rep_bt,
                                    manifest_sig=rep_sig,
                                    manifest=man_obj,
                                )
                            )
                    except Exception:
                        pass
            elif kind == KIND_MANIFEST and isinstance(payload, dict):
                if sig not in snapshot_sigs:
                    snapshot_sigs.add(sig)
                    snapshots.append(
                        SnapshotInfo(
                            rev=int(payload.get("rev", 0)),
                            slot=int(slot or 0),
                            block_time=int(block_time or 0),
                            manifest_sig=sig,
                            manifest=payload,
                        )
                    )
            elif kind == KIND_SECTOR and isinstance(payload, DecryptedSector):
                fid = payload.file_id.hex()
                sector_index.setdefault(fid, {})[payload.sector_idx] = sig
            elif kind == KIND_PQ_SIG and isinstance(payload, DecryptedPqSig):
                pq_by_hash[payload.manifest_sha256.hex()] = (sig, payload.wire_sig)

        snapshots.sort(key=lambda s: (s.rev, s.slot), reverse=True)

        if self.pq_signer is not None:
            for snap in snapshots:
                if snap.pq_verified and snap.pq_sig_tx:
                    continue
                digest_hex = self.pq_signer.canonical_manifest_hash(snap.manifest).hex()
                if digest_hex in pq_by_hash:
                    pq_tx_sig, wire_sig = pq_by_hash[digest_hex]
                    vres = self.pq_signer.verify_manifest(snap.manifest, wire_sig)
                    snap.pq_verified = vres.valid
                    snap.pq_sig_tx = pq_tx_sig
                    snap.pq_verify_ms = vres.verify_ms

        self._sector_sigs = sector_index
        self._pq_sigs_by_hash = pq_by_hash
        self._snapshots = snapshots
        self._snapshot_sigs = snapshot_sigs

        if self.time_travel_slot is not None:
            try:
                self._apply_snapshot_for_slot(self.time_travel_slot)
            except Exception:
                pass
        elif snapshots:
            self._manifest = snapshots[0].manifest
            self.latest_pq_verified = snapshots[0].pq_verified
            self.latest_pq_verify_ms = snapshots[0].pq_verify_ms

    def load_tx_cache(self) -> int:
        # Strictly in-memory tx_cache; also remove any legacy disk cache files from older versions.
        cleanup_legacy_disk_caches(self.cache_dir)
        return 0

    def _discover_stealth_signatures(self, limit: Optional[int] = None, gap_limit: int = DEFAULT_GAP_LIMIT) -> list[dict[str, Any]]:
        if self.stealth_chain is None or self.stealth_chain.wiped:
            return []
        import inspect
        from concurrent.futures import ThreadPoolExecutor
        try:
            sig_params = inspect.signature(self.transport.list_all_signatures).parameters
        except Exception:
            return []
        if "address" not in sig_params:
            return []

        found: list[dict[str, Any]] = []
        consecutive_empty = 0
        epoch = 0

        # Fast path: single JSON-RPC batch per wave of gap_limit stealth addresses (1 HTTP POST, zero 429 burst!)
        if hasattr(self.transport, "list_signatures_batch"):
            wave_size = max(1, min(int(gap_limit), 8))
            while consecutive_empty < gap_limit:
                wave = list(range(epoch, epoch + wave_size))
                addrs = [self.stealth_chain.derive_keypair(ep).pubkey_b58 for ep in wave]  # type: ignore[union-attr]
                try:
                    by_addr = self.transport.list_signatures_batch(addrs, limit_total=limit)
                except Exception:
                    break
                for ep, addr in zip(wave, addrs):
                    ep_sigs = by_addr.get(addr) or []
                    if ep_sigs:
                        self.stealth_chain.note_used_epoch(ep)
                        found.extend(ep_sigs)
                        consecutive_empty = 0
                    else:
                        consecutive_empty += 1
                        if consecutive_empty >= gap_limit:
                            break
                if consecutive_empty >= gap_limit:
                    break
                epoch += wave_size
            return found

        batch_size = max(1, min(int(gap_limit), 4))

        def _probe(ep: int) -> tuple[int, list[dict[str, Any]], bool]:
            skp = self.stealth_chain.derive_keypair(ep)  # type: ignore[union-attr]
            try:
                return ep, self.transport.list_all_signatures(limit_total=limit, address=skp.pubkey_b58), True
            except Exception:
                return ep, [], False

        with ThreadPoolExecutor(max_workers=batch_size) as pool:
            while consecutive_empty < gap_limit:
                wave = list(range(epoch, epoch + batch_size))
                results = list(pool.map(_probe, wave))
                aborted = False
                for ep, ep_sigs, ok in results:
                    if not ok:
                        aborted = True
                        break
                    if ep_sigs:
                        self.stealth_chain.note_used_epoch(ep)
                        found.extend(ep_sigs)
                        consecutive_empty = 0
                    else:
                        consecutive_empty += 1
                        if consecutive_empty >= gap_limit:
                            break
                if aborted or consecutive_empty >= gap_limit:
                    break
                epoch += batch_size
        return found

    def _sync_sig_infos(self, sig_infos: list[dict[str, Any]]) -> bool:
        """Process getSignaturesForAddress entries using inline memos first, falling back to getTransaction only when needed."""
        if not sig_infos:
            return False
        sig_block_times = {s["signature"]: int(s.get("blockTime") or 0) for s in sig_infos}
        inline_items: list[tuple[str, Optional[str], int, int]] = []
        need_fetch_sigs: list[str] = []
        dirty_cache = False

        for s in sig_infos:
            sig = s["signature"]
            if sig in self._seen_sigs:
                continue
            slot = int(s.get("slot") or 0)
            bt = int(s.get("blockTime") or 0)
            if s.get("err") is not None:
                # Failed on-chain tx: mark as seen in cache so we never waste RPC calls on it again
                self._seen_sigs.add(sig)
                self._tx_cache[sig] = {"m": None, "s": slot, "t": bt}
                dirty_cache = True
                continue
            resolved, inline_memo = extract_inline_memo(s)
            if resolved:
                self._tx_cache[sig] = {"m": inline_memo, "s": slot, "t": bt}
                inline_items.append((sig, inline_memo, slot, bt))
                dirty_cache = True
            else:
                need_fetch_sigs.append(sig)

        if inline_items:
            self._apply_entries(inline_items)
            self._sync_blind_index()

        if need_fetch_sigs:
            def _on_batch(batch_items: list[tuple[str, Optional[str], int, int]]) -> None:
                nonlocal dirty_cache
                parsed: list[tuple[str, Optional[str], int, int]] = []
                for sig, memo, _fee, slot in batch_items:
                    bt = sig_block_times.get(sig, 0)
                    self._tx_cache[sig] = {"m": memo, "s": int(slot or 0), "t": bt}
                    parsed.append((sig, memo, int(slot or 0), bt))
                self._apply_entries(parsed)
                dirty_cache = True
                self.save_tx_cache()

            self.transport.fetch_memos_parallel(need_fetch_sigs, on_batch_cb=_on_batch)
            self._sync_blind_index()

        return dirty_cache

    def sync_from_chain(self, limit: Optional[int] = None, scan_stealth: bool = True, gap_limit: int = DEFAULT_GAP_LIMIT) -> dict[str, Any]:
        # Only stop early when we know our local cache already reached the bottom of history
        stop_set = self._seen_sigs if (limit is None and self._history_complete and len(self._seen_sigs) > 0) else None
        dirty_cache = False
        try:
            # Phase 1: Primary wallet FIRST — populates self._manifest & file list in ~1 RPC call!
            primary_sigs = list(self.transport.list_all_signatures(
                limit_total=limit,
                stop_before=stop_set,
            ))
            dirty_cache = self._sync_sig_infos(primary_sigs) or dirty_cache

            # Phase 2: Stealth HD manifest chain (single JSON-RPC batch wave + inline memos)
            if scan_stealth:
                stealth_sigs = self._discover_stealth_signatures(limit=limit, gap_limit=gap_limit)
                if stealth_sigs:
                    dirty_cache = self._sync_sig_infos(stealth_sigs) or dirty_cache

            if limit is None:
                self._history_complete = True
                dirty_cache = True
        finally:
            if dirty_cache:
                self.save_tx_cache()
        self._sync_blind_index()
        return self._manifest

    def list_snapshots(self) -> list[dict[str, Any]]:
        return [s.public_dict() for s in self._snapshots]

    def _apply_snapshot_for_slot(self, target_slot: int) -> SnapshotInfo:
        candidates = [s for s in self._snapshots if s.slot <= target_slot]
        if not candidates:
            raise ValueError(f"No snapshot found at or before slot {target_slot}")
        chosen = candidates[0]
        self._manifest = chosen.manifest
        self.time_travel_slot = chosen.slot
        self.read_only = True
        self.latest_pq_verified = chosen.pq_verified
        self.latest_pq_verify_ms = chosen.pq_verify_ms
        return chosen

    def set_time_travel(self, slot: Optional[int]) -> Optional[dict[str, Any]]:
        for buf in self._file_cache.values():
            zero_bytearray(buf)
        self._file_cache.clear()

        if slot is None:
            self.time_travel_slot = None
            self.read_only = False
            if self._snapshots:
                self._manifest = self._snapshots[0].manifest
                self.latest_pq_verified = self._snapshots[0].pq_verified
                self.latest_pq_verify_ms = self._snapshots[0].pq_verify_ms
            self._sync_blind_index(force_rebuild=True)
            return None

        if not self._snapshots:
            self.sync_from_chain()
        chosen = self._apply_snapshot_for_slot(int(slot))
        self._sync_blind_index(force_rebuild=True)
        return chosen.public_dict()

    def list_files(self) -> dict[str, dict[str, Any]]:
        files = self._manifest.get("files", {})
        return {name: meta for name, meta in files.items() if not meta.get("deleted", False)}

    def write_file(
        self,
        filename: str,
        data: bytes,
        storage_mode: Optional[str] = None,
        tags: Optional[list[str] | str] = None,
        padding_enabled: Optional[bool] = None,
        use_burner: Optional[bool] = None,
        burner_wallet: Optional[BurnerWallet] = None,
        allow_main_wallet_funding: bool = False,
    ) -> OpMetrics:
        if self.read_only:
            raise PermissionError("MANTIS-DISK is in read-only Time-Travel mode (EROFS)")
        clean_name = filename.lstrip("/")
        t0 = time.perf_counter()

        priv_cfg = get_active_privacy().settings
        pad_on = bool(priv_cfg.get("padding_enabled", False)) if padding_enabled is None else bool(padding_enabled)
        burner_on = bool(priv_cfg.get("burner_wallets_enabled", False)) if use_burner is None else bool(use_burner)
        strip_on = bool(priv_cfg.get("strip_metadata", True))
        metadata_stripped = False
        metadata_bytes_removed = 0
        metadata_status = "clean"
        metadata_warning: Optional[str] = None
        if strip_on:
            data, scrub_res = scrub_metadata_bytes(clean_name, data)
            metadata_stripped = scrub_res.scrubbed
            metadata_bytes_removed = scrub_res.bytes_removed
            metadata_status = scrub_res.status
            metadata_warning = scrub_res.warning
        wire_data = pad_plaintext(data) if pad_on else data

        file_id = os.urandom(8)
        fid_hex = file_id.hex()
        cb = self.progress_cb
        def _p(stage, done, total):
            if cb is not None:
                try:
                    cb(stage, done, total)
                except Exception:
                    pass
        strategy = resolve_storage_strategy(len(wire_data), storage_mode or self.storage_mode, self.hybrid_threshold_bytes)
        sector_memos: list[str] = []
        sector_sigs: list[str] = []
        sector_tx_sizes: list[int] = []
        cmp_mode = "none"
        payload = wire_data
        hybrid_cid: Optional[str] = None
        now_ts = int(time.time())

        used_burner = False
        burner_pubkey_short = ""
        burner_key_wiped = False
        ephemeral_burner: Optional[BurnerWallet] = None
        upload_transport = self.transport
        upload_hybrid_backend = None

        try:
            if burner_on:
                ephemeral_burner = burner_wallet if burner_wallet is not None else BurnerWallet()
                burner_pubkey_short = ephemeral_burner.short_pubkey
                burner_quote = self.compute_burner_required_lamports(
                    len(data),
                    storage_mode=storage_mode or self.storage_mode,
                    padding_enabled=pad_on,
                    op="upload",
                )
                req_lamports = int(burner_quote["required_lamports"])
                upload_transport = prepare_burner_transport(
                    self.transport,
                    ephemeral_burner,
                    self.network,
                    required_lamports=req_lamports,
                    allow_main_wallet_funding=allow_main_wallet_funding,
                )
                used_burner = True
                if strategy == "hybrid":
                    if self.hybrid_backend is not None:
                        upload_hybrid_backend = self.hybrid_backend
                    else:
                        upload_hybrid_backend = IrysArweaveBackend(
                            network=self.network,
                            keypair=ephemeral_burner.require_keypair(),
                            transport=upload_transport,
                        )

            if strategy == "hybrid":
                _p("encrypting", 0, 1)
                container, fid_bytes, merkle_root, wrapped_key_b64, total_chunks = encrypt_hybrid_container(
                    data=wire_data,
                    master_aesgcm=self.crypto._require_cipher(),
                    file_id=file_id,
                    progress_cb=(lambda done, tot: _p("encrypting", done, tot)),
                )
                _p("uploading_arweave", 0, total_chunks)
                backend = upload_hybrid_backend if upload_hybrid_backend is not None else self._get_hybrid_backend()
                hybrid_cid = backend.upload_blob(container, f"{fid_hex}.mnth")
                _p("committing_manifest", total_chunks, total_chunks)
                n_sec = total_chunks
                file_entry: dict[str, Any] = {
                    "id": fid_hex,
                    "file_id": fid_hex,
                    "storage": "hybrid",
                    "backend": backend.name,
                    "cid": hybrid_cid,
                    "merkle_root": merkle_root.hex(),
                    "wrapped_key": wrapped_key_b64,
                    "chunk_size": 256 * 1024,
                    "total_chunks": total_chunks,
                    "ciphertext_size": len(container),
                    "size": len(data),
                    "mtime": now_ts,
                    "updated_at": now_ts,
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "n": 0,
                    "deleted": False,
                }
            else:
                _p("encrypting", 0, 0)
                if pad_on:
                    payload, cmp_mode = wire_data, "none"
                else:
                    payload, cmp_mode = compress_payload(wire_data)
                sector_memos = self.crypto.encrypt_sectors(file_id, payload)
                n_sec = len(sector_memos)
                _p("sending", 0, n_sec)
                sector_results = upload_transport.send_memos_parallel(sector_memos, progress_cb=(lambda st, d, t: _p(st, d, n_sec)))
                sector_sigs = [sig for sig, _sz in sector_results]
                sector_tx_sizes = [sz for _sig, sz in sector_results]
                file_entry = {
                    "id": fid_hex,
                    "size": len(data),
                    "mtime": now_ts,
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "n": len(sector_sigs),
                    "deleted": False,
                }
                if used_burner:
                    file_entry["sectors"] = list(sector_sigs)
                if cmp_mode != "none":
                    file_entry["cmp"] = cmp_mode


            new_files: dict[str, Any] = {}
            for k, v in self._manifest.get("files", {}).items():
                if not v.get("deleted", False):
                    new_files[k] = self._copy_manifest_entry(v)
            clean_tags = normalize_tags(tags) if tags is not None else normalize_tags(self._manifest.get("files", {}).get(clean_name, {}).get("tags"))
            if clean_tags:
                file_entry["tags"] = clean_tags
            new_files[clean_name] = file_entry

            new_manifest: dict[str, Any] = {
                "v": 1,
                "rev": int(self._manifest.get("rev", 0)) + 1,
                "files": new_files,
            }
            if self.blind_index is not None:
                new_manifest["index_sha256"] = self.blind_index.rebuild_from_manifest(new_manifest)
            manifest_memos = self.crypto.encrypt_manifest_chunks(new_manifest)
            n_man = len(manifest_memos)

            extra_memos = list(manifest_memos)
            pq_sign_ms = 0.0
            pq_digest_hex: Optional[str] = None
            pq_wire_sig: Optional[bytes] = None
            _p("signing", n_sec, n_sec)
            if self.pq_signer is not None:
                pq_res = self.pq_signer.sign_manifest(new_manifest)
                pq_sign_ms = pq_res.sign_ms
                pq_digest_hex = pq_res.manifest_sha256.hex()
                pq_wire_sig = pq_res.wire_sig
                extra_memos.append(self.crypto.encrypt_pq_sig(pq_res.manifest_sha256, pq_res.wire_sig))

            _p("confirming", n_sec, n_sec)
            manifest_transport = self.transport
            stealth_epoch: Optional[int] = None
            stealth_pubkey_short = ""
            if used_burner and self.stealth_chain is not None and not self.stealth_chain.wiped:
                stealth_epoch = self.stealth_chain.next_epoch()
                stealth_kp = self.stealth_chain.derive_keypair(stealth_epoch)
                stealth_pubkey_short = f"{stealth_kp.pubkey_b58[:6]}..{stealth_kp.pubkey_b58[-5:]}"
                manifest_transport = prepare_stealth_transport(
                    self.transport,
                    stealth_kp,
                    self.network,
                    required_lamports=max(1_000_000, len(extra_memos) * 5_000 + 50_000),
                    allow_main_wallet_funding=allow_main_wallet_funding,
                    funder_transport=upload_transport,
                )
                self.stealth_chain.note_used_epoch(stealth_epoch)
            extra_results = manifest_transport.send_memos_parallel(extra_memos)
            manifest_sig, _manifest_tx_size = extra_results[0]
            if ephemeral_burner is not None:
                burner_key_wiped = ephemeral_burner.wipe()
        except Exception:
            # On Mainnet, keep a caller-supplied (externally funded) burner alive on failure so real SOL is recoverable!
            # On Devnet (free test SOL) or internally created burners, wipe immediately.
            if ephemeral_burner is not None and (burner_wallet is None or self.network != "mainnet"):
                ephemeral_burner.wipe()
            raise
        pq_sig_tx = extra_results[n_man][0] if len(extra_results) > n_man else None
        extra_tx_sizes = [sz for _s, sz in extra_results]

        elapsed = time.perf_counter() - t0
        all_sigs = sector_sigs + [s for s, _sz in extra_results]

        probe_sigs = [s for s, _sz in extra_results] + ([sector_sigs[0]] if sector_sigs else [])
        fee_rows = self.transport.fetch_memos_parallel(probe_sigs)
        fee_by_sig = {s: (fee, slot) for s, _m, fee, slot in fee_rows}
        extra_fee = sum(fee_by_sig.get(s, (5000, 0))[0] for s, _sz in extra_results)
        sample_sec_fee = fee_by_sig.get(sector_sigs[0], (5000, 0))[0] if sector_sigs else 0
        total_fee = extra_fee + sample_sec_fee * len(sector_sigs)
        manifest_slot = fee_by_sig.get(manifest_sig, (0, 0))[1]
        for s_sig in all_sigs:
            self._seen_sigs.add(s_sig)
        self._snapshot_sigs.add(manifest_sig)
        now_ts = int(time.time())
        for _sig, _memo in zip(sector_sigs, sector_memos):
            self._tx_cache[_sig] = {"m": _memo, "s": manifest_slot, "t": now_ts}
        for (e_sig, _e_sz), e_memo in zip(extra_results, extra_memos):
            self._tx_cache[e_sig] = {"m": e_memo, "s": manifest_slot, "t": now_ts}
        self.save_tx_cache()

        self._manifest = new_manifest
        self._sector_sigs[fid_hex] = {i: s for i, s in enumerate(sector_sigs)}
        self._file_cache[clean_name] = bytearray(data)
        if pq_digest_hex and pq_sig_tx and pq_wire_sig:
            self._pq_sigs_by_hash[pq_digest_hex] = (pq_sig_tx, pq_wire_sig)
        self._snapshots.insert(
            0,
            SnapshotInfo(
                rev=new_manifest["rev"],
                slot=manifest_slot,
                block_time=int(time.time()),
                manifest_sig=manifest_sig,
                manifest=new_manifest,
                pq_verified=pq_sig_tx is not None,
                pq_sig_tx=pq_sig_tx,
            ),
        )
        self.latest_pq_verified = pq_sig_tx is not None
        self.session_spent_lamports += total_fee
        self.session_tx_count += len(all_sigs)
        if elapsed > 0:
            self.last_write_bps = len(data) / elapsed

        metrics = OpMetrics(
            op="write",
            filename=clean_name,
            file_bytes=len(data),
            sector_txs=len(sector_sigs),
            manifest_txs=len(extra_results),
            total_txs=len(all_sigs),
            elapsed_s=elapsed,
            total_fee_lamports=total_fee,
            fee_mode=self.transport.tun.fee_mode,
            tx_signatures=all_sigs,
            tx_sizes=sector_tx_sizes + extra_tx_sizes,
            pq_sig_tx=pq_sig_tx,
            pq_sign_ms=pq_sign_ms,
            manifest_slot=manifest_slot,
            compressed_bytes=len(payload),
            compression=cmp_mode,
            storage=strategy,
            cid=hybrid_cid,
            used_burner=used_burner,
            burner_pubkey=burner_pubkey_short,
            burner_key_wiped=burner_key_wiped,
            stealth_epoch=stealth_epoch,
            stealth_pubkey=stealth_pubkey_short,
            metadata_stripped=metadata_stripped,
            metadata_bytes_removed=metadata_bytes_removed,
            metadata_status=metadata_status,
            metadata_warning=metadata_warning,
        )
        self.last_metrics = metrics
        return metrics

    def read_file(self, filename: str, bypass_cache: bool = False) -> tuple[bytes, OpMetrics]:
        clean_name = filename.lstrip("/")
        if not bypass_cache and clean_name in self._file_cache:
            data = bytes(self._file_cache[clean_name])
            return data, OpMetrics("read-cache", clean_name, len(data), 0, 0, 0, 0.0, 0)

        t0 = time.perf_counter()
        active = self.list_files()
        if clean_name not in active:
            self.sync_from_chain()
            active = self.list_files()
        if clean_name not in active:
            raise FileNotFoundError(clean_name)

        meta = active[clean_name]
        if meta.get("storage", "inline") == "hybrid":
            data = unpad_plaintext(download_hybrid_file(meta, self.crypto._require_cipher(), self._get_hybrid_backend()))
            elapsed = time.perf_counter() - t0
            self._file_cache[clean_name] = bytearray(data)
            if elapsed > 0:
                self.last_read_bps = len(data) / elapsed
            metrics = OpMetrics(
                op="read",
                filename=clean_name,
                file_bytes=len(data),
                sector_txs=0,
                manifest_txs=0,
                total_txs=0,
                elapsed_s=elapsed,
                total_fee_lamports=0,
                fee_mode=self.transport.tun.fee_mode,
                storage="hybrid",
                cid=str(meta.get("cid") or ""),
            )
            self.last_metrics = metrics
            return data, metrics

        fid_hex = meta["id"]
        expected_id = bytes.fromhex(fid_hex)
        expected_n = int(meta.get("n", len(meta.get("sectors", []))))

        if meta.get("sectors"):
            sector_sigs = list(meta["sectors"])
        else:
            idx_map = self._sector_sigs.get(fid_hex, {})
            if len(idx_map) < expected_n:
                self.sync_from_chain()
                idx_map = self._sector_sigs.get(fid_hex, {})
            sector_sigs = [idx_map[i] for i in range(expected_n) if i in idx_map]

        rows = self.transport.fetch_memos_parallel(sector_sigs)
        sectors: dict[int, bytes] = {}
        expected_total: Optional[int] = None

        for sig, memo, _fee, _slot in rows:
            if not memo:
                raise RuntimeError(f"Missing memo in sector tx {sig}")
            decoded = self.crypto.decrypt_memo(memo)
            if decoded is None or decoded[0] != KIND_SECTOR:
                raise RuntimeError(f"Failed to decrypt sector tx {sig}")
            sec: DecryptedSector = decoded[1]
            if sec.file_id != expected_id:
                raise RuntimeError(f"Sector file_id mismatch in tx {sig}")
            expected_total = sec.total_sectors
            sectors[sec.sector_idx] = sec.data

        if expected_total is None or len(sectors) != expected_total:
            raise RuntimeError(f"Incomplete sectors: got {len(sectors)} expected {expected_total}")

        raw_assembled = b"".join(sectors[i] for i in range(expected_total))
        data = unpad_plaintext(zlib.decompress(raw_assembled) if meta.get("cmp") == "zlib" else raw_assembled)
        elapsed = time.perf_counter() - t0
        self._file_cache[clean_name] = bytearray(data)
        if elapsed > 0:
            self.last_read_bps = len(data) / elapsed

        metrics = OpMetrics(
            op="read",
            filename=clean_name,
            file_bytes=len(data),
            sector_txs=len(sector_sigs),
            manifest_txs=0,
            total_txs=len(sector_sigs),
            elapsed_s=elapsed,
            total_fee_lamports=0,
            fee_mode=self.transport.tun.fee_mode,
            tx_signatures=sector_sigs,
        )
        self.last_metrics = metrics
        return data, metrics

    def read_file_at_slot(self, filename: str, slot: Optional[int] = None) -> tuple[bytes, OpMetrics]:
        if self.crypto.wiped:
            raise PermissionError("Key was wiped from this PC — decryption unavailable")
        if slot is None:
            return self.read_file(filename)

        clean_name = filename.lstrip("/")
        t0 = time.perf_counter()
        if not self._snapshots:
            self.sync_from_chain()
        target_slot = int(slot)
        chosen = next((s for s in self._snapshots if s.slot == target_slot), None)
        if chosen is None:
            candidates = [s for s in self._snapshots if s.slot <= target_slot]
            chosen = candidates[0] if candidates else None
        if chosen is None:
            raise FileNotFoundError(f"Snapshot for slot {target_slot} not found")

        files = chosen.manifest.get("files", {})
        meta = files.get(clean_name)
        if not meta or meta.get("deleted", False):
            raise FileNotFoundError(clean_name)

        if meta.get("storage", "inline") == "hybrid":
            data = unpad_plaintext(download_hybrid_file(meta, self.crypto._require_cipher(), self._get_hybrid_backend()))
            elapsed = time.perf_counter() - t0
            metrics = OpMetrics(
                op="read-snapshot",
                filename=clean_name,
                file_bytes=len(data),
                sector_txs=0,
                manifest_txs=0,
                total_txs=0,
                elapsed_s=elapsed,
                total_fee_lamports=0,
                fee_mode=self.transport.tun.fee_mode,
                manifest_slot=chosen.slot,
                storage="hybrid",
                cid=str(meta.get("cid") or ""),
            )
            return data, metrics

        fid_hex = meta["id"]
        expected_id = bytes.fromhex(fid_hex)
        expected_n = int(meta.get("n", len(meta.get("sectors", []))))

        if meta.get("sectors"):
            sector_sigs = list(meta["sectors"])
        else:
            idx_map = self._sector_sigs.get(fid_hex, {})
            if len(idx_map) < expected_n:
                self.sync_from_chain()
                idx_map = self._sector_sigs.get(fid_hex, {})
            sector_sigs = [idx_map[i] for i in range(expected_n) if i in idx_map]

        if len(sector_sigs) < expected_n:
            raise RuntimeError(f"Missing file sectors ({len(sector_sigs)} of {expected_n} found)")

        rows = self.transport.fetch_memos_parallel(sector_sigs)
        sectors: dict[int, bytes] = {}
        expected_total: Optional[int] = None
        for sig, memo, _fee, _slot in rows:
            if not memo:
                raise RuntimeError(f"Missing memo in sector tx {sig}")
            decoded = self.crypto.decrypt_memo(memo)
            if decoded is None or decoded[0] != KIND_SECTOR:
                raise RuntimeError(f"Failed to decrypt sector tx {sig}")
            sec: DecryptedSector = decoded[1]
            if sec.file_id != expected_id:
                raise RuntimeError(f"Sector file_id mismatch in tx {sig}")
            expected_total = sec.total_sectors
            sectors[sec.sector_idx] = sec.data

        if expected_total is None or len(sectors) != expected_total:
            raise RuntimeError(f"Incomplete sectors: got {len(sectors)} expected {expected_total}")

        raw_assembled = b"".join(sectors[i] for i in range(expected_total))
        data = unpad_plaintext(zlib.decompress(raw_assembled) if meta.get("cmp") == "zlib" else raw_assembled)
        elapsed = time.perf_counter() - t0
        metrics = OpMetrics(
            op="read-snapshot",
            filename=clean_name,
            file_bytes=len(data),
            sector_txs=len(sector_sigs),
            manifest_txs=0,
            total_txs=len(sector_sigs),
            elapsed_s=elapsed,
            total_fee_lamports=0,
            fee_mode=self.transport.tun.fee_mode,
            tx_signatures=sector_sigs,
            manifest_slot=chosen.slot,
        )
        return data, metrics

    def delete_file(
        self,
        filename: str,
        use_burner: Optional[bool] = None,
        burner_wallet: Optional[BurnerWallet] = None,
        allow_main_wallet_funding: bool = False,
    ) -> OpMetrics:
        if self.crypto.wiped:
            raise PermissionError("Key was wiped from this PC")
        if self.read_only:
            raise PermissionError("MANTIS-DISK is in read-only Time-Travel mode (EROFS)")
        clean_name = filename.lstrip("/")
        active = self.list_files()
        if clean_name not in active:
            raise FileNotFoundError(clean_name)

        priv_cfg = get_active_privacy().settings
        burner_on = bool(priv_cfg.get("burner_wallets_enabled", False)) if use_burner is None else bool(use_burner)

        t0 = time.perf_counter()
        new_files: dict[str, Any] = {}
        for k, v in self._manifest.get("files", {}).items():
            if k == clean_name or v.get("deleted", False):
                continue
            new_files[k] = self._copy_manifest_entry(v)

        new_manifest: dict[str, Any] = {
            "v": 1,
            "rev": int(self._manifest.get("rev", 0)) + 1,
            "files": new_files,
        }
        if self.blind_index is not None:
            new_manifest["index_sha256"] = self.blind_index.rebuild_from_manifest(new_manifest)
        manifest_memos = self.crypto.encrypt_manifest_chunks(new_manifest)
        n_man = len(manifest_memos)
        extra_memos = list(manifest_memos)
        pq_sign_ms = 0.0
        pq_digest_hex: Optional[str] = None
        pq_wire_sig: Optional[bytes] = None
        if self.pq_signer is not None:
            pq_res = self.pq_signer.sign_manifest(new_manifest)
            pq_sign_ms = pq_res.sign_ms
            pq_digest_hex = pq_res.manifest_sha256.hex()
            pq_wire_sig = pq_res.wire_sig
            extra_memos.append(self.crypto.encrypt_pq_sig(pq_res.manifest_sha256, pq_res.wire_sig))

        used_burner = False
        burner_pubkey_short = ""
        burner_key_wiped = False
        stealth_epoch: Optional[int] = None
        stealth_pubkey_short = ""
        ephemeral_burner: Optional[BurnerWallet] = None
        manifest_transport = self.transport

        try:
            if burner_on:
                ephemeral_burner = burner_wallet if burner_wallet is not None else BurnerWallet()
                burner_pubkey_short = ephemeral_burner.short_pubkey
                req_lamports = max(1_500_000, len(extra_memos) * 5_000 + 50_000)
                funder_transport = prepare_burner_transport(
                    self.transport,
                    ephemeral_burner,
                    self.network,
                    required_lamports=req_lamports,
                    allow_main_wallet_funding=allow_main_wallet_funding,
                )
                used_burner = True
                if self.stealth_chain is not None and not self.stealth_chain.wiped:
                    stealth_epoch = self.stealth_chain.next_epoch()
                    stealth_kp = self.stealth_chain.derive_keypair(stealth_epoch)
                    stealth_pubkey_short = f"{stealth_kp.pubkey_b58[:6]}..{stealth_kp.pubkey_b58[-5:]}"
                    manifest_transport = prepare_stealth_transport(
                        self.transport,
                        stealth_kp,
                        self.network,
                        required_lamports=max(1_000_000, len(extra_memos) * 5_000 + 50_000),
                        allow_main_wallet_funding=allow_main_wallet_funding,
                        funder_transport=funder_transport,
                    )
                else:
                    manifest_transport = funder_transport

            extra_results = manifest_transport.send_memos_parallel(extra_memos)
            if stealth_epoch is not None and self.stealth_chain is not None:
                self.stealth_chain.note_used_epoch(stealth_epoch)
            if ephemeral_burner is not None:
                burner_key_wiped = ephemeral_burner.wipe()
        except Exception:
            if ephemeral_burner is not None and (burner_wallet is None or self.network != "mainnet"):
                ephemeral_burner.wipe()
            raise

        sig = extra_results[0][0]
        pq_sig_tx = extra_results[n_man][0] if len(extra_results) > n_man else None
        extra_sigs = [s for s, _sz in extra_results]
        extra_sizes = [sz for _s, sz in extra_results]
        elapsed = time.perf_counter() - t0

        fee_rows = self.transport.fetch_memos_parallel(extra_sigs)
        fee = sum(f for _s, _m, f, _sl in fee_rows)
        slot = next((sl for s, _m, _f, sl in fee_rows if s == sig), 0)

        now_ts = int(time.time())
        for (e_sig, _e_sz), e_memo in zip(extra_results, extra_memos):
            self._tx_cache[e_sig] = {"m": e_memo, "s": slot, "t": now_ts}

        self._manifest = new_manifest
        old = self._file_cache.pop(clean_name, None)
        if old is not None:
            zero_bytearray(old)
        if pq_digest_hex and pq_sig_tx and pq_wire_sig:
            self._pq_sigs_by_hash[pq_digest_hex] = (pq_sig_tx, pq_wire_sig)
        self._snapshots.insert(
            0,
            SnapshotInfo(
                rev=new_manifest["rev"],
                slot=slot,
                block_time=now_ts,
                manifest_sig=sig,
                manifest=new_manifest,
                pq_verified=pq_sig_tx is not None,
                pq_sig_tx=pq_sig_tx,
            ),
        )
        self.latest_pq_verified = pq_sig_tx is not None
        self.session_spent_lamports += fee
        for s_sig in extra_sigs:
            self._seen_sigs.add(s_sig)
        self._snapshot_sigs.add(sig)
        self.session_tx_count += len(extra_sigs)

        metrics = OpMetrics(
            op="delete",
            filename=clean_name,
            file_bytes=0,
            sector_txs=0,
            manifest_txs=len(extra_sigs),
            total_txs=len(extra_sigs),
            elapsed_s=elapsed,
            total_fee_lamports=fee,
            fee_mode=self.transport.tun.fee_mode,
            tx_signatures=extra_sigs,
            tx_sizes=extra_sizes,
            pq_sig_tx=pq_sig_tx,
            pq_sign_ms=pq_sign_ms,
            manifest_slot=slot,
            used_burner=used_burner,
            burner_pubkey=burner_pubkey_short,
            burner_key_wiped=burner_key_wiped,
            stealth_epoch=stealth_epoch,
            stealth_pubkey=stealth_pubkey_short,
        )
        self.last_metrics = metrics
        return metrics

    def share_file(
        self,
        filename: str,
        recipient_pubkey_b58: str,
        send_on_chain: bool = False,
        note: str = "",
    ) -> dict[str, Any]:
        """
        Create a zero-trust ECDH encrypted share grant for recipient_pubkey_b58.
        Never exposes the sender's master password or vault key.
        """
        if self.crypto.wiped:
            raise PermissionError("Key was wiped from this PC")
        clean_recip = (recipient_pubkey_b58 or "").strip()
        try:
            recipient_bytes = b58decode(clean_recip)
        except Exception as exc:
            raise ValueError(f"Invalid Solana recipient address: {exc}") from exc
        if len(recipient_bytes) != 32:
            raise ValueError("Invalid Solana recipient address: must decode to 32 bytes")
        # Validate Edwards25519 point before doing any work
        ed25519_pubkey_to_x25519(recipient_bytes)

        clean_name = filename.lstrip("/")
        active = self.list_files()
        if clean_name not in active:
            raise FileNotFoundError(clean_name)
        meta = active[clean_name]

        master_cipher = self.crypto._require_cipher()
        if meta.get("storage") == "hybrid" and meta.get("cid") and meta.get("wrapped_key"):
            fid_hex = str(meta.get("file_id") or meta["id"])
            file_key = unwrap_file_key(master_cipher, str(meta["wrapped_key"]), bytes.fromhex(fid_hex))
            cid = str(meta["cid"])
            merkle_root_hex = str(meta["merkle_root"])
            size = int(meta.get("size", 0))
            sha256_hex = str(meta.get("sha256", ""))
            chunk_size = int(meta.get("chunk_size", DEFAULT_CHUNK_SIZE))
            total_chunks = int(meta.get("total_chunks", 1))
        else:
            # Auto-pack inline on-chain file into a fresh MNTH container with its own random FEK
            plaintext, _m = self.read_file(clean_name)
            container, fid_bytes, merkle_root, wrapped_key_b64, total_chunks = encrypt_hybrid_container(
                data=plaintext,
                master_aesgcm=master_cipher,
            )
            fid_hex = fid_bytes.hex()
            file_key = unwrap_file_key(master_cipher, wrapped_key_b64, fid_bytes)
            cid = self._get_hybrid_backend().upload_blob(container, f"{fid_hex}.mnth")
            merkle_root_hex = merkle_root.hex()
            size = len(plaintext)
            sha256_hex = hashlib.sha256(plaintext).hexdigest()
            chunk_size = DEFAULT_CHUNK_SIZE

        share_token, memo_b64 = create_share_envelope(
            recipient_pubkey_bytes=recipient_bytes,
            sender_pubkey_b58=self.transport.keypair.pubkey_b58,
            filename=clean_name,
            size=size,
            sha256=sha256_hex,
            file_id=fid_hex,
            cid=cid,
            merkle_root=merkle_root_hex,
            file_key=file_key,
            chunk_size=chunk_size,
            total_chunks=total_chunks,
            note=note,
        )

        tx_sig: Optional[str] = None
        explorer_url: Optional[str] = None
        if send_on_chain:
            tx_sig, _sz = self.transport.send_share_memo(recipient_bytes, memo_b64)
            cluster = "?cluster=devnet" if self.network != "mainnet" else ""
            explorer_url = f"https://explorer.solana.com/tx/{tx_sig}{cluster}"
            self.session_tx_count += 1

        return {
            "ok": True,
            "filename": clean_name,
            "recipient": clean_recip,
            "size": size,
            "cid": cid,
            "gateway_url": f"https://gateway.irys.xyz/{cid}",
            "share_token": share_token,
            "send_on_chain": bool(send_on_chain),
            "tx_sig": tx_sig,
            "explorer_url": explorer_url,
            "note": (note or "").strip()[:140],
        }

    def decrypt_share_token(self, token: str) -> tuple[ShareGrant, bytes]:
        """Decrypt an MNTS v1 share token addressed to this wallet, download MNTH, verify Merkle root & decrypt."""
        if self.crypto.wiped:
            raise PermissionError("Key was wiped from this PC")
        kp = self.transport.keypair
        grant = decrypt_share_envelope(token, kp.seed, kp.pubkey_bytes)
        container = self._get_hybrid_backend().download_blob(grant.cid)
        plaintext = decrypt_shared_container(container, grant)
        return grant, plaintext

    def scan_incoming_shares(self, limit: int = 50) -> list[dict[str, Any]]:
        """Scan recent Solana transactions referencing this wallet for decryptable MNTS v1 share drops."""
        if self.crypto.wiped:
            raise PermissionError("Key was wiped from this PC")
        kp = self.transport.keypair
        sig_infos = self.transport.list_all_signatures(limit_total=limit)
        to_fetch: list[str] = []
        cached_memos: dict[str, tuple[Optional[str], int]] = {}
        for s in sig_infos:
            if s.get("err") is not None:
                continue
            sig = s["signature"]
            if sig in self._tx_cache:
                entry = self._tx_cache[sig]
                cached_memos[sig] = (entry.get("m"), int(entry.get("t") or s.get("blockTime") or 0))
            else:
                to_fetch.append(sig)

        if to_fetch:
            rows = self.transport.fetch_memos_parallel(to_fetch)
            bt_map = {s["signature"]: int(s.get("blockTime") or 0) for s in sig_infos}
            for sig, memo, _fee, slot in rows:
                bt = bt_map.get(sig, 0)
                self._tx_cache[sig] = {"m": memo, "s": int(slot or 0), "t": bt}
                cached_memos[sig] = (memo, bt)
            self.save_tx_cache()

        grants: list[dict[str, Any]] = []
        for s in sig_infos:
            sig = s["signature"]
            pair = cached_memos.get(sig)
            if not pair:
                continue
            memo, bt = pair
            if not memo:
                continue
            grant = try_decrypt_share_memo(memo, kp.seed, kp.pubkey_bytes)
            if grant is None:
                continue
            grant.tx_sig = sig
            if not grant.ts and bt:
                grant.ts = bt
            grants.append(grant.public_dict())

        grants.sort(key=lambda g: int(g.get("ts") or 0), reverse=True)
        return grants
