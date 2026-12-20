#!/usr/bin/env python3
"""End-to-end live verification of MANTIS-DISK over real Solana validator + live FUSE3 mount."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

# Auto-locate libfuse3 before importing fuse_mount
if not os.environ.get("FUSE_LIBRARY_PATH"):
    for candidate in (
        "/usr/lib/x86_64-linux-gnu/libfuse3.so.3",
        "/usr/lib/aarch64-linux-gnu/libfuse3.so.3",
    ):
        if os.path.exists(candidate):
            os.environ["FUSE_LIBRARY_PATH"] = candidate
            break

import mfusepy

from crypto_engine import CryptoEngine
from fuse_mount import MantisFuseFS
from mantis_drive import MantisDrive
from solana_transport import LAMPORTS_PER_SOL, Keypair, SolanaDevnetTransport

PROTO_DIR = Path(__file__).resolve().parent.parent / "mantis"
KEYPAIR_PATH = PROTO_DIR / "devnet-keypair.json"
MOUNTPOINT = Path(os.environ.get("MANTIS_MOUNT", str(Path.home() / "mantis-D")))
MASTER_KEY = os.environ.get("MANTIS_TEST_KEY", "demo-devnet-test-key-change-me")
LOCAL_RPC = "http://127.0.0.1:8899"


def wait_for_rpc(url: str, timeout_s: float = 30.0) -> None:
    import requests
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            r = requests.post(url, json={"jsonrpc": "2.0", "id": 1, "method": "getHealth"}, timeout=2)
            if r.status_code == 200 and r.json().get("result") == "ok":
                return
        except Exception:
            pass
        time.sleep(0.4)
    raise RuntimeError(f"RPC at {url} did not become healthy in {timeout_s}s")


def start_fuse_in_thread(drive: MantisDrive, mountpoint: Path) -> threading.Thread:
    mountpoint.mkdir(parents=True, exist_ok=True)
    def _run() -> None:
        mfusepy.FUSE(
            MantisFuseFS(drive),
            str(mountpoint),
            foreground=True,
            nothreads=True,
            fsname="mantis-disk",
        )
    t = threading.Thread(target=_run, daemon=True)
    t.start()
    # Wait until mount is active
    for _ in range(40):
        with open("/proc/mounts", "r", encoding="utf-8") as f:
            if str(mountpoint) in f.read():
                time.sleep(0.15)
                return t
        time.sleep(0.1)
    raise RuntimeError("FUSE mount did not appear in /proc/mounts")


def unmount_fuse(mountpoint: Path) -> None:
    subprocess.run(["fusermount3", "-u", str(mountpoint)], check=False)
    time.sleep(0.3)


def main() -> int:
    rpc_url = os.environ.get("MANTIS_RPC_URL", LOCAL_RPC)
    use_local_validator = rpc_url == LOCAL_RPC
    val_proc = None
    ledger_dir = PROTO_DIR / "tmp-test-ledger"

    try:
        if use_local_validator:
            if ledger_dir.exists():
                shutil.rmtree(ledger_dir)
            print("=== 1. STARTING REAL SOLANA AGAVE VALIDATOR (local devnet-equivalent) ===")
            val_proc = subprocess.Popen(
                [
                    "solana-test-validator",
                    "--ledger", str(ledger_dir),
                    "--reset",
                    "--quiet",
                    "--ticks-per-slot", "64",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            wait_for_rpc(LOCAL_RPC, timeout_s=35.0)
            print("Validator healthy at", LOCAL_RPC)

        kp = Keypair.load_or_create(KEYPAIR_PATH)
        tr = SolanaDevnetTransport(kp, rpc_url=rpc_url)
        print(f"Throwaway Pubkey: {kp.pubkey_b58}")

        if tr.get_balance() < 10_000_000:
            sig_air = tr.request_airdrop(1.0)
            print(f"Airdrop 1.0 SOL confirmed: {sig_air}")
        print(f"Balance: {tr.get_balance() / LAMPORTS_PER_SOL:.6f} SOL")

        # Probe largest safe raw sector size under SPL Memo v2 default 200k CU
        print("\n=== 2. PROBING MAX SPL MEMO v2 SECTOR SIZE (0 PRIORITY FEE) ===")
        chosen_sector_size = 400
        for sz in (700, 600, 512):
            ce = CryptoEngine(MASTER_KEY, kp.pubkey_bytes, sector_size=sz)
            memo = ce.encrypt_sectors(b"\x00" * 8, b"P" * sz)[0]
            try:
                sig, tx_len = tr.send_memo(memo)
                tr.confirm_signatures([sig], timeout_s=20.0)
                _, fee, slot = tr.get_transaction_memo_and_fee(sig)
                print(f"  PASS raw={sz}B -> memo={len(memo)}B -> tx={tx_len}B (<=1232B) | fee={fee} lamports | slot={slot}")
                chosen_sector_size = sz
                break
            except Exception as exc:
                print(f"  FAIL raw={sz}B -> memo={len(memo)}B: {str(exc)[:140]}")

        # Prepare a ~3.6 KB real test file
        print("\n=== 3. LIVE FUSE MOUNT TEST (cp / ls / sha256sum / rm) ===")
        test_filename = "mantis_secret_dossier.txt"
        lines = [
            f"MANTIS-DISK CLASSIFIED RECORD #{i:03d} :: ZERO-SERVER SOLANA ENCRYPTED SECTOR TEST :: payload_token=ALPHA_{i*7919}\n"
            for i in range(36)
        ]
        test_bytes = "".join(lines).encode("utf-8")
        expected_sha256 = hashlib.sha256(test_bytes).hexdigest()
        src_file = Path(tempfile.gettempdir()) / test_filename
        src_file.write_bytes(test_bytes)
        print(f"Test file: {test_filename} | size={len(test_bytes)} bytes | sha256={expected_sha256}")

        # --- PHASE A: MOUNT FUSE & WRITE VIA REAL OS cp ---
        drive_write = MantisDrive(tr, MASTER_KEY, sector_size=chosen_sector_size)
        drive_write.sync_from_chain()
        start_fuse_in_thread(drive_write, MOUNTPOINT)

        t_cp0 = time.perf_counter()
        subprocess.run(["cp", str(src_file), str(MOUNTPOINT / test_filename)], check=True)
        cp_elapsed = time.perf_counter() - t_cp0
        ls_out = subprocess.check_output(["ls", "-la", str(MOUNTPOINT)], text=True)
        print("OS ls -la MANTIS (D:) after cp:\n" + ls_out.strip())

        write_m = drive_write.last_metrics
        assert write_m is not None
        print(
            f"WRITE METRICS: file={write_m.file_bytes}B | sector_size={chosen_sector_size}B | "
            f"txs={write_m.total_txs} ({write_m.sector_txs} sectors + {write_m.manifest_txs} manifest) | "
            f"drive_write_time={write_m.elapsed_s:.2f}s (os_cp={cp_elapsed:.2f}s) | "
            f"total_fee={write_m.total_fee_lamports} lamports ({write_m.fee_sol:.6f} SOL) | "
            f"fee_per_tx={write_m.fee_per_tx_lamports:.0f} lamports | "
            f"tx_size_range={min(write_m.tx_sizes)}..{max(write_m.tx_sizes)}B"
        )

        # --- PHASE B: UNMOUNT & WIPE 100% LOCAL STATE ---
        unmount_fuse(MOUNTPOINT)
        drive_write.wipe_local_cache()
        del drive_write
        print("\n=== 4. WIPED LOCAL CACHE (0 BYTES LOCAL) -> COLD READ FROM SOLANA ===")

        drive_read = MantisDrive(tr, MASTER_KEY, sector_size=chosen_sector_size)
        t_cold0 = time.perf_counter()
        drive_read.sync_from_chain()
        t_sync = time.perf_counter() - t_cold0

        start_fuse_in_thread(drive_read, MOUNTPOINT)
        t_read0 = time.perf_counter()
        sha_out = subprocess.check_output(
            ["sha256sum", str(MOUNTPOINT / test_filename)], text=True
        ).strip()
        os_read_elapsed = time.perf_counter() - t_read0
        actual_sha256 = sha_out.split()[0]
        cold_total = t_sync + os_read_elapsed
        print(f"OS sha256sum: {sha_out}")
        print(f"SHA-256 MATCH: {actual_sha256 == expected_sha256} (sync={t_sync:.2f}s, read={os_read_elapsed:.2f}s, total_cold_read={cold_total:.2f}s)")
        assert actual_sha256 == expected_sha256, "SHA-256 MISMATCH!"

        # --- PHASE C: DELETE VIA REAL OS rm, WIPE, COLD RE-LIST ---
        print("\n=== 5. DELETE VIA REAL OS rm -> WIPE -> COLD RE-LIST ===")
        t_rm0 = time.perf_counter()
        subprocess.run(["rm", str(MOUNTPOINT / test_filename)], check=True)
        os_rm_elapsed = time.perf_counter() - t_rm0
        del_m = drive_read.last_metrics
        assert del_m is not None
        print(
            f"DELETE METRICS: os_rm={os_rm_elapsed:.2f}s (drive_del={del_m.elapsed_s:.2f}s) | "
            f"tombstone_tx={del_m.tx_signatures[0]} | fee={del_m.total_fee_lamports} lamports"
        )

        unmount_fuse(MOUNTPOINT)
        drive_read.wipe_local_cache()
        del drive_read

        drive_check = MantisDrive(tr, MASTER_KEY, sector_size=chosen_sector_size)
        drive_check.sync_from_chain()
        remaining = drive_check.list_files()
        print(f"Cold re-list after wipe: {list(remaining.keys())} (expected: [])")
        assert test_filename not in remaining, "Deleted file still present!"

        # --- PHASE D: ON-CHAIN PRIVACY & WRONG-KEY CHECK ---
        print("\n=== 6. ON-CHAIN CIPHERTEXT PRIVACY & WRONG-KEY CHECK ===")
        sample_sector_sig = write_m.tx_signatures[0]
        raw_memo, sample_fee, sample_slot = tr.get_transaction_memo_and_fee(sample_sector_sig)
        assert raw_memo is not None
        leaks = [
            needle for needle in ("mantis", "dossier", "CLASSIFIED", "ALPHA", "MNT1")
            if needle.lower() in raw_memo.lower()
        ]
        print(f"Sample sector tx: {sample_sector_sig} (slot={sample_slot}, fee={sample_fee} lamports)")
        print(f"Raw on-chain Memo ({len(raw_memo)} chars): {raw_memo[:96]}...")
        print(f"Plaintext/filename/magic leaks found: {leaks} (expected: [])")
        assert not leaks, f"Leak detected: {leaks}"

        wrong_drive = MantisDrive(tr, "wrong-master-key-0000", sector_size=chosen_sector_size)
        wrong_drive.sync_from_chain()
        print(f"Wrong-key cold sync files visible: {list(wrong_drive.list_files().keys())} (expected: [])")
        assert len(wrong_drive.list_files()) == 0

        # Extrapolate 1 MB cost
        sectors_per_mb = (1024 * 1024 + chosen_sector_size - 1) // chosen_sector_size
        txs_per_mb = sectors_per_mb + 1
        fee_per_tx = int(write_m.fee_per_tx_lamports)
        cost_1mb_lamports = txs_per_mb * fee_per_tx
        cost_1mb_sol = cost_1mb_lamports / LAMPORTS_PER_SOL
        print("\n=== 7. SUMMARY & 1 MB EXTRAPOLATION ===")
        print(f"Raw sector size: {chosen_sector_size} bytes")
        print(f"Transactions per 1 MB: {sectors_per_mb} sectors + 1 manifest = {txs_per_mb} txs")
        print(f"Measured fee per tx: {fee_per_tx} lamports ({fee_per_tx / LAMPORTS_PER_SOL:.6f} SOL)")
        print(f"Extrapolated cost per 1 MB: {cost_1mb_lamports:,} lamports = {cost_1mb_sol:.6f} SOL")
        print("Sample tx signatures:")
        for label, s in [
            ("sector_0", write_m.tx_signatures[0]),
            ("manifest_write", write_m.tx_signatures[-1]),
            ("manifest_delete", del_m.tx_signatures[0]),
        ]:
            print(f"  {label}: {s}")

        print("\nALL E2E CHECKS PASSED!")
        return 0
    finally:
        unmount_fuse(MOUNTPOINT)
        if val_proc is not None:
            val_proc.terminate()
            try:
                val_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                val_proc.kill()
        if ledger_dir.exists():
            shutil.rmtree(ledger_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
