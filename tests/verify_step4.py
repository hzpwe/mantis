#!/usr/bin/env python3
"""Step 4 Live Public Solana Devnet Verification:
A. On-Chain Time-Travel Snapshots (V1 -> V2 -> wipe -> Time-Travel V1 + EROFS -> Latest V2)
B. Real Post-Quantum Falcon-512 + hzpwe/solana-pq-wire manifest signing, cold verify & tamper rejection
C. Live Graphite Control Panel screenshot (step4-live-panel.png, 1440x900)
"""

from __future__ import annotations

import errno
import hashlib
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

if not os.environ.get("FUSE_LIBRARY_PATH"):
    for candidate in (
        "/usr/lib/x86_64-linux-gnu/libfuse3.so.3",
        "/usr/lib/aarch64-linux-gnu/libfuse3.so.3",
    ):
        if os.path.exists(candidate):
            os.environ["FUSE_LIBRARY_PATH"] = candidate
            break

import mfusepy
import requests

from fuse_mount import MantisFuseFS
from mantis_drive import MantisDrive
from mantis_panel_server import MantisPanelServer
from mantis_tun import MantisTun
from pq_signer import PqSigner
from solana_transport import LAMPORTS_PER_SOL, Keypair, SolanaDevnetTransport

PROTO_DIR = Path(__file__).resolve().parent.parent / "mantis"
KEYPAIR_PATH = PROTO_DIR / "devnet-keypair.json"
MOUNTPOINT = Path(os.environ.get("MANTIS_MOUNT", str(Path.home() / "mantis-D")))
SCREENSHOT_PATH = PROTO_DIR / "step4-live-panel.png"
MASTER_KEY = os.environ.get("MANTIS_TEST_KEY", "demo-devnet-test-key-change-me")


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
    for _ in range(40):
        with open("/proc/mounts", "r", encoding="utf-8") as f:
            if str(mountpoint) in f.read():
                time.sleep(0.15)
                return t
        time.sleep(0.1)
    raise RuntimeError("FUSE mount did not appear in /proc/mounts")


def main() -> int:
    kp = Keypair.load_or_create(KEYPAIR_PATH)
    pq = PqSigner()
    tun = MantisTun(fee_mode="cheap", timeout=15.0)
    probed = tun.probe_all(select_best=True)
    tr = SolanaDevnetTransport(kp, tun=tun)
    drive = MantisDrive(tr, MASTER_KEY, pq_signer=pq)

    start_bal = tr.get_balance()
    print(f"Start Devnet Balance: {start_bal / LAMPORTS_PER_SOL:.6f} SOL ({start_bal} lamports)")
    print(f"Active RPC: {tun.active_node.name} ({sum(1 for n in probed if n['healthy'])}/{len(probed)} healthy)")

    drive.sync_from_chain()

    print("\n=== STEP 4A: WRITE VERSION 1 & VERSION 2 WITH PQ FALCON-512 SIGNATURES ===")
    v1_bytes = (
        "MANTIS-DISK TIMELINE NOTE — VERSION 1 (ORIGINAL ARCHIVE)\n"
        "Created before overwrite. Secret marker: V1_ORIGINAL_9911.\n"
        + ("LINE_V1_DATA_" * 80)
    ).encode("utf-8")
    v2_bytes = (
        "MANTIS-DISK TIMELINE NOTE — VERSION 2 (UPDATED EDITION)\n"
        "Overwritten later. Secret marker: V2_UPDATED_7744.\n"
        + ("LINE_V2_DATA_" * 95)
    ).encode("utf-8")
    sha_v1 = hashlib.sha256(v1_bytes).hexdigest()
    sha_v2 = hashlib.sha256(v2_bytes).hexdigest()

    m1 = drive.write_file("timeline_note.txt", v1_bytes)
    snap1_slot = m1.manifest_slot
    snap1_manifest_tx = m1.tx_signatures[-2]
    snap1_pq_tx = m1.pq_sig_tx
    print(
        f"SNAPSHOT 1 (V1): size={len(v1_bytes)}B | sha256={sha_v1[:16]}... | slot={snap1_slot} | "
        f"write={m1.elapsed_s:.2f}s | pq_sign={m1.pq_sign_ms:.3f}ms | txs={m1.total_txs} | fee={m1.total_fee_lamports} lamports"
    )
    print(f"  V1 manifest tx: https://explorer.solana.com/tx/{snap1_manifest_tx}?cluster=devnet")
    print(f"  V1 PQ sig   tx: https://explorer.solana.com/tx/{snap1_pq_tx}?cluster=devnet")

    # Small pause so Snapshot 2 lands in a strictly newer Solana slot
    time.sleep(1.0)
    m2 = drive.write_file("timeline_note.txt", v2_bytes)
    snap2_slot = m2.manifest_slot
    snap2_manifest_tx = m2.tx_signatures[-2]
    snap2_pq_tx = m2.pq_sig_tx
    print(
        f"SNAPSHOT 2 (V2): size={len(v2_bytes)}B | sha256={sha_v2[:16]}... | slot={snap2_slot} | "
        f"write={m2.elapsed_s:.2f}s | pq_sign={m2.pq_sign_ms:.3f}ms | txs={m2.total_txs} | fee={m2.total_fee_lamports} lamports"
    )
    print(f"  V2 manifest tx: https://explorer.solana.com/tx/{snap2_manifest_tx}?cluster=devnet")
    print(f"  V2 PQ sig   tx: https://explorer.solana.com/tx/{snap2_pq_tx}?cluster=devnet")

    print("\n=== STEP 4B: WIPE CACHE -> COLD SYNC -> TIME-TRAVEL TO SNAPSHOT 1 + EROFS CHECK ===")
    drive.wipe_local_cache()
    assert drive.local_cache_bytes() == 0

    t_sync0 = time.perf_counter()
    drive.sync_from_chain()
    sync_s = time.perf_counter() - t_sync0
    snaps = drive.list_snapshots()
    print(f"Cold sync complete in {sync_s:.2f}s | discovered {len(snaps)} on-chain snapshots:")
    for s in snaps[:4]:
        print(
            f"  rev={s['rev']} slot={s['slot']} files={s['file_count']} "
            f"pq_verified={s['pq_verified']} pq_verify={s['pq_verify_ms']}ms"
        )
    assert snaps[0]["pq_verified"] is True, "Latest snapshot PQ signature failed verification!"
    assert snaps[1]["pq_verified"] is True, "Snapshot 1 PQ signature failed verification!"

    # Mount live FUSE3 and test Time-Travel to Snapshot 1
    panel = MantisPanelServer(drive, host="127.0.0.1", port=0, mountpoint=MOUNTPOINT)
    try:
        start_fuse_in_thread(drive, MOUNTPOINT)

        # Switch to Snapshot 1 (Read-Only Time-Travel)
        chosen = drive.set_time_travel(snap1_slot)
        print(f"Switched to Time-Travel Snapshot 1: slot={chosen['slot']} rev={chosen['rev']} read_only={drive.read_only}")

        t_v1 = time.perf_counter()
        v1_fuse_sha = subprocess.check_output(
            ["sha256sum", str(MOUNTPOINT / "timeline_note.txt")], text=True
        ).split()[0]
        v1_read_s = time.perf_counter() - t_v1
        print(f"FUSE Time-Travel V1 read: {v1_read_s:.2f}s | sha256 match={v1_fuse_sha == sha_v1} ({v1_fuse_sha[:16]}...)")
        assert v1_fuse_sha == sha_v1, "Time-Travel V1 SHA-256 mismatch!"

        # Verify strict EROFS enforcement via OS open(..., 'wb')
        erofs_caught = False
        erofs_code = None
        try:
            with open(MOUNTPOINT / "should_fail.txt", "wb") as f:
                f.write(b"illegal write in time travel")
        except OSError as exc:
            erofs_code = exc.errno
            erofs_caught = exc.errno in (errno.EROFS, errno.EACCES)
        print(f"FUSE EROFS read-only check: caught={erofs_caught} errno={erofs_code} (EROFS={errno.EROFS})")
        assert erofs_code == errno.EROFS, f"Expected EROFS ({errno.EROFS}), got {erofs_code}"

        # Capture LIVE panel screenshot while in Time-Travel Snapshot 1 (shows both Time-Travel & PQ!)
        panel.refresh_balance()
        url = panel.start()
        subprocess.run(
            [
                "/usr/bin/google-chrome",
                "--headless=new",
                "--disable-gpu",
                "--no-sandbox",
                "--hide-scrollbars",
                "--window-size=1440,900",
                "--virtual-time-budget=3000",
                f"--screenshot={SCREENSHOT_PATH}",
                url,
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        print(f"Captured Step 4 live panel screenshot: {SCREENSHOT_PATH} ({SCREENSHOT_PATH.stat().st_size} bytes)")

        # Return to Latest and verify V2 SHA-256
        drive.set_time_travel(None)
        t_v2 = time.perf_counter()
        v2_fuse_sha = subprocess.check_output(
            ["sha256sum", str(MOUNTPOINT / "timeline_note.txt")], text=True
        ).split()[0]
        v2_read_s = time.perf_counter() - t_v2
        print(f"FUSE Latest V2 read:      {v2_read_s:.2f}s | sha256 match={v2_fuse_sha == sha_v2} ({v2_fuse_sha[:16]}...)")
        assert v2_fuse_sha == sha_v2, "Latest V2 SHA-256 mismatch!"

        print("\n=== STEP 4C: POST-QUANTUM TAMPER REJECTION TEST (FN-DSA-512 + solana-pq-wire) ===")
        latest_snap = drive._snapshots[0]
        digest = pq.canonical_manifest_hash(latest_snap.manifest)
        _pq_tx, wire_sig = drive._pq_sigs_by_hash[digest.hex()]

        clean_v = pq.verify_digest(digest, wire_sig)
        tampered_digest = bytes([digest[0] ^ 0x01]) + digest[1:]
        tamper_msg_v = pq.verify_digest(tampered_digest, wire_sig)
        tampered_sig = bytearray(wire_sig)
        tampered_sig[len(tampered_sig) // 2] ^= 0x01
        tamper_sig_v = pq.verify_digest(digest, bytes(tampered_sig))

        print(f"  Clean manifest verify:     valid={clean_v.valid} ({clean_v.verify_ms:.3f} ms, wire_sig={clean_v.wire_sig_bytes} B)")
        print(f"  1-bit tampered manifest:   valid={tamper_msg_v.valid} ({tamper_msg_v.verify_ms:.3f} ms)")
        print(f"  1-bit tampered wire_sig:   valid={tamper_sig_v.valid} ({tamper_sig_v.verify_ms:.3f} ms)")
        assert clean_v.valid is True
        assert tamper_msg_v.valid is False
        assert tamper_sig_v.valid is False
    finally:
        panel.stop()
        subprocess.run(["fusermount3", "-u", str(MOUNTPOINT)], check=False)

    end_bal = tr.get_balance()
    print(f"\nEnd Devnet Balance: {end_bal / LAMPORTS_PER_SOL:.6f} SOL ({end_bal} lamports)")
    print(f"Step 4 total spend: {(start_bal - end_bal) / LAMPORTS_PER_SOL:.6f} SOL ({start_bal - end_bal} lamports)")
    print("ALL STEP 4 LIVE PUBLIC DEVNET TESTS PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
