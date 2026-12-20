#!/usr/bin/env python3
"""Step 3 Live Public Solana Devnet Verification:
1. MANTIS-TUN automatic mid-operation failover
2. Cheap vs Fast (priority fee) mode on public devnet
3. Live Graphite Control Panel screenshot (1440x900)
4. Hardened Zero-Trace Wipe + FUSE unmount verification
"""

from __future__ import annotations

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
from mantis_tun import MantisTun, RpcNode, PUBLIC_DEVNET_RPC
from solana_transport import LAMPORTS_PER_SOL, Keypair, SolanaDevnetTransport

PROTO_DIR = Path(__file__).resolve().parent.parent / "mantis"
KEYPAIR_PATH = PROTO_DIR / "devnet-keypair.json"
MOUNTPOINT = Path(os.environ.get("MANTIS_MOUNT", str(Path.home() / "mantis-D")))
SCREENSHOT_PATH = PROTO_DIR / "step3-live-panel.png"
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
    helius_key = os.environ.get("HELIUS_API_KEY", "").strip()
    if not helius_key:
        raise RuntimeError("HELIUS_API_KEY not set")
    helius_url = f"https://devnet.helius-rpc.com/?api-key={helius_key}"

    print("=== TEST 1: MANTIS-TUN LIVE MID-OPERATION FAILOVER (PUBLIC DEVNET) ===")
    failover_nodes = [
        RpcNode(name="Dead Primary RPC", url="http://127.0.0.1:19999"),
        RpcNode(name="Helius Devnet", url=helius_url),
        RpcNode(name="Solana Official Devnet", url=PUBLIC_DEVNET_RPC),
    ]
    tun_fo = MantisTun(nodes=failover_nodes, fee_mode="cheap", timeout=10.0)
    tr_fo = SolanaDevnetTransport(kp, tun=tun_fo)
    drive_fo = MantisDrive(tr_fo, MASTER_KEY)

    start_bal = tr_fo.get_balance()
    print(f"Start Devnet Balance: {start_bal / LAMPORTS_PER_SOL:.6f} SOL ({start_bal} lamports)")
    print(f"Active node after initial failover: {tun_fo.active_node.name}")
    for ev in tun_fo.failover_events:
        print(f"  Failover event: {ev.from_node} -> {ev.to_node} on {ev.method} ({ev.reason}) in {ev.switch_ms:.1f} ms")

    # Reset active_idx back to broken node #0 to verify failover mid-write too!
    tun_fo.active_idx = 0
    fo_payload = (
        "MANTIS-TUN FAILOVER VERIFICATION PAYLOAD :: " + ("0123456789ABCDEF-" * 95)
    ).encode("utf-8")
    fo_sha = hashlib.sha256(fo_payload).hexdigest()
    drive_fo.sync_from_chain()
    # Force active back to dead node right before write_file
    tun_fo.active_idx = 0
    m_fo_w = drive_fo.write_file("failover_test.txt", fo_payload)
    fo_read, m_fo_r = drive_fo.read_file("failover_test.txt", bypass_cache=True)
    assert hashlib.sha256(fo_read).hexdigest() == fo_sha, "Failover SHA-256 mismatch!"
    print(
        f"FAILOVER WRITE+READ PASS: size={len(fo_payload)}B | txs={m_fo_w.total_txs} | "
        f"write={m_fo_w.elapsed_s:.2f}s | cold_read={m_fo_r.elapsed_s:.2f}s | "
        f"fee={m_fo_w.total_fee_lamports} lamports | total_failovers={len(tun_fo.failover_events)}"
    )
    for ev in tun_fo.failover_events[-2:]:
        print(f"  Mid-op failover: {ev.from_node} -> {ev.to_node} on {ev.method} ({ev.reason}) in {ev.switch_ms:.1f} ms")

    print("\n=== TEST 2: CHEAP vs FAST (PRIORITY FEE) ON PUBLIC DEVNET ===")
    tun_live = MantisTun(fee_mode="cheap", timeout=15.0)
    probed = tun_live.probe_all(select_best=True)
    print(f"Probed 3-node pool (active={tun_live.active_node.name}):")
    for n in probed:
        print(f"  - {n['name']}: healthy={n['healthy']} rtt={n['latency_ms']} ms slot={n['last_slot']}")

    tr_live = SolanaDevnetTransport(kp, tun=tun_live)
    drive = MantisDrive(tr_live, MASTER_KEY)
    drive.sync_from_chain()

    bench_data = ("MANTIS-BENCHMARK-SECTOR-DATA::" + ("XYZ987654321-" * 130)).encode("utf-8")
    # Cheap mode (0 priority fee)
    tun_live.set_fee_mode("cheap")
    m_cheap = drive.write_file("bench_cheap.txt", bench_data)
    print(
        f"CHEAP MODE: size={m_cheap.file_bytes}B | txs={m_cheap.total_txs} ({m_cheap.sector_txs}s+1m) | "
        f"write={m_cheap.elapsed_s:.2f}s | total_fee={m_cheap.total_fee_lamports} lamports "
        f"({m_cheap.fee_per_tx_lamports:.0f} lamports/tx = {m_cheap.fee_per_tx_lamports/LAMPORTS_PER_SOL:.6f} SOL/tx)"
    )

    # Fast mode (50,000 micro-lamports/CU)
    tun_live.set_fee_mode("fast")
    m_fast = drive.write_file("bench_fast.txt", bench_data)
    print(
        f"FAST  MODE: size={m_fast.file_bytes}B | txs={m_fast.total_txs} ({m_fast.sector_txs}s+1m) | "
        f"write={m_fast.elapsed_s:.2f}s | total_fee={m_fast.total_fee_lamports} lamports "
        f"({m_fast.fee_per_tx_lamports:.0f} lamports/tx = {m_fast.fee_per_tx_lamports/LAMPORTS_PER_SOL:.6f} SOL/tx)"
    )

    # Read once so panel displays real read speed too
    _rd, _mr = drive.read_file("bench_fast.txt", bypass_cache=True)

    # Extrapolate 1 MB cost for both
    txs_1mb = ((1024 * 1024 + 689) // 690) + 1
    cheap_1mb_sol = (txs_1mb * m_cheap.fee_per_tx_lamports) / LAMPORTS_PER_SOL
    fast_1mb_sol = (txs_1mb * m_fast.fee_per_tx_lamports) / LAMPORTS_PER_SOL
    print(f"1 MB EXTRAPOLATION ({txs_1mb} txs): cheap={cheap_1mb_sol:.6f} SOL | fast={fast_1mb_sol:.6f} SOL")
    print(f"Sample Cheap tx: https://explorer.solana.com/tx/{m_cheap.tx_signatures[0]}?cluster=devnet")
    print(f"Sample Fast  tx: https://explorer.solana.com/tx/{m_fast.tx_signatures[0]}?cluster=devnet")

    # Switch back to cheap mode (default) for live panel display
    tun_live.set_fee_mode("cheap")

    print("\n=== LIVE GRAPHITE PANEL + FUSE3 MOUNT + SCREENSHOT ===")
    panel = MantisPanelServer(drive, host="127.0.0.1", port=0, mountpoint=MOUNTPOINT)
    try:
        start_fuse_in_thread(drive, MOUNTPOINT)
        panel.refresh_balance()
        url = panel.start()
        print("Live panel serving at", url)
        # Verify /api/status returns live data
        st = requests.get(f"{url}/api/status", timeout=5).json()
        print(
            f"Panel /api/status: files={len(st['files'])} | nodes={st['tun']['healthy_count']}/{st['tun']['total_nodes']} | "
            f"slot={st['tun']['latest_slot']} | cache={st['local_cache_bytes']}B | bal={st['balance_sol']:.6f} SOL"
        )
        # Capture 1440x900 screenshot with headless Chrome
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
        print(f"Captured live panel screenshot: {SCREENSHOT_PATH} ({SCREENSHOT_PATH.stat().st_size} bytes)")

        print("\n=== TEST 3: HARDENED ZERO-TRACE WIPE (via POST /api/wipe) ===")
        wipe_resp = requests.post(f"{url}/api/wipe", timeout=10).json()
        wipe_info = wipe_resp["wipe"]
        print("Wipe result:", wipe_info)
        assert wipe_info["key_zeroed"] is True, "Key bytearray not zeroed!"
        assert wipe_info["cache_all_zeroed"] is True, "Cache bytearrays not zeroed!"
        assert wipe_info["cache_bytes_remaining"] == 0, "Local cache not 0 bytes!"
        assert wipe_info["fuse_unmounted"] is True, "FUSE not cleanly unmounted!"
        # Verify crypto engine refuses operations after wipe
        refused = False
        try:
            drive.crypto.encrypt_sectors(b"12345678", b"test")
        except RuntimeError:
            refused = True
        assert refused, "CryptoEngine should refuse encryption after wipe!"
        print("Post-wipe CryptoEngine refusal verified: True")
    finally:
        panel.stop()
        subprocess.run(["fusermount3", "-u", str(MOUNTPOINT)], check=False)

    end_bal = tr_live.get_balance()
    print(f"\nEnd Devnet Balance: {end_bal / LAMPORTS_PER_SOL:.6f} SOL ({end_bal} lamports)")
    print(f"Total Step 3 test spend: {(start_bal - end_bal) / LAMPORTS_PER_SOL:.6f} SOL ({start_bal - end_bal} lamports)")
    print("ALL STEP 3 LIVE PUBLIC DEVNET TESTS PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
