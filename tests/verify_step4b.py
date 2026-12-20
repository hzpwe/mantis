#!/usr/bin/env python3
from __future__ import annotations
import base64, hashlib, subprocess, sys
from pathlib import Path
import requests
from mantis_drive import MantisDrive
from mantis_panel_server import MantisPanelServer
from mantis_tun import MantisTun
from pq_signer import PqSigner
from pricing import fetch_sol_usd_price
from solana_transport import LAMPORTS_PER_SOL, Keypair, SolanaDevnetTransport

PROTO_DIR = Path(__file__).resolve().parent.parent / "mantis"
KEYPAIR_PATH = PROTO_DIR / "devnet-keypair.json"
SHOT_TT = PROTO_DIR / "step4b-timetravel-live.png"
SHOT_PRICE = PROTO_DIR / "step4b-price-guard-live.png"
MASTER_KEY = os.environ.get("MANTIS_TEST_KEY", "demo-devnet-test-key-change-me")

def snap_chrome(url: str, out_path: Path) -> None:
    subprocess.run([
        "/usr/bin/google-chrome", "--headless=new", "--disable-gpu", "--no-sandbox",
        "--hide-scrollbars", "--window-size=1440,900", "--virtual-time-budget=3500",
        f"--screenshot={out_path}", url,
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def main() -> int:
    usd_price, _ts, src = fetch_sol_usd_price(ttl_s=0.0)
    print("Live SOL/USD price: USD %.2f (source=%s)" % (usd_price, src))
    kp = Keypair.load_or_create(KEYPAIR_PATH)
    pq = PqSigner()
    tun = MantisTun(fee_mode="cheap", timeout=15.0)
    tun.probe_all(select_best=True)
    tr = SolanaDevnetTransport(kp, tun=tun)
    drive = MantisDrive(tr, MASTER_KEY, pq_signer=pq)
    start_bal = tr.get_balance()
    print("Start Devnet Balance: %.6f SOL (%d lamports)" % (start_bal / LAMPORTS_PER_SOL, start_bal))
    drive.sync_from_chain()
    panel = MantisPanelServer(drive, host="127.0.0.1", port=0)
    panel.refresh_balance()
    base_url = panel.start()
    try:
        print("\n=== TEST A: SMALL FILE (~1.2 KB) ESTIMATE vs ACTUAL PUBLIC DEVNET UPLOAD ===")
        small_bytes = (
            "MANTIS-DISK LIVE PRICE CHECK FILE - 2026-12-20\n"
            + "".join("rec=%03d:sha_nonce=%s\n" % (i, hashlib.sha256(str(i).encode()).hexdigest()[:24]) for i in range(32))
        ).encode("utf-8")
        small_sha = hashlib.sha256(small_bytes).hexdigest()
        b64_small = base64.b64encode(small_bytes).decode("ascii")
        est_a = requests.post(base_url + "/api/estimate", json={"filename": "price_check.txt", "content_b64": b64_small}, timeout=10).json()["estimate"]
        print("  PRE-UPLOAD ESTIMATE: raw=%dB -> compressed=%dB (%s) | sectors=%d | total_txs=%d | est_lamports=%d (%.6f SOL / ~USD %.5f) | tier=%s" % (
            est_a["raw_bytes"], est_a["compressed_bytes"], est_a["compression"], est_a["sectors"],
            est_a["total_txs"], est_a["total_lamports"], est_a["total_sol"], est_a["total_usd"], est_a["tier"]))
        up_a = requests.post(base_url + "/api/upload", json={"filename": "price_check.txt", "content_b64": b64_small}, timeout=90).json()
        assert up_a["ok"] is True, str(up_a)
        act = up_a["actual"]
        print("  ACTUAL ON-CHAIN:     txs=%d | fee=%d lamports (%.6f SOL) | write=%.2fs | slot=%d" % (
            act["total_txs"], act["total_fee_lamports"], act["total_fee_sol"], act["elapsed_s"], act["manifest_slot"]))
        assert est_a["total_txs"] == act["total_txs"]
        assert est_a["total_lamports"] == act["total_fee_lamports"]
        print("  ESTIMATE == ACTUAL:  EXACT MATCH (txs & lamports)")
        print("  Explorer tx (manifest): https://explorer.solana.com/tx/%s?cluster=devnet" % act["tx_signatures"][-2])
        print("  Explorer tx (PQ sig):   https://explorer.solana.com/tx/%s?cluster=devnet" % act["pq_sig_tx"])
        drive.wipe_local_cache()
        drive.sync_from_chain()
        rd_bytes, _mr = drive.read_file("price_check.txt", bypass_cache=True)
        assert hashlib.sha256(rd_bytes).hexdigest() == small_sha
        assert drive.latest_pq_verified is True
        print("  COLD READ + PQ VERIFY: SHA-256 exact match, PQ verified=%s (%.3f ms)" % (drive.latest_pq_verified, drive.latest_pq_verify_ms))

        print("\n=== TEST B: WARNING TIER (8 MB) - CONFIRMATION REQUIRED, 0 SOL SPENT ===")
        resp_b = requests.post(base_url + "/api/upload", json={"filename": "archive_8mb.zip", "size_bytes": 8 * 1024 * 1024}, timeout=10)
        body_b = resp_b.json()
        est_b = body_b["estimate"]
        print("  HTTP=%d status=%s tier=%s | sectors=%d txs=%d | cost=%.6f SOL (~USD %.2f)" % (
            resp_b.status_code, body_b["status"], est_b["tier"], est_b["sectors"], est_b["total_txs"], est_b["total_sol"], est_b["total_usd"]))
        print("  Message:", est_b["message"])
        assert resp_b.status_code == 409 and body_b["status"] == "confirm_required"
        panel.refresh_balance()
        snap_chrome(base_url + "/?tab=disk", SHOT_PRICE)
        print("  Captured live Price Guard screenshot:", SHOT_PRICE, SHOT_PRICE.stat().st_size, "bytes")

        print("\n=== TEST C: OVER-LIMIT TIER (30 MB) - BLOCKED BY DEFAULT, 0 SOL SPENT ===")
        resp_c = requests.post(base_url + "/api/upload", json={"filename": "video_30mb.mp4", "size_bytes": 30 * 1024 * 1024}, timeout=10)
        body_c = resp_c.json()
        est_c = body_c["estimate"]
        print("  HTTP=%d status=%s tier=%s blocked=%s | sectors=%d txs=%d | cost=%.6f SOL (~USD %.2f)" % (
            resp_c.status_code, body_c["status"], est_c["tier"], est_c["blocked"], est_c["sectors"], est_c["total_txs"], est_c["total_sol"], est_c["total_usd"]))
        print("  Message:", est_c["message"])
        assert resp_c.status_code == 413 and body_c["status"] == "blocked" and est_c["blocked"] is True

        print("\n=== TEST D: LIVE SEPARATE TIME-TRAVEL TAB + SCREENSHOT ===")
        snaps = drive.list_snapshots()
        prev_slot = snaps[1]["slot"]
        tt_resp = requests.post(base_url + "/api/timetravel", json={"slot": prev_slot}, timeout=10).json()
        assert tt_resp["ok"] is True and tt_resp["read_only"] is True
        print("  Switched to historical snapshot: slot=%d rev=%d read_only=%s" % (prev_slot, tt_resp["snapshot"]["rev"], tt_resp["read_only"]))
        snap_chrome(base_url + "/?tab=timetravel", SHOT_TT)
        print("  Captured live Time-Travel screenshot:", SHOT_TT, SHOT_TT.stat().st_size, "bytes")
        tt_back = requests.post(base_url + "/api/timetravel", json={"slot": None}, timeout=10).json()
        assert tt_back["ok"] is True and tt_back["read_only"] is False
        print("  Returned to Latest cleanly: read_only=False")
    finally:
        panel.stop()
    end_bal = tr.get_balance()
    print("\nEnd Devnet Balance: %.6f SOL (%d lamports)" % (end_bal / LAMPORTS_PER_SOL, end_bal))
    print("Total Step 4b spend: %.6f SOL (%d lamports)" % ((start_bal - end_bal) / LAMPORTS_PER_SOL, start_bal - end_bal))
    print("ALL STEP 4B LIVE PUBLIC DEVNET TESTS PASSED!")
    return 0

if __name__ == "__main__":
    sys.exit(main())