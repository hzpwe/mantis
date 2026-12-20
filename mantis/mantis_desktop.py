#!/usr/bin/env python3
"""MANTIS desktop launcher: standalone app window + system tray icon.

Starts the local panel server, opens it in its own window (pywebview on the
main thread if installed, otherwise a Chromium/Edge "app mode" window, otherwise
the default browser) and puts the full-color mantis in the system tray (pystray).
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import threading
import webbrowser
from pathlib import Path

HERE = Path(__file__).resolve().parent
ICON_CANDIDATES = [HERE / "assets" / "mantis-mascot.png", HERE.parent / "assets" / "mantis-mascot.png"]
ICON_PATH = next((p for p in ICON_CANDIDATES if p.exists()), ICON_CANDIDATES[0])
WINDOW_SIZE = (1280, 820)


def build_drive(network: str, master_key: str):
    os.environ["MANTIS_NETWORK"] = network
    from mantis_drive import MantisDrive
    from mantis_tun import MantisTun
    from solana_transport import Keypair, SolanaDevnetTransport

    try:
        from pq_signer import PqSigner
        pq = PqSigner()
        print(f"[mantis] Falcon-512 PQ signer active: {pq.bin_path}")
    except Exception as exc:  # PQ helper binary not built yet
        print(f"[mantis] Falcon-512 helper unavailable ({exc}); running without PQ signatures")
        pq = None

    keypair_path = Path(os.environ.get("MANTIS_KEYPAIR", str(HERE / f"{network}-keypair.json")))
    kp = Keypair.load_or_create(keypair_path)
    tun = MantisTun(fee_mode="cheap", timeout=15.0)
    tun.probe_all(select_best=True)
    transport = SolanaDevnetTransport(kp, tun=tun)
    drive = MantisDrive(transport, master_key, pq_signer=pq)
    drive.sync_from_chain()
    return drive


def find_app_browser() -> str | None:
    for name in ("msedge", "microsoft-edge", "google-chrome", "chrome", "chromium", "chromium-browser"):
        path = shutil.which(name)
        if path:
            return path
    for p in (
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    ):
        if Path(p).exists():
            return p
    return None


def open_browser_window(url: str) -> None:
    """Open the UI in Edge/Chrome app-mode or default browser (thread-safe)."""
    browser = find_app_browser()
    if browser:
        subprocess.Popen([browser, f"--app={url}", f"--window-size={WINDOW_SIZE[0]},{WINDOW_SIZE[1]}"])
    else:
        webbrowser.open(url)


def create_tray_icon(url: str, stop_event: threading.Event, webview_window=None):
    """Build the full-color mantis tray icon, or return None if pystray is missing."""
    try:
        import pystray
        from PIL import Image
    except ImportError:
        return None

    image = Image.open(ICON_PATH).convert("RGBA")
    image.thumbnail((64, 64))

    def on_open(icon, item):
        if webview_window is not None:
            try:
                webview_window.show()
                webview_window.restore()
                return
            except Exception:
                pass
        open_browser_window(url)

    def on_quit(icon, item):
        stop_event.set()
        if webview_window is not None:
            try:
                webview_window.destroy()
            except Exception:
                pass
        icon.stop()

    return pystray.Icon(
        "MANTIS",
        image,
        "MANTIS · Личный диск",
        menu=pystray.Menu(
            pystray.MenuItem("Открыть MANTIS", on_open, default=True),
            pystray.MenuItem("Выход", on_quit),
        ),
    )


def main() -> int:
    ap = argparse.ArgumentParser(description="MANTIS desktop app + tray")
    ap.add_argument("--network", choices=["devnet", "mainnet"], default=os.environ.get("MANTIS_NETWORK", "devnet"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("MANTIS_PANEL_PORT", "8765")))
    ap.add_argument("--no-window", action="store_true", help="tray only, do not open the window")
    args = ap.parse_args()

    from mantis_panel_server import MantisPanelServer
    from vault_auth import default_data_dir

    os.environ["MANTIS_NETWORK"] = args.network
    data_dir = default_data_dir()
    master_key = os.environ.get("MANTIS_MASTER_KEY")
    drive = build_drive(args.network, master_key) if master_key else None
    panel = MantisPanelServer(
        drive=drive,
        host="127.0.0.1",
        port=args.port,
        data_dir=data_dir,
        network=args.network,
    )
    if drive is not None:
        panel.refresh_balance()
    url = panel.start()
    print(f"[mantis] {args.network} · panel at {url}")

    stop = threading.Event()
    tray_icon = None
    try:
        if not args.no_window:
            try:
                import webview  # pywebview MUST run on the main thread on Windows
            except ImportError:
                webview = None

            if webview is not None:
                win = webview.create_window(
                    "MANTIS",
                    url,
                    width=WINDOW_SIZE[0],
                    height=WINDOW_SIZE[1],
                    min_size=(1100, 720),
                )
                tray_icon = create_tray_icon(url, stop, webview_window=win)
                if tray_icon is not None:
                    tray_icon.run_detached()
                webview.start()
                return 0

            open_browser_window(url)

        tray_icon = create_tray_icon(url, stop)
        if tray_icon is not None:
            tray_icon.run()
        else:
            print("[mantis] pystray not installed: no tray icon, press Ctrl+C to quit")
            stop.wait()
    except KeyboardInterrupt:
        pass
    finally:
        if tray_icon is not None:
            try:
                tray_icon.stop()
            except Exception:
                pass
        panel.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
