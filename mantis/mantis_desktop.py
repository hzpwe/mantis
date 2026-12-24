#!/usr/bin/env python3
"""MANTIS desktop launcher: standalone app window + system tray icon (PyInstaller --windowed safe)."""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import threading
import traceback
import webbrowser
from pathlib import Path

HERE = Path(__file__).resolve().parent
_MEIPASS = Path(getattr(sys, "_MEIPASS", "")) if getattr(sys, "_MEIPASS", None) else None
_ICON_ROOTS = ([_MEIPASS] if _MEIPASS is not None else []) + [HERE, HERE.parent]
ICON_CANDIDATES = [r / "assets" / "mantis-mascot.png" for r in _ICON_ROOTS]
ICON_PATH = next((p for p in ICON_CANDIDATES if p.is_file()), ICON_CANDIDATES[0])
WINDOW_SIZE = (1280, 820)
DEBUG = os.environ.get("MANTIS_DEBUG") == "1"


def _log(msg: str) -> None:
    if DEBUG and sys.stdout is not None:
        try:
            print(msg, flush=True)
        except Exception:
            pass


def _show_fatal_error(exc: BaseException) -> None:
    try:
        from vault_auth import default_data_dir
        log_dir = default_data_dir()
    except Exception:
        log_dir = Path.home() / ".mantis"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / "mantis.log"
    try:
        with log_file.open("a", encoding="utf-8") as fh:
            fh.write("\n--- MANTIS fatal error ---\n")
            traceback.print_exception(type(exc), exc, exc.__traceback__, file=fh)
    except Exception:
        pass
    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(
                0,
                f"Failed to start MANTIS:\n{exc}\n\nDetails were written to:\n{log_file}",
                "MANTIS — Startup Error",
                0x10,
            )
        except Exception:
            pass
    elif sys.stderr is not None:
        traceback.print_exception(type(exc), exc, exc.__traceback__)


def build_drive(network: str, master_key: str):
    os.environ["MANTIS_NETWORK"] = network
    from mantis_drive import MantisDrive
    from mantis_tun import MantisTun
    from solana_transport import Keypair, SolanaDevnetTransport

    try:
        from pq_signer import PqSigner
        pq = PqSigner()
        _log(f"[mantis] Falcon-512 PQ signer active: {pq.bin_path}")
    except Exception as exc:
        _log(f"[mantis] Falcon-512 helper unavailable ({exc}); running without PQ signatures")
        pq = None

    keypair_path = Path(os.environ.get("MANTIS_KEYPAIR", str(HERE / f"{network}-keypair.json")))
    kp = Keypair.load_or_create(keypair_path)
    tun = MantisTun(fee_mode="cheap", timeout=15.0, network=network)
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
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    ):
        if Path(p).exists():
            return p
    return None


def open_browser_window(url: str) -> None:
    browser = find_app_browser()
    if browser:
        kwargs = {}
        if sys.platform == "win32":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        subprocess.Popen([browser, f"--app={url}", f"--window-size={WINDOW_SIZE[0]},{WINDOW_SIZE[1]}"], **kwargs)
    else:
        webbrowser.open(url)


def create_tray_icon(url: str, stop_event: threading.Event, webview_window=None):
    try:
        import pystray
        from PIL import Image
    except ImportError:
        return None
    if not ICON_PATH.is_file():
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
        "MANTIS · Personal Encrypted Drive",
        menu=pystray.Menu(
            pystray.MenuItem("Open MANTIS", on_open, default=True),
            pystray.MenuItem("Quit", on_quit),
        ),
    )


def _watch_parent(panel, parent_pid: int, poll_s: float = 2.0) -> None:
    """Lock the vault and exit when the app window process is gone (crash or force quit).

    Without this the hidden backend would stay alive on macOS and Linux with the vault still unlocked.
    """
    import time

    while True:
        time.sleep(poll_s)
        try:
            os.kill(parent_pid, 0)
        except ProcessLookupError:
            break
        except OSError:
            continue
    for step in (panel.lock_vault, panel.privacy.shutdown, panel.stop):
        try:
            step()
        except Exception:
            pass
    os._exit(0)


def _run_app() -> int:
    ap = argparse.ArgumentParser(description="MANTIS desktop app + tray")
    ap.add_argument("--network", choices=["devnet", "mainnet"], default=None)
    ap.add_argument("--port", type=int, default=int(os.environ.get("MANTIS_PANEL_PORT", "8765")))
    ap.add_argument("--no-window", action="store_true", help="headless backend without opening a browser window")
    ap.add_argument("--no-tray", action="store_true", help="do not create a system tray icon (used when hosted by Tauri)")
    args = ap.parse_args()

    from mantis_panel_server import MantisPanelServer, load_settings
    from vault_auth import default_data_dir

    data_dir = default_data_dir()
    saved_net = load_settings(data_dir).get("network", "devnet")
    env_net = os.environ.get("MANTIS_NETWORK")
    network = args.network or (env_net if env_net in ("devnet", "mainnet") else saved_net)
    os.environ["MANTIS_NETWORK"] = network
    master_key = os.environ.get("MANTIS_MASTER_KEY")
    drive = build_drive(network, master_key) if master_key else None
    panel = MantisPanelServer(
        drive=drive,
        host="127.0.0.1",
        port=args.port,
        data_dir=data_dir,
        network=network,
    )
    if drive is not None:
        panel.refresh_balance()
    try:
        url = panel.start()
    except OSError:
        panel.port = 0
        url = panel.start()
    _log(f"[mantis] {network} · panel at {url}")
    parent_pid = os.environ.get("MANTIS_PARENT_PID", "")
    # os.kill(pid, 0) only probes on macOS/Linux; on Windows it would end the process
    if os.name == "posix" and parent_pid.isdigit() and int(parent_pid) > 1:
        threading.Thread(target=_watch_parent, args=(panel, int(parent_pid)), daemon=True).start()

    skip_tray = bool(args.no_tray) or os.environ.get("MANTIS_TAURI") == "1"
    stop = threading.Event()
    tray_icon = None
    try:
        if not args.no_window:
            try:
                import webview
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
                if not skip_tray:
                    tray_icon = create_tray_icon(url, stop, webview_window=win)
                    if tray_icon is not None:
                        tray_icon.run_detached()
                try:
                    webview.settings["ALLOW_DOWNLOADS"] = True
                except Exception:
                    pass
                webview.start()
                return 0

            open_browser_window(url)

        if not skip_tray:
            tray_icon = create_tray_icon(url, stop)
        if tray_icon is not None:
            tray_icon.run()
        else:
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


def main() -> int:
    try:
        return _run_app()
    except Exception as exc:
        _show_fatal_error(exc)
        return 1


if __name__ == "__main__":
    sys.exit(main())
