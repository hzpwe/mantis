"""MANTIS zero-.exe CLI launcher: starts the local encrypted panel server on 127.0.0.1."""

from __future__ import annotations

import argparse
import signal
import threading
import webbrowser
from pathlib import Path
from typing import Optional

from mantis import __version__


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mantis",
        description="MANTIS — Zero-Trace Encrypted Drive on Solana + Arweave (runs locally on 127.0.0.1).",
    )
    p.add_argument("--port", type=int, default=0, help="Local TCP port on 127.0.0.1 (default: auto-pick free port)")
    p.add_argument("--no-browser", action="store_true", help="Do not open the system browser automatically")
    p.add_argument("--network", choices=("devnet", "mainnet"), default=None, help="Override Solana network (devnet or mainnet)")
    p.add_argument("--data-dir", type=Path, default=None, help="Custom vault directory (default: ~/.mantis)")
    p.add_argument("--version", action="version", version=f"MANTIS {__version__}")
    return p


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    from mantis_panel_server import MantisPanelServer

    kwargs: dict = {"port": int(args.port)}
    if args.data_dir is not None:
        kwargs["data_dir"] = args.data_dir
    if args.network is not None:
        kwargs["network"] = args.network

    server = MantisPanelServer(**kwargs)
    url = server.start()
    print(f"MANTIS v{__version__} running locally at {url}", flush=True)
    print("Press Ctrl+C to lock vault, wipe RAM keys, and exit.", flush=True)

    if not args.no_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass

    stop_ev = threading.Event()

    def _handle_signal(_sig, _frame):
        stop_ev.set()

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _handle_signal)
            except Exception:
                pass

    try:
        while not stop_ev.wait(timeout=0.5):
            pass
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
