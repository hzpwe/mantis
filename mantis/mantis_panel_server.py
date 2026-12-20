"""MANTIS-DISK Local Control Panel Server (Variant 2 desktop UI: tabs, Time-Travel ruler, Drive Guard)."""

from __future__ import annotations

import base64
import json
import mimetypes
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qs, quote, urlparse

from mantis_drive import MantisDrive
from pricing import fetch_sol_usd_price
from solana_transport import LAMPORTS_PER_SOL

PROTO_DIR = Path(__file__).resolve().parent
PANEL_HTML_PATH = PROTO_DIR / "panel.html"
_MASCOT_CANDIDATES = [
    PROTO_DIR / "assets" / "mantis-mascot.png",
    PROTO_DIR.parent / "assets" / "mantis-mascot.png",
]
MASCOT_PNG_PATH = next((p for p in _MASCOT_CANDIDATES if p.exists()), _MASCOT_CANDIDATES[0])
_BG_CANDIDATES = [
    PROTO_DIR / "assets" / "mantis-bg-amber.png",
    PROTO_DIR.parent / "assets" / "mantis-bg-amber.png",
]
BG_PNG_PATH = next((p for p in _BG_CANDIDATES if p.exists()), _BG_CANDIDATES[0])
UPLOAD_LIMIT_BYTES = 25 * 1024 * 1024


def _content_disposition(filename: str) -> str:
    base = os.path.basename(filename.replace("\\", "/")) or "file.bin"
    base = base.replace("\r", "").replace("\n", "")
    ascii_safe = re.sub(r'[^A-Za-z0-9._ -]', "_", base).strip(" .") or "file.bin"
    ascii_safe = ascii_safe.replace('"', "_")
    utf8_quoted = quote(base, safe="")
    return f'attachment; filename="{ascii_safe}"; filename*=UTF-8\'\'{utf8_quoted}'


class MantisPanelServer:
    def __init__(
        self,
        drive: MantisDrive,
        host: str = "127.0.0.1",
        port: int = 8765,
        mountpoint: Optional[str | Path] = None,
    ):
        self.drive = drive
        self.host = host
        self.port = port
        self.mountpoint = mountpoint
        self._cached_balance_sol: float = 0.0
        self._server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    def refresh_balance(self) -> float:
        try:
            self._cached_balance_sol = self.drive.transport.get_balance() / LAMPORTS_PER_SOL
        except Exception:
            pass
        return self._cached_balance_sol

    def _fuse_mounted(self) -> bool:
        """True only when the drive is really mounted in the OS (FUSE / WinFsp)."""
        if not self.mountpoint or self.drive.crypto.wiped:
            return False
        import os
        mp = str(self.mountpoint)
        try:
            if os.name == "nt":
                return len(mp) <= 3 and os.path.exists(mp)
            return os.path.ismount(mp)
        except OSError:
            return False

    def build_status(self) -> dict[str, Any]:
        sol_usd, price_ts, price_src = fetch_sol_usd_price()
        active = self.drive.list_files()
        files_list = [
            {
                "name": name,
                "size": int(meta.get("size", 0)),
                "sectors": int(meta.get("n", len(meta.get("sectors", [])))),
                "sha256": str(meta.get("sha256", ""))[:12],
                "mtime": int(meta.get("mtime", 0)),
            }
            for name, meta in sorted(active.items())
        ]
        total_bytes = sum(f["size"] for f in files_list)
        total_sectors = sum(f["sectors"] for f in files_list)
        return {
            "mounted": self.drive.mounted,
            "fuse_mounted": self._fuse_mounted(),
            "mountpoint": str(self.mountpoint) if self.mountpoint else None,
            "wiped": self.drive.crypto.wiped,
            "read_only": self.drive.read_only,
            "time_travel_slot": self.drive.time_travel_slot,
            "snapshots": self.drive.list_snapshots()[:8],
            "pq_enabled": self.drive.pq_signer is not None,
            "pq_verified": self.drive.latest_pq_verified,
            "pq_verify_ms": round(self.drive.latest_pq_verify_ms, 3),
            "pq_algorithm": "Falcon-512 · solana-pq-wire",
            "sol_usd_price": round(sol_usd, 4),
            "price_source": price_src,
            "price_fetched_at": int(price_ts),
            "last_estimate": self.drive.last_estimate,
            "pubkey": self.drive.transport.keypair.pubkey_b58,
            "balance_sol": self._cached_balance_sol,
            "session_spent_sol": self.drive.session_spent_lamports / LAMPORTS_PER_SOL,
            "session_tx_count": self.drive.session_tx_count,
            "local_cache_bytes": self.drive.local_cache_bytes(),
            "last_write_bps": self.drive.last_write_bps,
            "last_read_bps": self.drive.last_read_bps,
            "total_bytes": total_bytes,
            "total_sectors": total_sectors,
            "files": files_list,
            "tun": self.drive.transport.tun.status_dict(),
            "network": getattr(self.drive.transport, "network", None) or __import__("os").environ.get("MANTIS_NETWORK", "devnet"),
            "upload_limit_bytes": UPLOAD_LIMIT_BYTES,
            "latest_pq_sig_tx": next((sn.get("pq_sig_tx") for sn in self.drive.list_snapshots() if sn.get("pq_sig_tx")), None),
            "latest_manifest_sig": next((sn.get("manifest_sig") for sn in self.drive.list_snapshots()), None),
        }

    def start(self) -> str:
        panel_ref = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _send_json(self, obj: dict[str, Any], code: int = 200) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                parsed = urlparse(self.path)
                if parsed.path in ("/", "/index.html"):
                    raw = PANEL_HTML_PATH.read_bytes()
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                elif parsed.path == "/assets/mantis-bg-amber.png":
                    raw = BG_PNG_PATH.read_bytes()
                    self.send_response(200)
                    self.send_header("Content-Type", "image/png")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                elif parsed.path in ("/assets/mantis-mascot.png", "/favicon.ico", "/favicon.png"):
                    raw = MASCOT_PNG_PATH.read_bytes()
                    self.send_response(200)
                    self.send_header("Content-Type", "image/png")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                elif parsed.path == "/api/status":
                    self._send_json(panel_ref.build_status())
                elif parsed.path == "/api/files":
                    st = panel_ref.build_status()
                    self._send_json({"ok": True, "read_only": st["read_only"], "time_travel_slot": st["time_travel_slot"], "files": st["files"]})
                elif parsed.path == "/api/snapshots":
                    self._send_json({"ok": True, "time_travel_slot": panel_ref.drive.time_travel_slot, "snapshots": panel_ref.drive.list_snapshots()})
                elif parsed.path == "/api/download":
                    qs = parse_qs(parsed.query)
                    fname = (qs.get("name") or qs.get("path") or qs.get("file") or [""])[0].strip()
                    slot_raw = (qs.get("slot") or [None])[0]
                    if not fname:
                        self._send_json({"ok": False, "error": "Не указано имя файла"}, code=400)
                        return
                    slot_int: Optional[int] = None
                    if slot_raw is not None and str(slot_raw).strip() != "":
                        try:
                            slot_int = int(slot_raw)
                        except ValueError:
                            self._send_json({"ok": False, "error": "Некорректный слот"}, code=400)
                            return
                    if panel_ref.drive.crypto.wiped:
                        self._send_json({"ok": False, "error": "Ключ стёрт с этого ПК — расшифровка недоступна"}, code=403)
                        return
                    try:
                        data, _metrics = panel_ref.drive.read_file_at_slot(fname, slot=slot_int)
                    except FileNotFoundError:
                        self._send_json({"ok": False, "error": f"Файл не найден: {fname}"}, code=404)
                        return
                    except PermissionError as exc:
                        self._send_json({"ok": False, "error": str(exc)}, code=403)
                        return
                    except Exception as exc:
                        self._send_json({"ok": False, "error": f"Ошибка расшифровки: {exc}"}, code=500)
                        return
                    ctype = mimetypes.guess_type(fname)[0] or "application/octet-stream"
                    self.send_response(200)
                    self.send_header("Content-Type", ctype)
                    self.send_header("Content-Disposition", _content_disposition(fname))
                    self.send_header("Content-Length", str(len(data)))
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    self.wfile.write(data)
                elif parsed.path == "/api/tunnel":
                    self._send_json({"ok": True, "tun": panel_ref.drive.transport.tun.status_dict()})
                else:
                    self.send_error(404)

            def do_POST(self) -> None:
                parsed = urlparse(self.path)
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length > 0 else b"{}"
                try:
                    data = json.loads(body.decode("utf-8")) if body else {}
                except Exception:
                    self._send_json({"ok": False, "error": "Некорректный JSON в запросе"}, code=400)
                    return

                if parsed.path == "/api/mode":
                    mode = panel_ref.drive.transport.tun.set_fee_mode(data.get("mode", "cheap"))
                    self._send_json({"ok": True, "mode": mode})
                elif parsed.path in ("/api/timetravel", "/api/time-travel"):
                    slot = data.get("slot")
                    snap = panel_ref.drive.set_time_travel(int(slot) if slot is not None else None)
                    self._send_json({"ok": True, "snapshot": snap, "read_only": panel_ref.drive.read_only})
                elif parsed.path == "/api/estimate":
                    fname = str(data.get("filename", "file.bin"))
                    if "content_b64" in data:
                        raw = base64.b64decode(data["content_b64"])
                        est = panel_ref.drive.estimate_upload(fname, raw)
                    else:
                        est = panel_ref.drive.estimate_upload(fname, int(data.get("size_bytes", 0)))
                    self._send_json({"ok": True, "estimate": est})
                elif parsed.path == "/api/upload":
                    fname = str(data.get("filename", "file.bin"))
                    confirm_heavy = bool(data.get("confirm_heavy", False))
                    override_limit = bool(data.get("override_limit", False))
                    if "content_b64" in data:
                        payload: bytes | int = base64.b64decode(data["content_b64"])
                    else:
                        payload = int(data.get("size_bytes", 0))
                    res = panel_ref.drive.upload_with_guard(
                        fname, payload, confirm_heavy=confirm_heavy, override_limit=override_limit
                    )
                    if res.get("ok"):
                        panel_ref.refresh_balance()
                    code = 200 if res.get("ok") else (413 if res.get("status") == "blocked" else 409)
                    self._send_json(res, code=code)
                elif parsed.path == "/api/delete":
                    fname = str(data.get("filename") or data.get("name") or "").strip()
                    if not fname:
                        self._send_json({"ok": False, "error": "Не указано имя файла"}, code=400)
                        return
                    if panel_ref.drive.crypto.wiped:
                        self._send_json({"ok": False, "error": "Ключ стёрт с этого ПК"}, code=403)
                        return
                    if panel_ref.drive.read_only:
                        self._send_json({"ok": False, "error": "Нельзя удалить файл в режиме просмотра прошлого — вернитесь в «Сейчас»"}, code=409)
                        return
                    try:
                        metrics = panel_ref.drive.delete_file(fname)
                        panel_ref.refresh_balance()
                    except FileNotFoundError:
                        self._send_json({"ok": False, "error": f"Файл не найден: {fname}"}, code=404)
                        return
                    except PermissionError as exc:
                        self._send_json({"ok": False, "error": str(exc)}, code=409)
                        return
                    except Exception as exc:
                        self._send_json({"ok": False, "error": f"Ошибка удаления: {exc}"}, code=500)
                        return
                    st = panel_ref.build_status()
                    self._send_json({
                        "ok": True,
                        "deleted": fname,
                        "tx_sig": metrics.tx_signatures[0] if metrics.tx_signatures else None,
                        "fee_sol": metrics.fee_sol,
                        "files": st["files"],
                        "status": st,
                    })
                elif parsed.path == "/api/refresh":
                    import time as _t
                    try:
                        lam = panel_ref.drive.transport.get_balance()
                        panel_ref._cached_balance_sol = lam / LAMPORTS_PER_SOL
                    except Exception as exc:
                        self._send_json({"ok": False, "error": f"Сеть Solana не ответила: {exc}"}, code=502)
                        return
                    sync_err = None
                    if not panel_ref.drive.crypto.wiped:
                        try:
                            panel_ref.drive.sync_from_chain()
                        except Exception as exc:
                            sync_err = str(exc)
                    st = panel_ref.build_status()
                    self._send_json({
                        "ok": True,
                        "synced_at": int(_t.time()),
                        "balance_sol": st["balance_sol"],
                        "sol_usd": st["sol_usd_price"],
                        "files": st["files"],
                        "snapshots": panel_ref.drive.list_snapshots(),
                        "tun": st["tun"],
                        "sync_error": sync_err,
                        "status": st,
                    })
                elif parsed.path == "/api/probe":
                    nodes = panel_ref.drive.transport.tun.probe_all(select_best=True)
                    self._send_json({"ok": True, "nodes": nodes})
                elif parsed.path == "/api/wipe":
                    res = panel_ref.drive.wipe_zero_trace(mountpoint=panel_ref.mountpoint)
                    self._send_json({"ok": True, "wipe": res})
                else:
                    self.send_error(404)

        self._server = ThreadingHTTPServer((self.host, self.port), Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return f"http://{self.host}:{self.port}"

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
