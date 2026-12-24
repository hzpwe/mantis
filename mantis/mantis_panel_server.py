"""MANTIS-DISK Local Control Panel Server (Variant 2 desktop UI: tabs, Time-Travel ruler, Drive Guard)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import mimetypes
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from socketserver import TCPServer
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import parse_qs, quote, urlparse

from blind_index import normalize_tags
from burner_wallet import PendingBurnerStore
from qr_svg import qr_to_svg
from solana_transport import SolanaDevnetTransport
from mantis_drive import MantisDrive, cleanup_legacy_disk_caches
from pricing import fetch_sol_usd_price
from privacy import DEFAULT_PRIVACY_SETTINGS, PrivacyState, sanitize_privacy_settings, set_active_privacy
from stealthkem import (
    DEFAULT_AD,
    MAX_ATTACH_BYTES,
    StealthKemError,
    build_payment,
    decode_copy_address,
    derive_viewing_key,
    encode_copy_address,
    encode_payload,
    fingerprint,
    helper_status,
    linkability_percent,
    mint_address,
    open_envelope,
    pack_skem_bundle,
    pq_helper_available,
    seal_envelope,
    short_ghost_id,
    trial_scan,
    unseal_envelope,
)
from zip321 import Zip321Error, parse_zip321_uri
from solana_transport import LAMPORTS_PER_SOL, Keypair, SolanaDevnetTransport, b58decode
from mantis_tun import MantisTun
from shamir_recovery import parse_shard, recover_vault_from_shards, split_vault_recovery
from vault_auth import (
    decrypt_vault_bundle,
    decrypt_vault_full,
    derive_drive_master_key,
    derive_falcon_seed32,
    keypair_from_seed32,
    default_data_dir,
    find_legacy_keypair,
    generate_mnemonic_12,
    mnemonic_to_keypair,
    read_vault_metadata,
    remove_duress_vault,
    save_encrypted_vault,
    setup_duress_vault,
    validate_mnemonic_12,
    vault_file_path,
)

PROTO_DIR = Path(__file__).resolve().parent
_MEIPASS = Path(getattr(sys, "_MEIPASS", "")) if getattr(sys, "_MEIPASS", None) else None


def _pick_resource(*rel_paths: str) -> Path:
    roots = ([_MEIPASS] if _MEIPASS is not None else []) + [PROTO_DIR, PROTO_DIR.parent]
    cands = [root / rel for root in roots for rel in rel_paths]
    return next((c for c in cands if c.is_file()), cands[0])


PANEL_HTML_PATH = _pick_resource("panel.html", "mantis/panel.html")
MASCOT_PNG_PATH = _pick_resource("assets/mantis-mascot.png", "mantis-mascot.png")
BG_PNG_PATH = _pick_resource("assets/mantis-bg-amber.png", "mantis-bg-amber.png")
JSQR_JS_PATH = _pick_resource("assets/jsQR.min.js", "jsQR.min.js")
FONTS_DIR = _pick_resource("assets/fonts/outfit-400.woff2").parent
UPLOAD_LIMIT_BYTES = 25 * 1024 * 1024
HYBRID_UPLOAD_LIMIT_BYTES = 1024 * 1024 * 1024
RAM_PREVIEW_MAX_BYTES = 25 * 1024 * 1024
_DANGEROUS_PREVIEW_MIMES = {
    "text/html",
    "application/xhtml+xml",
    "image/svg+xml",
    "application/javascript",
    "text/javascript",
    "application/x-javascript",
    "text/xml",
    "application/xml",
}
_TEXT_PREVIEW_EXTS = {
    ".txt", ".md", ".markdown", ".json", ".csv", ".tsv", ".log",
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".rs",
    ".go", ".c", ".h", ".cpp", ".hpp", ".java", ".toml", ".yaml",
    ".yml", ".ini", ".cfg", ".conf", ".sh", ".bat", ".ps1", ".css",
    ".sql", ".env", ".gitignore", ".xml", ".svg", ".html", ".htm",
}


def _safe_preview_mime(filename: str) -> tuple[str, str]:
    """Return (safe_content_type, original_mime) neutralizing HTML/JS/SVG to text/plain to prevent XSS."""
    ext = Path(filename).suffix.lower()
    raw_mime = mimetypes.guess_type(filename)[0] or "application/octet-stream"
    if raw_mime.lower() in _DANGEROUS_PREVIEW_MIMES or ext in _TEXT_PREVIEW_EXTS:
        return "text/plain; charset=utf-8", raw_mime
    return raw_mime, raw_mime


def _content_disposition(filename: str) -> str:
    base = os.path.basename(filename.replace("\\", "/")) or "file.bin"
    base = base.replace("\r", "").replace("\n", "")
    ascii_safe = re.sub(r'[^A-Za-z0-9._ -]', "_", base).strip(" .") or "file.bin"
    ascii_safe = ascii_safe.replace('"', "_")
    utf8_quoted = quote(base, safe="")
    return f'attachment; filename="{ascii_safe}"; filename*=UTF-8\'\'{utf8_quoted}'


def _get_downloads_dir() -> Path:
    """Real user Downloads folder (Windows Known Folder API, else ~/Downloads)."""
    d: Optional[Path] = None
    override = os.environ.get("MANTIS_DOWNLOADS_DIR")
    if override:
        d = Path(override)
    elif sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes
            import uuid

            class GUID(ctypes.Structure):
                _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD), ("Data4", ctypes.c_ubyte * 8)]

            u = uuid.UUID("{374DE290-123F-4565-9164-39C4925E467B}")
            guid = GUID(u.fields[0], u.fields[1], u.fields[2], (ctypes.c_ubyte * 8).from_buffer_copy(u.bytes[8:]))
            out = ctypes.c_wchar_p()
            if ctypes.windll.shell32.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(out)) == 0:
                d = Path(out.value)
                ctypes.windll.ole32.CoTaskMemFree(out)
        except Exception:
            d = None
    if d is None:
        d = Path.home() / "Downloads"
    if not override:
        d = d / "MANTIS"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _unique_download_path(downloads_dir: Path, filename: str) -> Path:
    base = os.path.basename(str(filename).replace("\\", "/"))
    clean = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", base).rstrip(" .")
    if not clean:
        clean = "mantis-file.bin"
    dest = downloads_dir / clean
    if not dest.exists():
        return dest
    stem, ext = os.path.splitext(clean)
    i = 1
    while True:
        cand = downloads_dir / f"{stem} ({i}){ext}"
        if not cand.exists():
            return cand
        i += 1


DEFAULT_SETTINGS: dict[str, Any] = {"network": "devnet", "tour_seen": False, "custom_rpc_devnet": "", "custom_rpc_mainnet": "", "storage_mode": "auto", "hybrid_threshold_kb": 4, "privacy": dict(DEFAULT_PRIVACY_SETTINGS)}


def rpc_url_network(url: str) -> Optional[str]:
    """Return the network a Custom RPC URL clearly belongs to (by hostname), or None."""
    try:
        from urllib.parse import urlparse
        host = (urlparse(str(url or "").strip()).hostname or "").lower()
    except Exception:
        host = ""
    if not host:
        host = str(url or "").lower()
    has_dev = "devnet" in host
    has_main = "mainnet" in host
    if has_dev and not has_main:
        return "devnet"
    if has_main and not has_dev:
        return "mainnet"
    return None


def rpc_mismatch_error(url: str, network: str) -> str:
    other = rpc_url_network(url) or "another network"
    hint = "mainnet.helius-rpc.com" if network == "mainnet" else "devnet.helius-rpc.com"
    return (f"This RPC URL points to {other.capitalize()}, but the active network is {network.capitalize()}. "
            f"Use a {network.capitalize()} endpoint instead (e.g. https://{hint}/?api-key=...).")


def custom_rpc_for_network(settings: dict[str, Any], network: str) -> Optional[str]:
    """Custom RPC for the given network; never returns a URL that belongs to the other network."""
    net = "mainnet" if network == "mainnet" else "devnet"
    url = str(settings.get(f"custom_rpc_{net}") or "").strip()
    if not url or rpc_url_network(url) not in (None, net):
        return None
    return url


def settings_file_path(data_dir: Optional[Path] = None) -> Path:
    base = Path(data_dir) if data_dir is not None else default_data_dir()
    return base / "settings.json"


def load_settings(data_dir: Optional[Path] = None) -> dict[str, Any]:
    out = dict(DEFAULT_SETTINGS)
    fp = settings_file_path(data_dir)
    if fp.is_file():
        try:
            raw = json.loads(fp.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                if raw.get("network") in ("devnet", "mainnet"):
                    out["network"] = raw["network"]
                if isinstance(raw.get("tour_seen"), bool):
                    out["tour_seen"] = raw["tour_seen"]
                for _net in ("devnet", "mainnet"):
                    _v = raw.get(f"custom_rpc_{_net}")
                    if isinstance(_v, str) and _v.strip() and rpc_url_network(_v) in (None, _net):
                        out[f"custom_rpc_{_net}"] = _v.strip()
                legacy = raw.get("custom_rpc")
                if isinstance(legacy, str) and legacy.strip() and not out["custom_rpc_devnet"] and not out["custom_rpc_mainnet"]:
                    target = rpc_url_network(legacy) or out["network"]
                    out[f"custom_rpc_{target}"] = legacy.strip()
                if isinstance(raw.get("privacy"), dict):
                    out["privacy"] = sanitize_privacy_settings(raw["privacy"])
        except Exception:
            pass
    return out


def save_settings(data_dir: Optional[Path], updates: dict[str, Any]) -> dict[str, Any]:
    cur = load_settings(data_dir)
    if "network" in updates and updates["network"] in ("devnet", "mainnet"):
        cur["network"] = updates["network"]
    if "tour_seen" in updates:
        cur["tour_seen"] = bool(updates["tour_seen"])
    for _net in ("devnet", "mainnet"):
        _k = f"custom_rpc_{_net}"
        if _k in updates:
            _v = str(updates[_k] or "").strip()
            if _v and rpc_url_network(_v) not in (None, _net):
                raise ValueError(rpc_mismatch_error(_v, _net))
            cur[_k] = _v
    if "privacy" in updates and isinstance(updates["privacy"], dict):
        merged_priv = dict(cur.get("privacy") or DEFAULT_PRIVACY_SETTINGS)
        merged_priv.update(updates["privacy"])
        cur["privacy"] = sanitize_privacy_settings(merged_priv)
    fp = settings_file_path(data_dir)
    fp.parent.mkdir(parents=True, exist_ok=True)
    tmp = fp.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(cur, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(fp)
    return cur



def format_friendly_rpc_error(exc: Exception | str, network: str = "devnet") -> tuple[str, bool]:
    """Translate raw Solana RPC/network errors into concise 1-line English messages. Returns (message, is_insufficient_sol)."""
    raw = str(exc or "").strip()
    low = raw.lower()
    if any(
        tok in low
        for tok in (
            "invalidaccountforfee",
            "may not be used to pay transaction fees",
            "insufficientfunds",
            "insufficient lamports",
            "attempt to debit an account",
            '"custom":1',
            "0x1",
        )
    ):
        if network == "mainnet":
            return (
                "Insufficient SOL balance for transaction fees. Fund your wallet address or enable One-Time Upload Wallets.",
                True,
            )
        return (
            "Wallet has 0 SOL for transaction fees. Click 'Get Free SOL' or enable One-Time Upload Wallets.",
            True,
        )
    if any(tok in low for tok in ("429", "too many requests", "rate limit", "rate-limit")):
        return (
            "Solana RPC is rate-limited right now. Wait a few seconds and retry (or configure a custom RPC in Settings).",
            False,
        )
    if any(tok in low for tok in ("tor ", "socks", "proxyerror", "torproxyunavailable")):
        return (raw.splitlines()[0][:200], False)
    # Strip raw dict dumps if present
    if "{" in raw and ("'code':" in raw or '"code":' in raw):
        head = raw.split("{", 1)[0].strip(" :")
        return (f"{head or 'Transaction failed'}: RPC rejected the transaction. Check your balance and network, then retry.", False)
    first_line = raw.splitlines()[0] if raw else "Operation failed"
    return (first_line[:220], False)


class _LocalHTTPServer(ThreadingHTTPServer):
    """Local panel server that never looks up its own host name.

    The standard server_bind() calls socket.getfqdn(). On macOS that lookup goes out over mDNS: it delays the
    start by many seconds and makes the system ask to "find devices on local networks", which MANTIS never does.
    """

    def server_bind(self) -> None:
        TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


class MantisPanelServer:
    def __init__(
        self,
        drive: Optional[MantisDrive] = None,
        host: str = "127.0.0.1",
        port: int = 8765,
        mountpoint: Optional[str | Path] = None,
        data_dir: Optional[str | Path] = None,
        network: Optional[str] = None,
        drive_factory: Optional[Callable[[Keypair, str, str], MantisDrive]] = None,
        api_token: Optional[str] = None,
    ):
        self.drive: Optional[MantisDrive] = drive
        self._is_duress_session: bool = False
        self._duress_configured: bool = False
        self.api_token: str = (api_token or os.environ.get("MANTIS_API_TOKEN") or "").strip() or secrets.token_urlsafe(32)
        self.host = host
        self.port = port
        self.mountpoint = mountpoint
        self.data_dir = Path(data_dir) if data_dir is not None else default_data_dir()
        cleanup_legacy_disk_caches(self.data_dir)
        self.vault_path = vault_file_path(self.data_dir)
        self._settings = load_settings(self.data_dir)
        self.privacy = PrivacyState(self._settings.get("privacy"))
        set_active_privacy(self.privacy)
        self.pending_burners = PendingBurnerStore()
        self.network = network if network in ("devnet", "mainnet") else self._settings["network"]
        self._drive_factory = drive_factory or self._default_drive_factory
        self._auth_lock = threading.Lock()
        self._cached_balance_sol: float = 0.0
        self._prog_lock = threading.Lock()
        self._sync_lock = threading.Lock()
        self._syncing: bool = False
        self._sync_gen: int = 0
        self.upload_progress: dict[str, Any] = self._idle_progress()
        self._server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._stealth_dk: Optional[bytearray] = None
        self._stealth_generation: int = 0
        self._stealth_addrs: list[dict[str, Any]] = []
        self._stealth_inbox: list[dict[str, Any]] = []
        self._stealth_master: Optional[bytes] = None
        self._last_saved_skem_path: Optional[Path] = None
        self._downloads_dir: Optional[Path] = None

    @staticmethod
    def _idle_progress() -> dict[str, Any]:
        return {"active": False, "stage": "idle", "filename": "", "bytes_total": 0, "sectors_done": 0,
                "sectors_total": 0, "pct": 0, "speed_kbps": 0.0, "eta_sec": 0.0, "started_at": 0.0, "error": None}

    def progress_snapshot(self) -> dict[str, Any]:
        with self._prog_lock:
            return dict(self.upload_progress)

    def _progress_update(self, stage: str, done: int, total: int) -> None:
        import time as _t
        with self._prog_lock:
            p = self.upload_progress
            p["stage"] = stage
            if total:
                p["sectors_total"] = int(total)
                p["sectors_done"] = int(min(done, total))
            st, dn = p["sectors_total"], p["sectors_done"]
            frac = (dn / st) if st else 0.0
            weight = {"encrypting": 0.02, "sending": 0.05 + 0.85 * frac, "confirming": 0.05 + 0.85 * frac, "signing": 0.92}.get(stage, frac)
            if stage == "confirming" and st and dn >= st:
                weight = 0.96
            p["pct"] = max(p["pct"], int(round(weight * 100)))
            el = max(0.001, _t.time() - p["started_at"])
            bytes_done = p["bytes_total"] * frac
            p["speed_kbps"] = round(bytes_done / 1024.0 / el, 1)
            rate = dn / el if dn else 0.0
            p["eta_sec"] = round((st - dn) / rate, 1) if rate > 0 and st > dn else 0.0

    @staticmethod
    def _derive_or_decode_pq_blob(kp: Keypair, existing_blob_b64: str = "") -> tuple[Optional[bytes], str]:
        if existing_blob_b64:
            try:
                blob = base64.b64decode(existing_blob_b64)
                if len(blob) >= 4:
                    return blob, existing_blob_b64
            except Exception:
                pass
        try:
            from pq_signer import PqSigner
            blob, _info = PqSigner.keygen_from_seed(derive_falcon_seed32(kp.seed))
            return blob, base64.b64encode(blob).decode("ascii")
        except Exception:
            return None, ""

    def _migrate_legacy_pq_keyfile(self) -> Optional[bytes]:
        """If a legacy plaintext pq-falcon512.key exists on disk, read it and securely remove the plaintext file."""
        legacy_pq = self.data_dir / "pq-falcon512.key"
        if not legacy_pq.is_file():
            return None
        try:
            blob = legacy_pq.read_bytes()
            if len(blob) >= 4:
                try:
                    legacy_pq.write_bytes(bytes(len(blob)))
                except OSError:
                    pass
                try:
                    legacy_pq.unlink()
                except OSError:
                    pass
                return blob
        except Exception:
            pass
        return None

    def _default_drive_factory(
        self,
        kp: Keypair,
        master_key: str,
        network: str,
        pq_key_blob: Optional[bytes] = None,
    ) -> MantisDrive:
        os.environ["MANTIS_NETWORK"] = network
        pq = None
        try:
            from pq_signer import PqSigner
            if pq_key_blob is not None:
                pq = PqSigner(key_blob=pq_key_blob)
            else:
                pq, _blob = PqSigner.from_seed(derive_falcon_seed32(kp.seed))
        except Exception:
            pq = None
        tun = MantisTun(fee_mode="cheap", timeout=15.0, network=network, custom_rpc_url=custom_rpc_for_network(self._settings, network))
        transport = SolanaDevnetTransport(kp, tun=tun)
        drive = MantisDrive(transport, master_key, pq_signer=pq, cache_dir=self.data_dir, network=network)
        try:
            drive.load_tx_cache()
        except Exception:
            pass
        return drive

    def auth_state_dict(self) -> dict[str, Any]:
        if self.drive is not None and not self.drive.crypto.wiped:
            return {
                "ok": True,
                "state": "unlocked",
                "pubkey": self.drive.transport.keypair.pubkey_b58,
                "network": self.network,
                "duress_configured": (False if self._is_duress_session else bool(self._duress_configured)),
                "has_legacy_keypair": False,
            }
        meta = read_vault_metadata(self.vault_path)
        if meta is not None:
            return {
                "ok": True,
                "state": "locked",
                "pubkey": meta.get("pubkey", ""),
                "network": meta.get("network", self.network),
                "has_legacy_keypair": False,
            }
        legacy = find_legacy_keypair(self.network, self.data_dir)
        return {
            "ok": True,
            "state": "setup",
            "pubkey": "",
            "network": self.network,
            "has_legacy_keypair": legacy is not None,
        }

    def _start_bg_sync(self, drv: MantisDrive) -> None:
        self._sync_gen += 1
        my_gen = self._sync_gen
        self._syncing = True

        def _run() -> None:
            with self._sync_lock:
                try:
                    if self._sync_gen != my_gen or self.drive is not drv or drv.crypto.wiped:
                        return
                    try:
                        drv.transport.tun.probe_all(select_best=True)
                    except Exception:
                        pass
                    if self._sync_gen != my_gen or self.drive is not drv or drv.crypto.wiped:
                        return
                    try:
                        self._cached_balance_sol = drv.transport.get_balance() / LAMPORTS_PER_SOL
                    except Exception:
                        pass
                    if self._sync_gen != my_gen or self.drive is not drv or drv.crypto.wiped:
                        return
                    try:
                        drv.sync_from_chain()
                    except Exception:
                        pass
                finally:
                    if self._sync_gen == my_gen:
                        self._syncing = False
        threading.Thread(target=_run, daemon=True).start()

    def _activate_drive(self, kp: Keypair, master_key: str, pq_key_blob: Optional[bytes] = None) -> None:
        if self._drive_factory == self._default_drive_factory:
            drv = self._default_drive_factory(kp, master_key, self.network, pq_key_blob=pq_key_blob)
        else:
            drv = self._drive_factory(kp, master_key, self.network)
        self.drive = drv
        self._bind_stealth_key(master_key)
        self._start_bg_sync(drv)

    # StealthKEM ROTATE generation: only the integer counter is stored on disk (never a key),
    # kept per vault so the primary vault and a duress decoy vault do not share it.
    _STEALTH_GENERATION_MAX = 64

    def _stealth_generation_file(self) -> Path:
        return self.data_dir / "stealth-generation.json"

    def _stealth_scope_id(self) -> str:
        pub = ""
        try:
            if self.drive is not None:
                pub = str(self.drive.transport.keypair.pubkey_b58 or "")
        except Exception:
            pub = ""
        slot = "decoy" if self._is_duress_session else "primary"
        return hashlib.sha256(b"mantis-stealth-generation-scope-v1\0" + slot.encode() + b"\0" + pub.encode()).hexdigest()[:24]

    def _load_stealth_generation(self) -> int:
        try:
            doc = json.loads(self._stealth_generation_file().read_text("utf-8"))
            val = int((doc.get("scopes") or {}).get(self._stealth_scope_id(), 0))
        except Exception:
            return 0
        return max(0, min(val, self._STEALTH_GENERATION_MAX))

    def _save_stealth_generation(self) -> None:
        fp = self._stealth_generation_file()
        doc: dict[str, Any] = {"scopes": {}}
        try:
            loaded = json.loads(fp.read_text("utf-8"))
            if isinstance(loaded, dict) and isinstance(loaded.get("scopes"), dict):
                doc = loaded
        except Exception:
            pass
        doc["scopes"][self._stealth_scope_id()] = int(self._stealth_generation)
        try:
            fp.parent.mkdir(parents=True, exist_ok=True)
            tmp = fp.with_suffix(".tmp")
            tmp.write_text(json.dumps(doc, separators=(",", ":")), encoding="utf-8")
            tmp.replace(fp)
        except OSError:
            pass

    def _stealth_generation_keys(self) -> list[bytes]:
        """Viewing keys for the current generation and every earlier one (bounded), current first."""
        if self._stealth_master is None:
            return [bytes(self._stealth_dk)] if self._stealth_dk is not None else []
        current = max(0, min(int(self._stealth_generation), self._STEALTH_GENERATION_MAX))
        return [derive_viewing_key(self._stealth_master, g) for g in range(current, -1, -1)]

    def _unseal_any_generation(self, raw: bytes) -> dict[str, Any]:
        """Open an envelope sealed to an address from the current or any earlier ROTATE generation."""
        last_err: Optional[Exception] = None
        for dk in self._stealth_generation_keys():
            try:
                return unseal_envelope(dk, raw)
            except StealthKemError as exc:
                last_err = exc
        if last_err is not None:
            raise last_err
        raise StealthKemError("Viewing key is not loaded")

    def _bind_stealth_key(self, master_key: str) -> None:
        raw = master_key.encode("utf-8") if isinstance(master_key, str) else bytes(master_key)
        self._stealth_master = raw
        self._stealth_generation = self._load_stealth_generation()
        dk = derive_viewing_key(raw, self._stealth_generation)
        self._stealth_dk = bytearray(dk)
        self._stealth_addrs = []
        self._stealth_inbox = []
        self._last_saved_skem_path = None

    def _wipe_stealth(self) -> None:
        if self._stealth_dk is not None:
            for i in range(len(self._stealth_dk)):
                self._stealth_dk[i] = 0
        self._stealth_dk = None
        self._stealth_master = None
        self._stealth_addrs = []
        self._stealth_inbox = []
        self._stealth_generation = 0
        self._last_saved_skem_path = None

    @staticmethod
    def _sanitize_skem_filename(name: str) -> str:
        base = re.split(r"[/\\]", str(name or ""))[-1].strip()
        base = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", base).strip(" ._")
        if not base:
            return "mantis-envelope.skem"
        if not base.lower().endswith(".skem"):
            base = base + ".skem"
        if base.lower() == ".skem":
            return "mantis-envelope.skem"
        return base

    def _save_skem_to_downloads(self, download_name: str, skem_json: str) -> Path:
        dl_dir = self._downloads_dir if self._downloads_dir is not None else (Path.home() / "Downloads")
        dl_dir.mkdir(parents=True, exist_ok=True)
        safe_name = self._sanitize_skem_filename(download_name)
        stem = safe_name[:-5]
        target = dl_dir / f"{stem}.skem"
        idx = 1
        while target.exists() and idx < 10000:
            target = dl_dir / f"{stem}-{idx}.skem"
            idx += 1
        target.write_text(skem_json, encoding="utf-8")
        self._last_saved_skem_path = target.resolve()
        return self._last_saved_skem_path

    def stealth_public_status(self) -> dict[str, Any]:
        ready = pq_helper_available()
        fp = fingerprint(bytes(self._stealth_dk)) if self._stealth_dk else ""
        addrs = [bytes.fromhex(a["addr_hex"]) for a in self._stealth_addrs]
        return {
            "ok": True,
            "pq_helper": helper_status(),
            "pq_helper_ready": ready,
            "viewing_key_ready": self._stealth_dk is not None,
            "viewing_key_fingerprint": fp[:8],
            "viewing_key_hint": ("skvk1 •••• •••• •••• •••• " + fp[-4:]) if fp else "",
            "generation": self._stealth_generation,
            "addresses": [
                {
                    "id": a["id"],
                    "copy_address": a.get("copy_address") or encode_copy_address(bytes.fromhex(a["addr_hex"])),
                    "addr_bytes": 1584,
                    "minted_at": a["minted_at"],
                    "d_hex": a["d_hex"],
                }
                for a in self._stealth_addrs
            ],
            "linkability_pct": linkability_percent(addrs),
            "inbox_count": len(self._stealth_inbox),
        }

    def handle_stealth(self, path: str, data: dict[str, Any]) -> dict[str, Any]:
        if self._stealth_dk is None:
            raise StealthKemError("Viewing key is not loaded")
        dk = bytes(self._stealth_dk)
        if path == "/api/stealth/rotate":
            if self._stealth_master is None:
                raise StealthKemError("Vault master key is not loaded")
            if self._stealth_generation >= self._STEALTH_GENERATION_MAX:
                raise StealthKemError("ROTATE limit reached for this vault")
            self._stealth_generation += 1
            self._save_stealth_generation()
            fresh = derive_viewing_key(self._stealth_master, self._stealth_generation)
            for i in range(len(self._stealth_dk)):
                self._stealth_dk[i] = 0
            self._stealth_dk = bytearray(fresh)
            self._stealth_addrs = []
            self._stealth_inbox = []
            return self.stealth_public_status()
        if path == "/api/stealth/mint":
            info = mint_address(dk)
            item = {
                "id": short_ghost_id(info["addr_hex"]),
                "copy_address": info["copy_address"],
                "addr_hex": info["addr_hex"],
                "d_hex": info["d_hex"],
                "minted_at": time.time(),
            }
            self._stealth_addrs.insert(0, item)
            self._stealth_addrs = self._stealth_addrs[:12]
            out = self.stealth_public_status()
            out["minted"] = {
                "id": item["id"],
                "copy_address": item["copy_address"],
                "addr_bytes": 1584,
                "addr_ms": info.get("addr_ms"),
            }
            return out
        if path == "/api/stealth/zip321":
            pay = build_payment(
                str(data.get("address") or ""),
                amount=(str(data.get("amount")).strip() or None) if data.get("amount") not in (None, "") else None,
                memo=(str(data.get("memo")).strip() or None) if data.get("memo") else None,
            )
            return {"ok": True, **pay}
        if path == "/api/stealth/parse":
            return {"ok": True, "parsed": parse_zip321_uri(str(data.get("uri") or ""))}
        if path == "/api/stealth/seal":
            recipient_raw = str(data.get("recipient_address") or "").strip()
            sealed_for_recipient = False
            if recipient_raw:
                addr = decode_copy_address(recipient_raw)
                sealed_for_recipient = True
            else:
                if not self._stealth_addrs:
                    info = mint_address(dk)
                    self._stealth_addrs.insert(
                        0,
                        {
                            "id": short_ghost_id(info["addr_hex"]),
                            "copy_address": info["copy_address"],
                            "addr_hex": info["addr_hex"],
                            "d_hex": info["d_hex"],
                            "minted_at": time.time(),
                        },
                    )
                    self._stealth_addrs = self._stealth_addrs[:12]
                idx = int(data.get("address_index") or 0)
                if idx < 0 or idx >= len(self._stealth_addrs):
                    raise StealthKemError("Unknown minted address")
                addr = bytes.fromhex(self._stealth_addrs[idx]["addr_hex"])
            zcash_addr = str(data.get("address") or "").strip()
            amount = (str(data.get("amount")).strip() or None) if data.get("amount") not in (None, "") else None
            pay: dict[str, Any] = {"uri": "", "qr_svg": "", "parsed": {}}
            if zcash_addr:
                pay = build_payment(
                    zcash_addr,
                    amount=amount,
                    memo=(str(data.get("memo")).strip() or "skem-envelope"),
                )
            elif amount:
                raise StealthKemError("Enter a Zcash u1 or t1 address before requesting payment")
            file_bytes = b""
            filename = str(data.get("filename") or "").strip()
            file_b64 = str(data.get("file_b64") or "").strip()
            if file_b64:
                try:
                    file_bytes = base64.b64decode(file_b64, validate=True)
                except Exception as exc:
                    raise StealthKemError("Attachment is not valid base64") from exc
                if len(file_bytes) > MAX_ATTACH_BYTES:
                    raise StealthKemError("Attachment exceeds the 25 MB inline limit")
            attachment_label = str(data.get("attachment") or filename or "")
            payload = encode_payload(
                uri=str(pay.get("uri") or ""),
                amount=amount or "",
                address=zcash_addr,
                filename=filename,
                file_bytes=file_bytes or None,
                attachment_label=attachment_label,
            )
            sealed = seal_envelope(addr, payload)
            skem_json = pack_skem_bundle(sealed)
            download_name = (filename + ".skem") if filename else "mantis-envelope.skem"
            if not sealed_for_recipient:
                self._stealth_inbox.append(
                    {
                        "own": True,
                        "envelope_hex": sealed["envelope_hex"],
                        "ct_hex": sealed["ct_hex"],
                        "skem_json": skem_json,
                    }
                )
            saved_path_str = ""
            saved_filename = download_name
            if data.get("save_to_downloads"):
                saved_p = self._save_skem_to_downloads(download_name, skem_json)
                saved_path_str = str(saved_p)
                saved_filename = saved_p.name
            out_seal: dict[str, Any] = {
                "ok": True,
                "uri": pay.get("uri") or "",
                "qr_svg": pay.get("qr_svg") or "",
                "filename": filename,
                "file_bytes": len(file_bytes),
                "skem_json": skem_json,
                "download_name": download_name,
                "recipient_id": short_ghost_id(addr.hex()),
                "sealed_for_recipient": sealed_for_recipient,
                **sealed,
            }
            if saved_path_str:
                out_seal["saved_path"] = saved_path_str
                out_seal["saved_filename"] = saved_filename
            return out_seal
        if path == "/api/stealth/copy-file":
            p = self._last_saved_skem_path
            if p is None or not p.is_file():
                raise StealthKemError("No sealed .skem file in this session yet — seal a file first.")
            try:
                if sys.platform == "win32":
                    env = {**os.environ, "MANTIS_SKEM_PATH": str(p)}
                    res = subprocess.run(
                        ["powershell", "-NoProfile", "-Command", "Set-Clipboard -LiteralPath $env:MANTIS_SKEM_PATH"],
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=10,
                        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                    )
                    if res.returncode == 0:
                        return {"ok": True, "path": str(p), "filename": p.name}
                    return {"ok": False, "error": (res.stderr or res.stdout or "Clipboard copy failed").strip()}
                if sys.platform == "darwin":
                    env = {**os.environ, "MANTIS_SKEM_PATH": str(p)}
                    res = subprocess.run(
                        ["osascript", "-e", 'set the clipboard to (POSIX file (system attribute "MANTIS_SKEM_PATH"))'],
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    if res.returncode == 0:
                        return {"ok": True, "path": str(p), "filename": p.name}
                    return {"ok": False, "error": (res.stderr or "Clipboard copy failed").strip()}
                uri = p.as_uri() + "\n"
                if shutil.which("wl-copy"):
                    res = subprocess.run(
                        ["wl-copy", "--type", "text/uri-list"],
                        input=uri.encode("utf-8"),
                        capture_output=True,
                        timeout=5,
                    )
                    if res.returncode == 0:
                        return {"ok": True, "path": str(p), "filename": p.name}
                    return {"ok": False, "error": "wl-copy failed to place file on clipboard."}
                if shutil.which("xclip"):
                    res = subprocess.run(
                        ["xclip", "-selection", "clipboard", "-t", "text/uri-list"],
                        input=uri.encode("utf-8"),
                        capture_output=True,
                        timeout=5,
                    )
                    if res.returncode == 0:
                        return {"ok": True, "path": str(p), "filename": p.name}
                    return {"ok": False, "error": "xclip failed to place file on clipboard."}
                return {"ok": False, "error": "Clipboard file copy requires wl-copy or xclip on Linux — use Open in Folder instead."}
            except Exception as exc:
                return {"ok": False, "error": f"Clipboard copy failed: {exc}"}
        if path == "/api/stealth/reveal-file":
            p = self._last_saved_skem_path
            if p is None or not p.is_file():
                raise StealthKemError("No sealed .skem file in this session yet — seal a file first.")
            try:
                if sys.platform == "win32":
                    subprocess.Popen(["explorer", f"/select,{str(p)}"])
                    return {"ok": True, "path": str(p), "filename": p.name}
                if sys.platform == "darwin":
                    subprocess.Popen(["open", "-R", str(p)])
                    return {"ok": True, "path": str(p), "filename": p.name}
                if shutil.which("xdg-open"):
                    subprocess.Popen(["xdg-open", str(p.parent)])
                    return {"ok": True, "path": str(p), "filename": p.name}
                return {"ok": False, "error": "No desktop file manager (xdg-open) available in this environment."}
            except Exception as exc:
                return {"ok": False, "error": f"Could not open folder: {exc}"}
        if path == "/api/stealth/send-via-solana":
            if self.drive is None:
                raise StealthKemError("Unlock your MANTIS vault before sending via Solana.")
            recipient = str(data.get("recipient") or "").strip()
            if not recipient:
                raise StealthKemError("Enter a recipient Solana wallet address.")
            p = self._last_saved_skem_path
            if p is None or not p.is_file():
                raise StealthKemError("No sealed .skem file in this session yet — seal a file first.")
            skem_bytes = p.read_bytes()
            fname = p.name
            self.drive.write_file(fname, skem_bytes)
            note = "[ZCASH·SKEM] Post-quantum StealthKEM envelope"
            res = self.drive.share_file(fname, recipient, send_on_chain=True, note=note)
            try:
                self.refresh_balance()
            except Exception:
                pass
            return {
                "ok": True,
                "filename": fname,
                "recipient": recipient,
                "tx_sig": res.get("tx_sig"),
                "explorer_url": res.get("explorer_url"),
                "share_token": res.get("share_token"),
                "note": res.get("note") or note,
            }
        if path == "/api/stealth/unseal-share":
            if self.drive is None:
                raise StealthKemError("Unlock your MANTIS vault first.")
            token = str(data.get("token") or "").strip()
            if not token:
                raise StealthKemError("Share token is required.")
            grant, raw = self.drive.decrypt_share_token(token)
            opened = self._unseal_any_generation(raw)
            file_bytes = opened.get("file_bytes") or b""
            return {
                "ok": True,
                "verified": True,
                "filename": opened.get("filename") or "",
                "size": int(opened.get("size") or 0),
                "uri": opened.get("uri") or "",
                "amount": opened.get("amount") or "",
                "address": opened.get("address") or "",
                "attachment": opened.get("attachment") or "",
                "has_file": bool(opened.get("has_file")),
                "file_b64": base64.b64encode(file_bytes).decode("ascii") if file_bytes else "",
                "kem_bytes": opened.get("kem_bytes") or 1584,
                "envelope_bytes": opened.get("envelope_bytes") or 0,
                "sender": grant.sender_pubkey,
                "note": grant.note,
            }
        if path == "/api/stealth/unseal":
            raw = b""
            if data.get("skem_json"):
                raw = str(data.get("skem_json")).encode("utf-8")
            elif data.get("skem_b64"):
                try:
                    raw = base64.b64decode(str(data.get("skem_b64")), validate=True)
                except Exception as exc:
                    raise StealthKemError("The .skem file is not valid base64") from exc
            elif data.get("envelope_hex"):
                try:
                    raw = bytes.fromhex(str(data.get("envelope_hex")))
                except ValueError as exc:
                    raise StealthKemError("envelope_hex is not valid hex") from exc
            else:
                raise StealthKemError("Choose a .skem envelope to unseal")
            opened = self._unseal_any_generation(raw)
            file_bytes = opened.get("file_bytes") or b""
            return {
                "ok": True,
                "verified": True,
                "filename": opened.get("filename") or "",
                "size": int(opened.get("size") or 0),
                "uri": opened.get("uri") or "",
                "amount": opened.get("amount") or "",
                "address": opened.get("address") or "",
                "attachment": opened.get("attachment") or "",
                "has_file": bool(opened.get("has_file")),
                "file_b64": base64.b64encode(file_bytes).decode("ascii") if file_bytes else "",
                "kem_bytes": opened.get("kem_bytes") or 1584,
                "envelope_bytes": opened.get("envelope_bytes") or 0,
            }
        if path == "/api/stealth/scan":
            packets_in = data.get("packets")
            inbox: list[bytes] = []
            if isinstance(packets_in, list) and packets_in:
                for item in packets_in:
                    raw = bytes.fromhex(str(item))
                    inbox.append(raw)
            else:
                # Build a mixed inbox: own sealed ciphertexts plus random decoys.
                own = [bytes.fromhex(x["envelope_hex"]) for x in self._stealth_inbox if x.get("envelope_hex")]
                decoys = [os.urandom(1584) for _ in range(max(0, 8 - len(own)))]
                mixed = own + decoys
                inbox = mixed[:8] if mixed else [os.urandom(1584) for _ in range(8)]
            cts = []
            for blob in inbox:
                if blob.startswith(b"MSK1") and len(blob) >= 4 + 1584:
                    cts.append(blob[4 : 4 + 1584])
                elif len(blob) >= 1584:
                    cts.append(blob[:1584])
                else:
                    cts.append(blob.ljust(1584, b"\x00")[:1584])
            # Try the current ROTATE generation and every earlier one (bounded by the counter),
            # so packets sealed before and after ROTATE are both found.
            opened = []
            seen: set[int] = set()
            scan_ms = 0.0
            for gen_dk in self._stealth_generation_keys() or [dk]:
                scan = trial_scan(gen_dk, cts)
                scan_ms += float(scan.get("scan_ms") or 0.0)
                for match in scan.get("matches") or []:
                    i = int(match["index"])
                    if 0 <= i < len(inbox) and i not in seen:
                        plain = open_envelope(gen_dk, inbox[i])
                        seen.add(i)
                        opened.append(
                            {
                                "index": i,
                                "d_hex": match.get("d_hex"),
                                "payload": plain.decode("utf-8", errors="replace") if plain else "",
                            }
                        )
            opened.sort(key=lambda item: item["index"])
            return {
                "ok": True,
                "packets": len(cts),
                "matched": len(opened),
                "scan_ms": round(scan_ms, 3),
                "native_rust": True,
                "opened": opened,
            }
        raise ValueError("Unknown StealthKEM endpoint")

    def lock_vault(self) -> None:
        with self._auth_lock:
            self._sync_gen += 1
            self._syncing = False
            if self.drive is not None:
                try:
                    self.drive.wipe_local_cache()
                    self.drive.crypto.wipe_key()
                except Exception:
                    pass
                self.drive = None
            self._wipe_stealth()
            self._cached_balance_sol = 0.0

    def switch_network(self, target_network: str) -> dict[str, Any]:
        if target_network not in ("devnet", "mainnet"):
            raise ValueError("Network must be devnet or mainnet")
        new_drive: Optional[MantisDrive] = None
        with self._auth_lock:
            self._settings = save_settings(self.data_dir, {"network": target_network})
            self.network = target_network
            os.environ["MANTIS_NETWORK"] = target_network
            if self.drive is not None and not self.drive.crypto.wiped:
                old = self.drive
                kp = old.transport.keypair
                fee_mode = old.transport.tun.fee_mode
                tun = MantisTun(fee_mode=fee_mode, timeout=15.0, network=target_network, custom_rpc_url=custom_rpc_for_network(self._settings, target_network))
                transport = SolanaDevnetTransport(kp, tun=tun)
                new_drive = MantisDrive(transport, "", pq_signer=old.pq_signer, crypto=old.crypto, cache_dir=self.data_dir, network=target_network, storage_mode=old.storage_mode, hybrid_threshold_bytes=old.hybrid_threshold_bytes)
                try:
                    new_drive.load_tx_cache()
                except Exception:
                    pass
                self.drive = new_drive
                self._cached_balance_sol = 0.0
        if new_drive is not None:
            self._start_bg_sync(new_drive)
        return {
            "ok": True,
            "network": self.network,
            "balance_sol": self._cached_balance_sol,
            "syncing": bool(new_drive is not None),
            "sync_error": None,
        }

    def refresh_balance(self) -> float:
        if self.drive is None:
            return 0.0
        try:
            self._cached_balance_sol = self.drive.transport.get_balance() / LAMPORTS_PER_SOL
        except Exception:
            pass
        return self._cached_balance_sol

    def _fuse_mounted(self) -> bool:
        """True only when the drive is really mounted in the OS (FUSE / WinFsp)."""
        if not self.mountpoint or self.drive is None or self.drive.crypto.wiped:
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
                "storage": str(meta.get("storage", "inline")),
                "backend": str(meta.get("backend", "solana-memo")),
                "cid": meta.get("cid"),
                "gateway_url": (f"https://gateway.irys.xyz/{meta['cid']}" if meta.get("cid") else None),
                "tags": normalize_tags(meta.get("tags")),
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
            "pq_status": (
                "unavailable"
                if self.drive.pq_signer is None
                else (
                    "verified"
                    if self.drive.latest_pq_verified
                    else (
                        "unverified"
                        if any(sn.get("pq_sig_tx") for sn in self.drive.list_snapshots())
                        else "ready"
                    )
                )
            ),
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
            "network": self.network,
            "tour_seen": bool(self._settings.get("tour_seen", False)),
            "custom_rpc_set": bool(custom_rpc_for_network(self._settings, self.network)),
            "custom_rpc_networks": {n: bool(custom_rpc_for_network(self._settings, n)) for n in ("devnet", "mainnet")},
            "dedicated_rpc": bool(getattr(self.drive.transport.tun, "has_dedicated_rpc", False)),
            "syncing": bool(self._syncing),
            "index_integrity": dict(getattr(self.drive, "_index_integrity", {"verified": True, "status": "unanchored"})),
            "storage_mode": self.drive.storage_mode,
            "hybrid_threshold_kb": max(1, self.drive.hybrid_threshold_bytes // 1024),
            "upload_limit_bytes": (HYBRID_UPLOAD_LIMIT_BYTES if self.drive.storage_mode != "inline" else UPLOAD_LIMIT_BYTES),
            "per_file_limit_bytes": (HYBRID_UPLOAD_LIMIT_BYTES if self.drive.storage_mode != "inline" else UPLOAD_LIMIT_BYTES),
            "vault_unlimited": True,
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

            def _require_unlocked(self) -> bool:
                if panel_ref.drive is None:
                    self._send_json({"ok": False, "locked": True, "error": "Drive is locked"}, code=401)
                    return False
                return True

            def _check_host(self) -> bool:
                host_hdr = (self.headers.get("Host") or "").strip().lower()
                allowed_hosts = {
                    f"127.0.0.1:{panel_ref.port}",
                    f"localhost:{panel_ref.port}",
                }
                if host_hdr not in allowed_hosts:
                    self._send_json({"ok": False, "error": "Forbidden Host header"}, code=403)
                    return False
                return True

            def _check_api_security(self, parsed) -> bool:
                if not self._check_host():
                    return False
                origin_hdr = (self.headers.get("Origin") or "").strip().lower()
                if origin_hdr:
                    allowed_origins = {
                        f"http://127.0.0.1:{panel_ref.port}",
                        f"http://localhost:{panel_ref.port}",
                        "tauri://localhost",
                        "http://tauri.localhost",
                        "https://tauri.localhost",
                    }
                    if origin_hdr not in allowed_origins:
                        self._send_json({"ok": False, "error": "Forbidden Origin header"}, code=403)
                        return False
                tok = (self.headers.get("X-Mantis-Token") or "").strip()
                if not tok and parsed.path == "/api/download":
                    qs = parse_qs(parsed.query)
                    tok = (qs.get("token") or [""])[0].strip()
                if not tok or not hmac.compare_digest(tok, panel_ref.api_token):
                    self._send_json({"ok": False, "error": "Unauthorized: missing or invalid X-Mantis-Token"}, code=401)
                    return False
                return True

            def do_GET(self) -> None:
                parsed = urlparse(self.path)
                if parsed.path.startswith("/api/"):
                    if not self._check_api_security(parsed):
                        return
                if parsed.path in ("/", "/index.html"):
                    if not self._check_host():
                        return
                    html = PANEL_HTML_PATH.read_text(encoding="utf-8")
                    tok_tag = f"<script>window.__MANTIS_TOKEN__ = {json.dumps(panel_ref.api_token)};</script>\n</head>"
                    if "</head>" in html:
                        html = html.replace("</head>", tok_tag, 1)
                    raw = html.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                elif parsed.path.startswith("/assets/fonts/") and parsed.path.endswith(".woff2"):
                    name = parsed.path.rsplit("/", 1)[-1]
                    fp = FONTS_DIR / name
                    if "/" in name or chr(92) in name or ".." in name or not fp.is_file():
                        self.send_error(404)
                        return
                    raw = fp.read_bytes()
                    self.send_response(200)
                    self.send_header("Content-Type", "font/woff2")
                    self.send_header("Cache-Control", "max-age=86400")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                elif parsed.path == "/assets/jsQR.min.js":
                    raw = JSQR_JS_PATH.read_bytes()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/javascript; charset=utf-8")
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
                elif parsed.path == "/api/auth/state":
                    self._send_json(panel_ref.auth_state_dict())
                elif parsed.path == "/api/stealth/status":
                    if not self._require_unlocked():
                        return
                    self._send_json(panel_ref.stealth_public_status())
                elif parsed.path == "/api/privacy/status":
                    st = panel_ref.privacy.status_dict(probe=True)
                    st["duress_configured"] = (False if panel_ref._is_duress_session else bool(panel_ref._duress_configured))
                    self._send_json(st)
                elif parsed.path == "/api/upload-progress":
                    if not self._require_unlocked():
                        return
                    self._send_json({"ok": True, **panel_ref.progress_snapshot()})
                elif parsed.path == "/api/status":
                    if not self._require_unlocked():
                        return
                    self._send_json(panel_ref.build_status())
                elif parsed.path == "/api/files":
                    if not self._require_unlocked():
                        return
                    st = panel_ref.build_status()
                    self._send_json({"ok": True, "read_only": st["read_only"], "time_travel_slot": st["time_travel_slot"], "files": st["files"]})
                elif parsed.path == "/api/snapshots":
                    if not self._require_unlocked():
                        return
                    self._send_json({"ok": True, "time_travel_slot": panel_ref.drive.time_travel_slot, "snapshots": panel_ref.drive.list_snapshots()})
                elif parsed.path == "/api/search":
                    if not self._require_unlocked():
                        return
                    qs = parse_qs(parsed.query)
                    q = (qs.get("q") or [""])[0]
                    tag = (qs.get("tag") or [""])[0] or None
                    mode = (qs.get("mode") or [""])[0] or None
                    if mode == "all":
                        mode = None
                    try:
                        res = panel_ref.drive.search_files(query=q, tag=tag, storage_mode=mode)
                        self._send_json({"ok": True, **res})
                    except Exception as exc:
                        self._send_json({"ok": False, "error": f"Blind search failed: {exc}"}, code=500)
                elif parsed.path == "/api/shares/incoming":
                    if not self._require_unlocked():
                        return
                    try:
                        qs = parse_qs(parsed.query)
                        lim = max(1, min(200, int((qs.get("limit") or ["50"])[0])))
                        grants = panel_ref.drive.scan_incoming_shares(limit=lim)
                        self._send_json({"ok": True, "shares": grants})
                    except Exception as exc:
                        self._send_json({"ok": False, "error": f"Failed to scan incoming shares: {exc}"}, code=500)
                elif parsed.path == "/api/download":
                    if not self._require_unlocked():
                        return
                    qs = parse_qs(parsed.query)
                    fname = (qs.get("name") or qs.get("path") or qs.get("file") or [""])[0].strip()
                    slot_raw = (qs.get("slot") or [None])[0]
                    if not fname:
                        self._send_json({"ok": False, "error": "File name is required"}, code=400)
                        return
                    slot_int: Optional[int] = None
                    if slot_raw is not None and str(slot_raw).strip() != "":
                        try:
                            slot_int = int(slot_raw)
                        except ValueError:
                            self._send_json({"ok": False, "error": "Invalid slot"}, code=400)
                            return
                    if panel_ref.drive.crypto.wiped:
                        self._send_json({"ok": False, "error": "Key was wiped from this PC — decryption unavailable"}, code=403)
                        return
                    try:
                        data, _metrics = panel_ref.drive.read_file_at_slot(fname, slot=slot_int)
                    except FileNotFoundError:
                        self._send_json({"ok": False, "error": f"File not found: {fname}"}, code=404)
                        return
                    except PermissionError as exc:
                        self._send_json({"ok": False, "error": str(exc)}, code=403)
                        return
                    except Exception as exc:
                        self._send_json({"ok": False, "error": f"Decryption error: {exc}"}, code=500)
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
                    if not self._require_unlocked():
                        return
                    self._send_json({"ok": True, "tun": panel_ref.drive.transport.tun.status_dict()})
                else:
                    self.send_error(404)

            def do_POST(self) -> None:
                parsed = urlparse(self.path)
                if not self._check_api_security(parsed):
                    return
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length > 0 else b"{}"
                try:
                    data = json.loads(body.decode("utf-8")) if body else {}
                except Exception:
                    self._send_json({"ok": False, "error": "Invalid JSON in request"}, code=400)
                    return

                if parsed.path == "/api/auth/create":
                    pw = str(data.get("password") or "")
                    pw2 = str(data.get("confirm_password") or "")
                    if len(pw) < 6:
                        self._send_json({"ok": False, "error": "Master password must be at least 6 characters"}, code=400)
                        return
                    if pw != pw2:
                        self._send_json({"ok": False, "error": "Passwords do not match"}, code=400)
                        return
                    with panel_ref._auth_lock:
                        words = generate_mnemonic_12()
                        kp = mnemonic_to_keypair(words)
                        drive_mk = derive_drive_master_key(kp.seed)
                        pq_blob, pq_b64 = panel_ref._derive_or_decode_pq_blob(kp)
                        save_encrypted_vault(
                            kp,
                            pw,
                            panel_ref.vault_path,
                            network=panel_ref.network,
                            drive_master_key=drive_mk,
                            mnemonic=" ".join(words),
                            pq_key_blob_b64=pq_b64 or None,
                        )
                        panel_ref._activate_drive(kp, drive_mk, pq_key_blob=pq_blob)
                    self._send_json({"ok": True, "pubkey": kp.pubkey_b58, "mnemonic": words})
                    return
                elif parsed.path == "/api/auth/restore":
                    mn = data.get("mnemonic") or ""
                    pw = str(data.get("password") or "")
                    pw2 = str(data.get("confirm_password") or "")
                    if len(pw) < 6:
                        self._send_json({"ok": False, "error": "Master password must be at least 6 characters"}, code=400)
                        return
                    if pw != pw2:
                        self._send_json({"ok": False, "error": "Passwords do not match"}, code=400)
                        return
                    try:
                        words = validate_mnemonic_12(mn)
                        kp = mnemonic_to_keypair(words)
                    except ValueError as exc:
                        self._send_json({"ok": False, "error": str(exc)}, code=400)
                        return
                    with panel_ref._auth_lock:
                        drive_mk = derive_drive_master_key(kp.seed)
                        pq_blob, pq_b64 = panel_ref._derive_or_decode_pq_blob(kp)
                        save_encrypted_vault(
                            kp,
                            pw,
                            panel_ref.vault_path,
                            network=panel_ref.network,
                            drive_master_key=drive_mk,
                            mnemonic=" ".join(words),
                            pq_key_blob_b64=pq_b64 or None,
                        )
                        panel_ref._activate_drive(kp, drive_mk, pq_key_blob=pq_blob)
                    self._send_json({"ok": True, "pubkey": kp.pubkey_b58})
                    return
                elif parsed.path == "/api/auth/unlock":
                    pw = str(data.get("password") or "")
                    if not pw:
                        self._send_json({"ok": False, "error": "Enter your master password"}, code=400)
                        return
                    try:
                        with panel_ref._auth_lock:
                            pq_blob: Optional[bytes] = None
                            if panel_ref.vault_path.is_file():
                                bundle = decrypt_vault_bundle(panel_ref.vault_path, pw)
                                panel_ref._is_duress_session = bool(bundle.get("is_duress", False))
                                panel_ref._duress_configured = bool(bundle.get("duress_configured", False))
                                kp = bundle["keypair"]
                                drive_mk = bundle["drive_master_key"]
                                mn_saved = bundle["mnemonic"]
                                pq_b64 = bundle["pq_key_blob_b64"]
                                if pq_b64:
                                    pq_blob, _ = panel_ref._derive_or_decode_pq_blob(kp, pq_b64)
                                else:
                                    migrated = panel_ref._migrate_legacy_pq_keyfile()
                                    if migrated is not None:
                                        pq_blob = migrated
                                        pq_b64 = base64.b64encode(migrated).decode("ascii")
                                    else:
                                        pq_blob, pq_b64 = panel_ref._derive_or_decode_pq_blob(kp)
                                    # NEVER overwrite a v3 2-slot vault or any Duress-configured/decoy vault on unlock!
                                    # Only migrate legacy v1/v2 single-slot vaults when no Duress slot exists.
                                    if (
                                        pq_b64
                                        and not panel_ref._is_duress_session
                                        and not panel_ref._duress_configured
                                        and int(bundle.get("vault_version", 1)) < 3
                                    ):
                                        save_encrypted_vault(
                                            kp,
                                            pw,
                                            panel_ref.vault_path,
                                            network=panel_ref.network,
                                            drive_master_key=drive_mk,
                                            mnemonic=mn_saved or None,
                                            pq_key_blob_b64=pq_b64,
                                        )
                            else:
                                legacy = find_legacy_keypair(panel_ref.network, panel_ref.data_dir)
                                if legacy is None:
                                    self._send_json({"ok": False, "error": "Vault has not been created yet"}, code=404)
                                    return
                                kp = Keypair.load_or_create(legacy)
                                drive_mk = derive_drive_master_key(kp.seed)
                                pq_blob, pq_b64 = panel_ref._derive_or_decode_pq_blob(kp)
                                save_encrypted_vault(
                                    kp,
                                    pw,
                                    panel_ref.vault_path,
                                    network=panel_ref.network,
                                    drive_master_key=drive_mk,
                                    pq_key_blob_b64=pq_b64 or None,
                                )
                            panel_ref._activate_drive(kp, drive_mk, pq_key_blob=pq_blob)
                    except ValueError as exc:
                        self._send_json({"ok": False, "error": str(exc)}, code=401)
                        return
                    except Exception as exc:
                        self._send_json({"ok": False, "error": f"Unlock error: {exc}"}, code=500)
                        return
                    self._send_json({"ok": True, "pubkey": kp.pubkey_b58})
                    return
                elif parsed.path == "/api/auth/lock":
                    panel_ref.lock_vault()
                    self._send_json(panel_ref.auth_state_dict())
                    return
                elif parsed.path.startswith("/api/stealth/"):
                    if not self._require_unlocked():
                        return
                    try:
                        self._send_json(panel_ref.handle_stealth(parsed.path, data))
                    except (StealthKemError, Zip321Error, ValueError) as exc:
                        self._send_json({"ok": False, "error": str(exc)}, code=400)
                    except Exception as exc:
                        self._send_json({"ok": False, "error": f"StealthKEM error: {exc}"}, code=500)
                    return
                elif parsed.path == "/api/auth/duress/setup":
                    if not self._require_unlocked():
                        return
                    cur_pw = str(data.get("current_password") or "")
                    dur_pw = str(data.get("duress_password") or "")
                    vp = panel_ref.vault_path
                    if not vp.is_file():
                        self._send_json({"ok": False, "error": "Vault file not found"}, code=404)
                        return
                    with panel_ref._auth_lock:
                        if panel_ref._is_duress_session:
                            self._send_json({"ok": False, "error": "Incorrect master password"}, code=403)
                            return
                        try:
                            res = setup_duress_vault(
                                vp,
                                cur_pw,
                                dur_pw,
                                pq_deriver=lambda dkp: (panel_ref._derive_or_decode_pq_blob(dkp)[1] or None),
                            )
                            panel_ref._duress_configured = True
                        except ValueError as exc:
                            self._send_json({"ok": False, "error": str(exc)}, code=400)
                            return
                    self._send_json({
                        "ok": True,
                        "duress_configured": True,
                        "decoy_pubkey_short": res["decoy_pubkey_short"],
                    })
                    return
                elif parsed.path == "/api/auth/duress/remove":
                    if not self._require_unlocked():
                        return
                    cur_pw = str(data.get("current_password") or "")
                    vp = panel_ref.vault_path
                    if not vp.is_file():
                        self._send_json({"ok": False, "error": "Vault file not found"}, code=404)
                        return
                    with panel_ref._auth_lock:
                        if panel_ref._is_duress_session:
                            self._send_json({"ok": False, "error": "Incorrect master password"}, code=403)
                            return
                        try:
                            remove_duress_vault(vp, cur_pw)
                            panel_ref._duress_configured = False
                        except ValueError as exc:
                            self._send_json({"ok": False, "error": str(exc)}, code=400)
                            return
                    self._send_json({"ok": True, "duress_configured": False})
                    return
                elif parsed.path == "/api/privacy/settings":
                    try:
                        updated = panel_ref.privacy.update(data if isinstance(data, dict) else {})
                        panel_ref._settings = save_settings(panel_ref.data_dir, {"privacy": updated})
                        self._send_json(panel_ref.privacy.status_dict(probe=True))
                    except ValueError as exc:
                        self._send_json({"ok": False, "error": str(exc)}, code=400)
                    return
                elif parsed.path == "/api/privacy/test-tor":
                    res = panel_ref.privacy.test_tor_circuit()
                    st = panel_ref.privacy.status_dict(probe=False)
                    self._send_json({**res, "status": st})
                    return
                elif parsed.path == "/api/privacy/burner/prepare":
                    if not self._require_unlocked():
                        return
                    size_bytes = int(data.get("size_bytes") or 0)
                    smode = str(data.get("storage_mode") or "").strip().lower() or None
                    op_kind = str(data.get("op") or "upload").strip().lower()
                    if op_kind not in ("upload", "delete"):
                        op_kind = "upload"
                    quote_res = panel_ref.drive.compute_burner_required_lamports(
                        size_bytes,
                        storage_mode=smode,
                        op=op_kind,
                    )
                    est = quote_res["estimate"]
                    req_lamports = int(quote_res["required_lamports"])
                    req_sol = round(req_lamports / LAMPORTS_PER_SOL, 6)
                    sol_usd = float(est.get("sol_usd_price") or 0.0)
                    req_usd = round(req_sol * sol_usd, 4) if sol_usd > 0 else None
                    burner_id, bw = panel_ref.pending_burners.create(required_lamports=req_lamports)
                    solana_uri = f"solana:{bw.pubkey_b58}?amount={req_sol:.6f}"
                    qr_svg_str = qr_to_svg(solana_uri, border=2)
                    qr_data_url = "data:image/svg+xml;base64," + base64.b64encode(qr_svg_str.encode("utf-8")).decode("ascii")
                    stealth_epoch = None
                    stealth_pubkey = None
                    if getattr(panel_ref.drive, "stealth_chain", None) is not None and not panel_ref.drive.stealth_chain.wiped:
                        stealth_epoch = panel_ref.drive.stealth_chain.next_epoch()
                        stealth_pubkey = panel_ref.drive.stealth_chain.derive_keypair(stealth_epoch).pubkey_b58
                    self._send_json({
                        "ok": True,
                        "burner_id": burner_id,
                        "pubkey": bw.pubkey_b58,
                        "burner_pubkey": bw.pubkey_b58,
                        "short_pubkey": bw.short_pubkey,
                        "network": panel_ref.network,
                        "required_lamports": req_lamports,
                        "required_sol": req_sol,
                        "required_usd": req_usd,
                        "solana_uri": solana_uri,
                        "qr_svg": qr_svg_str,
                        "qr_data_url": qr_data_url,
                        "stealth_epoch": stealth_epoch,
                        "stealth_pubkey": stealth_pubkey,
                        "single_deposit_covers_stealth": True,
                        "warning": (
                            "On Mainnet, fund this one-time address from an external source (exchange or fresh wallet) "
                            "to keep it unlinked. One transfer covers both the file upload and the stealth manifest commit."
                            if panel_ref.network == "mainnet"
                            else "On Devnet, MANTIS automatically requests free test SOL for this one-time address."
                        ),
                    })
                    return
                elif parsed.path == "/api/privacy/burner/status":
                    if not self._require_unlocked():
                        return
                    bid = str(data.get("burner_id") or "").strip()
                    bw = panel_ref.pending_burners.peek(bid) if bid else None
                    if bw is None:
                        self._send_json({"ok": False, "error": "Pending burner wallet not found or expired"}, code=404)
                        return
                    req_lamports = panel_ref.pending_burners.peek_required_lamports(bid)
                    try:
                        btr = SolanaDevnetTransport(bw.require_keypair(), tun=panel_ref.drive.transport.tun)
                        bal_lamports = int(btr.get_balance())
                    except Exception as exc:
                        self._send_json({"ok": False, "error": f"Balance check failed: {exc}"}, code=502)
                        return
                    self._send_json({
                        "ok": True,
                        "burner_id": bid,
                        "burner_pubkey": bw.pubkey_b58,
                        "balance_lamports": bal_lamports,
                        "balance_sol": round(bal_lamports / LAMPORTS_PER_SOL, 6),
                        "required_lamports": req_lamports,
                        "required_sol": round(req_lamports / LAMPORTS_PER_SOL, 6),
                        "funded": bal_lamports >= req_lamports,
                    })
                    return
                elif parsed.path == "/api/privacy/burner/cancel":
                    bid = str(data.get("burner_id") or "").strip()
                    bw = panel_ref.pending_burners.pop(bid) if bid else None
                    wiped = bw.wipe() if bw is not None else False
                    self._send_json({"ok": True, "burner_id": bid, "wiped": wiped})
                    return
                elif parsed.path == "/api/privacy/burner/refund":
                    if not self._require_unlocked():
                        return
                    bid = str(data.get("burner_id") or "").strip()
                    dest = str(data.get("destination") or "").strip()
                    if not bid or not dest:
                        self._send_json({"ok": False, "error": "burner_id and destination address are required"}, code=400)
                        return
                    try:
                        dest_bytes = b58decode(dest)
                        if len(dest_bytes) != 32:
                            raise ValueError("Invalid length")
                    except Exception:
                        self._send_json({"ok": False, "error": "Invalid Solana destination address"}, code=400)
                        return
                    bw = panel_ref.pending_burners.peek(bid)
                    if bw is None:
                        self._send_json({"ok": False, "error": "Pending burner wallet not found or already wiped"}, code=404)
                        return
                    try:
                        btr = SolanaDevnetTransport(bw.require_keypair(), tun=panel_ref.drive.transport.tun)
                        bal = int(btr.get_balance())
                        sweep_lamports = bal - 5_000
                        if sweep_lamports <= 0:
                            self._send_json(
                                {"ok": False, "error": f"Burner balance ({bal} lamports) is too low to cover the 5,000 lamport transfer fee"},
                                code=400,
                            )
                            return
                        tx_sig = btr.transfer_sol(dest, sweep_lamports)
                    except Exception as exc:
                        self._send_json({"ok": False, "error": f"Refund failed: {exc}", "burner_recoverable": True, "burner_id": bid}, code=502)
                        return
                    popped = panel_ref.pending_burners.pop(bid)
                    wiped = popped.wipe() if popped is not None else False
                    self._send_json({
                        "ok": True,
                        "burner_id": bid,
                        "destination": dest,
                        "tx_sig": tx_sig,
                        "refunded_lamports": sweep_lamports,
                        "refunded_sol": round(sweep_lamports / LAMPORTS_PER_SOL, 6),
                        "wiped": wiped,
                    })
                    return
                elif parsed.path == "/api/wipe-on-exit":
                    panel_ref.pending_burners.wipe_all()
                    panel_ref.privacy.shutdown()
                    if not panel_ref.privacy.auto_wipe_on_exit:
                        self._send_json({"ok": True, "wiped": False, "skipped": True})
                        return
                    if panel_ref.drive is None:
                        self._send_json({"ok": True, "wiped": False, "locked": True})
                        return
                    res = panel_ref.drive.wipe_zero_trace(mountpoint=panel_ref.mountpoint)
                    self._send_json({"ok": True, "wiped": True, "wipe": res})
                    return
                elif parsed.path == "/api/recovery/verify":
                    raw_shards = data.get("shards") or []
                    if isinstance(raw_shards, str):
                        raw_shards = [ln.strip() for ln in raw_shards.splitlines() if ln.strip()]
                    try:
                        meta0 = parse_shard(raw_shards[0]) if raw_shards else {}
                        bundle = recover_vault_from_shards(list(raw_shards))
                        if bundle.get("mnemonic"):
                            kp = mnemonic_to_keypair(bundle["mnemonic"])
                        elif bundle.get("seed_b64"):
                            kp = keypair_from_seed32(base64.b64decode(bundle["seed_b64"]))
                        else:
                            raise ValueError("Recovered bundle contains neither mnemonic nor keypair seed")
                        self._send_json({
                            "ok": True,
                            "valid": True,
                            "threshold": meta0.get("threshold"),
                            "total": meta0.get("total"),
                            "group_id": meta0.get("group_id"),
                            "pubkey": kp.pubkey_b58,
                        })
                    except Exception as exc:
                        self._send_json({"ok": False, "valid": False, "error": str(exc)}, code=400)
                    return
                elif parsed.path == "/api/recovery/recover":
                    raw_shards = data.get("shards") or []
                    if isinstance(raw_shards, str):
                        raw_shards = [ln.strip() for ln in raw_shards.splitlines() if ln.strip()]
                    new_pw = str(data.get("new_password") or data.get("password") or "")
                    if len(new_pw) < 6:
                        self._send_json({"ok": False, "error": "New master password must be at least 6 characters"}, code=400)
                        return
                    try:
                        bundle = recover_vault_from_shards(list(raw_shards))
                        if bundle.get("mnemonic"):
                            kp = mnemonic_to_keypair(bundle["mnemonic"])
                        elif bundle.get("seed_b64"):
                            kp = keypair_from_seed32(base64.b64decode(bundle["seed_b64"]))
                        else:
                            raise ValueError("Recovered bundle contains neither mnemonic nor keypair seed")
                        drive_mk = str(bundle.get("master_key") or derive_drive_master_key(kp.seed))
                        with panel_ref._auth_lock:
                            pq_blob, pq_b64 = panel_ref._derive_or_decode_pq_blob(kp)
                            save_encrypted_vault(
                                kp,
                                new_pw,
                                panel_ref.vault_path,
                                network=panel_ref.network,
                                drive_master_key=drive_mk,
                                mnemonic=bundle.get("mnemonic") or None,
                                pq_key_blob_b64=pq_b64 or None,
                            )
                            panel_ref._activate_drive(kp, drive_mk, pq_key_blob=pq_blob)
                        self._send_json({"ok": True, "pubkey": kp.pubkey_b58})
                    except ValueError as exc:
                        self._send_json({"ok": False, "error": str(exc)}, code=400)
                    except Exception as exc:
                        self._send_json({"ok": False, "error": f"Recovery failed: {exc}"}, code=500)
                    return
                elif parsed.path == "/api/recovery/split":
                    if not self._require_unlocked():
                        return
                    pw = str(data.get("password") or "")
                    try:
                        threshold = int(data.get("threshold", 3))
                        total = int(data.get("total", 5))
                    except (TypeError, ValueError):
                        self._send_json({"ok": False, "error": "Invalid threshold/total values"}, code=400)
                        return
                    if not pw:
                        self._send_json({"ok": False, "error": "Enter your current master password"}, code=400)
                        return
                    try:
                        kp, drive_mk, mn = decrypt_vault_full(panel_ref.vault_path, pw)
                        shards = split_vault_recovery(
                            mn,
                            drive_mk,
                            threshold=threshold,
                            total=total,
                            seed_bytes=kp.seed,
                        )
                        self._send_json({
                            "ok": True,
                            "threshold": threshold,
                            "total": total,
                            "group_id": shards[0]["group_id"] if shards else "",
                            "pubkey": kp.pubkey_b58,
                            "shards": shards,
                        })
                    except ValueError as exc:
                        self._send_json({"ok": False, "error": str(exc)}, code=400)
                    except Exception as exc:
                        self._send_json({"ok": False, "error": f"Failed to generate recovery shards: {exc}"}, code=500)
                    return
                elif parsed.path == "/api/recovery/save-kit":
                    if not self._require_unlocked():
                        return
                    html_doc = str(data.get("html") or "")
                    group_id = "".join(c for c in str(data.get("group_id") or "kit") if c.isalnum() or c in "-_")[:16] or "kit"
                    if not html_doc:
                        self._send_json({"ok": False, "error": "Empty recovery kit HTML"}, code=400)
                        return
                    try:
                        dl_dir = _get_downloads_dir()
                        dest = _unique_download_path(dl_dir, f"MANTIS-Recovery-Kit-{group_id}.html")
                        dest.write_text(html_doc, encoding="utf-8")
                        opened = False
                        try:
                            if os.name == "nt":
                                os.startfile(str(dest))  # type: ignore[attr-defined]
                            else:
                                import webbrowser
                                webbrowser.open(dest.as_uri())
                            opened = True
                        except Exception:
                            opened = False
                        self._send_json({
                            "ok": True,
                            "saved_to": str(dest),
                            "filename": dest.name,
                            "opened": opened,
                        })
                    except Exception as exc:
                        self._send_json({"ok": False, "error": f"Failed to save recovery kit: {exc}"}, code=500)
                    return

                if not self._require_unlocked():
                    return

                if parsed.path == "/api/mode":
                    mode = panel_ref.drive.transport.tun.set_fee_mode(data.get("mode", "cheap"))
                    self._send_json({"ok": True, "mode": mode})
                elif parsed.path in ("/api/timetravel", "/api/time-travel"):
                    slot = data.get("slot")
                    snap = panel_ref.drive.set_time_travel(int(slot) if slot is not None else None)
                    self._send_json({"ok": True, "snapshot": snap, "read_only": panel_ref.drive.read_only})
                elif parsed.path == "/api/storage-settings":
                    mode = str(data.get("storage_mode", panel_ref.drive.storage_mode)).strip().lower()
                    if mode not in ("auto", "hybrid", "inline"):
                        self._send_json({"ok": False, "error": "storage_mode must be auto, hybrid, or inline"}, code=400)
                        return
                    try:
                        thr_kb = int(data.get("hybrid_threshold_kb", panel_ref._settings.get("hybrid_threshold_kb", 4)))
                    except (TypeError, ValueError):
                        self._send_json({"ok": False, "error": "Invalid hybrid_threshold_kb"}, code=400)
                        return
                    thr_kb = max(1, min(10240, thr_kb))
                    panel_ref._settings = save_settings(panel_ref.data_dir, {"storage_mode": mode, "hybrid_threshold_kb": thr_kb})
                    panel_ref.drive.storage_mode = mode
                    panel_ref.drive.hybrid_threshold_bytes = thr_kb * 1024
                    self._send_json({"ok": True, "storage_mode": mode, "hybrid_threshold_kb": thr_kb, "status": panel_ref.build_status()})
                elif parsed.path == "/api/estimate":
                    fname = str(data.get("filename", "file.bin"))
                    smode = data.get("storage_mode")
                    if "content_b64" in data:
                        raw = base64.b64decode(data["content_b64"])
                        est = panel_ref.drive.estimate_upload(fname, raw, storage_mode=smode)
                    else:
                        est = panel_ref.drive.estimate_upload(fname, int(data.get("size_bytes", 0)), storage_mode=smode)
                    self._send_json({"ok": True, "estimate": est})
                elif parsed.path == "/api/upload":
                    fname = str(data.get("filename", "file.bin"))
                    confirm_heavy = bool(data.get("confirm_heavy", False))
                    override_limit = bool(data.get("override_limit", False))
                    smode = data.get("storage_mode")
                    up_tags = data.get("tags")
                    if "content_b64" in data:
                        payload: bytes | int = base64.b64decode(data["content_b64"])
                    else:
                        payload = int(data.get("size_bytes", 0))
                    import time as _tm
                    with panel_ref._prog_lock:
                        panel_ref.upload_progress = panel_ref._idle_progress()
                        panel_ref.upload_progress.update({"active": True, "stage": "encrypting", "filename": fname,
                            "bytes_total": len(payload) if isinstance(payload, bytes) else int(payload), "started_at": _tm.time()})
                    panel_ref.drive.progress_cb = panel_ref._progress_update
                    burner_id = str(data.get("burner_id") or "").strip()
                    burner_obj = panel_ref.pending_burners.peek(burner_id) if burner_id else None
                    allow_main_fund = bool(data.get("allow_main_wallet_funding", False))
                    burner_on = bool(panel_ref.privacy.settings.get("burner_wallets_enabled", False))
                    # Fast-fail before RPC simulation if Burner Mode is OFF and main wallet has 0 SOL
                    if not burner_on and burner_obj is None:
                        try:
                            cur_lamports = int(panel_ref.drive.transport.get_balance())
                        except Exception:
                            cur_lamports = -1
                        if cur_lamports == 0:
                            friendly_msg, _ = format_friendly_rpc_error("InvalidAccountForFee", panel_ref.network)
                            with panel_ref._prog_lock:
                                panel_ref.upload_progress.update({"active": False, "stage": "error", "error": friendly_msg})
                            panel_ref.drive.progress_cb = None
                            self._send_json(
                                {
                                    "ok": False,
                                    "status": "error",
                                    "insufficient_sol": True,
                                    "error": friendly_msg,
                                    "message": friendly_msg,
                                },
                                code=409,
                            )
                            return
                    try:
                        res = panel_ref.drive.upload_with_guard(
                            fname,
                            payload,
                            confirm_heavy=confirm_heavy,
                            override_limit=override_limit,
                            storage_mode=smode,
                            tags=up_tags,
                            burner_wallet=burner_obj,
                            allow_main_wallet_funding=allow_main_fund,
                        )
                    except Exception as exc:
                        friendly_msg, insuff = format_friendly_rpc_error(exc, panel_ref.network)
                        with panel_ref._prog_lock:
                            panel_ref.upload_progress.update({"active": False, "stage": "error", "error": friendly_msg})
                        recoverable = bool(burner_id and panel_ref.pending_burners.peek(burner_id) is not None)
                        self._send_json(
                            {
                                "ok": False,
                                "status": "error",
                                "insufficient_sol": insuff,
                                "error": friendly_msg,
                                "message": friendly_msg,
                                "burner_recoverable": recoverable,
                                "burner_id": burner_id if recoverable else None,
                            },
                            code=500,
                        )
                        return
                    finally:
                        panel_ref.drive.progress_cb = None
                    with panel_ref._prog_lock:
                        if res.get("ok"):
                            pp = panel_ref.upload_progress
                            pp.update({"active": False, "stage": "done", "pct": 100, "sectors_done": pp["sectors_total"], "eta_sec": 0.0})
                        else:
                            panel_ref.upload_progress.update({"active": False, "stage": "error", "error": str(res.get("message") or res.get("status") or "Upload not sent")})
                    if res.get("ok"):
                        if burner_id:
                            popped_bw = panel_ref.pending_burners.pop(burner_id)
                            if popped_bw is not None and not popped_bw.wiped:
                                popped_bw.wipe()
                        panel_ref.refresh_balance()
                    else:
                        if burner_id and panel_ref.pending_burners.peek(burner_id) is not None:
                            res["burner_recoverable"] = True
                            res["burner_id"] = burner_id
                    code = 200 if res.get("ok") else (413 if res.get("status") == "blocked" else 409)
                    self._send_json(res, code=code)
                elif parsed.path == "/api/delete":
                    fname = str(data.get("filename") or data.get("name") or "").strip()
                    if not fname:
                        self._send_json({"ok": False, "error": "File name is required"}, code=400)
                        return
                    if panel_ref.drive.crypto.wiped:
                        self._send_json({"ok": False, "error": "Key was wiped from this PC"}, code=403)
                        return
                    if panel_ref.drive.read_only:
                        self._send_json({"ok": False, "error": "Cannot delete files in Time Machine mode — return to Now first"}, code=409)
                        return
                    burner_id = str(data.get("burner_id") or "").strip()
                    allow_main_fund = bool(data.get("allow_main_wallet_funding", False))
                    burner_on = bool(panel_ref.privacy.settings.get("burner_wallets_enabled", False))
                    if panel_ref.network == "mainnet" and burner_on and not burner_id and not allow_main_fund:
                        q = panel_ref.drive.compute_burner_required_lamports(0, op="delete")
                        self._send_json(
                            {
                                "ok": False,
                                "status": "burner_required",
                                "burner_required": True,
                                "required_lamports": q["required_lamports"],
                                "required_sol": q["required_sol"],
                                "error": "Mainnet Burner Mode requires funding a one-time wallet for stealth delete.",
                            },
                            code=409,
                        )
                        return
                    burner_obj = panel_ref.pending_burners.peek(burner_id) if burner_id else None
                    try:
                        metrics = panel_ref.drive.delete_file(
                            fname,
                            burner_wallet=burner_obj,
                            allow_main_wallet_funding=allow_main_fund,
                        )
                        if burner_id:
                            popped_bw = panel_ref.pending_burners.pop(burner_id)
                            if popped_bw is not None and not popped_bw.wiped:
                                popped_bw.wipe()
                        panel_ref.refresh_balance()
                    except FileNotFoundError:
                        self._send_json({"ok": False, "error": f"File not found: {fname}"}, code=404)
                        return
                    except PermissionError as exc:
                        recoverable = bool(burner_id and panel_ref.pending_burners.peek(burner_id) is not None)
                        self._send_json(
                            {
                                "ok": False,
                                "error": str(exc),
                                "burner_recoverable": recoverable,
                                "burner_id": burner_id if recoverable else None,
                            },
                            code=409,
                        )
                        return
                    except Exception as exc:
                        friendly_msg, insuff = format_friendly_rpc_error(exc, panel_ref.network)
                        recoverable = bool(burner_id and panel_ref.pending_burners.peek(burner_id) is not None)
                        self._send_json(
                            {
                                "ok": False,
                                "insufficient_sol": insuff,
                                "error": friendly_msg,
                                "burner_recoverable": recoverable,
                                "burner_id": burner_id if recoverable else None,
                            },
                            code=500,
                        )
                        return
                    st = panel_ref.build_status()
                    self._send_json({
                        "ok": True,
                        "deleted": fname,
                        "tx_sig": metrics.tx_signatures[0] if metrics.tx_signatures else None,
                        "fee_sol": metrics.fee_sol,
                        "used_burner": metrics.used_burner,
                        "stealth_epoch": metrics.stealth_epoch,
                        "stealth_pubkey": metrics.stealth_pubkey,
                        "files": st["files"],
                        "status": st,
                    })
                elif parsed.path == "/api/refresh":
                    import time as _t
                    sync_err = None
                    with panel_ref._sync_lock:
                        panel_ref._syncing = True
                        try:
                            try:
                                panel_ref.drive.transport.tun.probe_all(select_best=True)
                            except Exception:
                                pass
                            try:
                                lam = panel_ref.drive.transport.get_balance()
                                panel_ref._cached_balance_sol = lam / LAMPORTS_PER_SOL
                            except Exception as exc:
                                self._send_json({"ok": False, "error": f"Solana RPC did not respond: {exc}"}, code=502)
                                return
                            if not panel_ref.drive.crypto.wiped:
                                try:
                                    panel_ref.drive.sync_from_chain()
                                except Exception as exc:
                                    sync_err = str(exc)
                        finally:
                            panel_ref._syncing = False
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
                elif parsed.path == "/api/files/tags":
                    fname = str(data.get("filename") or data.get("name") or "").strip()
                    raw_tags = data.get("tags") if "tags" in data else []
                    if not fname:
                        self._send_json({"ok": False, "error": "File name is required"}, code=400)
                        return
                    try:
                        res = panel_ref.drive.set_file_tags(fname, raw_tags)
                        panel_ref.refresh_balance()
                        res["status"] = panel_ref.build_status()
                        self._send_json(res)
                    except FileNotFoundError:
                        self._send_json({"ok": False, "error": f"File not found: {fname}"}, code=404)
                    except PermissionError as exc:
                        self._send_json({"ok": False, "error": str(exc)}, code=409)
                    except Exception as exc:
                        self._send_json({"ok": False, "error": f"Tag update failed: {exc}"}, code=500)
                elif parsed.path == "/api/share":
                    fname = str(data.get("filename") or data.get("name") or "").strip()
                    recipient = str(data.get("recipient") or "").strip()
                    send_on_chain = bool(data.get("send_on_chain", False))
                    note = str(data.get("note") or "")
                    if not fname:
                        self._send_json({"ok": False, "error": "File name is required"}, code=400)
                        return
                    if not recipient:
                        self._send_json({"ok": False, "error": "Recipient Solana address is required"}, code=400)
                        return
                    try:
                        res = panel_ref.drive.share_file(
                            fname,
                            recipient,
                            send_on_chain=send_on_chain,
                            note=note,
                        )
                        if send_on_chain:
                            panel_ref.refresh_balance()
                        self._send_json(res)
                    except FileNotFoundError:
                        self._send_json({"ok": False, "error": f"File not found: {fname}"}, code=404)
                    except ValueError as exc:
                        self._send_json({"ok": False, "error": str(exc)}, code=400)
                    except PermissionError as exc:
                        self._send_json({"ok": False, "error": str(exc)}, code=403)
                    except Exception as exc:
                        self._send_json({"ok": False, "error": f"Share failed: {exc}"}, code=500)
                elif parsed.path == "/api/shares/open":
                    token = str(data.get("token") or "").strip()
                    if not token:
                        self._send_json({"ok": False, "error": "Share token is required"}, code=400)
                        return
                    try:
                        grant, raw = panel_ref.drive.decrypt_share_token(token)
                        dl_dir = _get_downloads_dir()
                        target = _unique_download_path(dl_dir, grant.filename)
                        target.write_bytes(raw)
                        self._send_json({
                            "ok": True,
                            "path": str(target),
                            "folder": str(dl_dir),
                            "filename": target.name,
                            "size": len(raw),
                            "sender": grant.sender_pubkey,
                            "note": grant.note,
                            "cid": grant.cid,
                        })
                    except ValueError as exc:
                        self._send_json({"ok": False, "error": str(exc)}, code=400)
                    except PermissionError as exc:
                        self._send_json({"ok": False, "error": str(exc)}, code=403)
                    except Exception as exc:
                        self._send_json({"ok": False, "error": f"Failed to open share: {exc}"}, code=500)
                elif parsed.path == "/api/preview":
                    fname = str(data.get("filename") or data.get("name") or "").strip()
                    if not fname:
                        self._send_json({"ok": False, "error": "File name is required"}, code=400)
                        return
                    slot_raw = data.get("slot")
                    try:
                        slot_int = int(slot_raw) if slot_raw not in (None, "") else None
                    except (TypeError, ValueError):
                        self._send_json({"ok": False, "error": "Invalid slot"}, code=400)
                        return
                    if panel_ref.drive.crypto.wiped:
                        self._send_json({"ok": False, "error": "Key was wiped from this PC — decryption unavailable"}, code=403)
                        return
                    active_meta = panel_ref.drive.list_files().get(fname.lstrip("/"))
                    if slot_int is None and active_meta and int(active_meta.get("size", 0)) > RAM_PREVIEW_MAX_BYTES:
                        self._send_json(
                            {
                                "ok": False,
                                "too_large": True,
                                "error": "File exceeds the 25 MB RAM preview limit — use Download instead.",
                            },
                            code=413,
                        )
                        return
                    try:
                        raw, _m = panel_ref.drive.read_file_at_slot(fname, slot=slot_int)
                    except FileNotFoundError:
                        self._send_json({"ok": False, "error": f"File not found: {fname}"}, code=404)
                        return
                    except PermissionError as exc:
                        self._send_json({"ok": False, "error": str(exc)}, code=403)
                        return
                    except Exception as exc:
                        self._send_json({"ok": False, "error": f"Decryption error: {exc}"}, code=500)
                        return
                    if len(raw) > RAM_PREVIEW_MAX_BYTES:
                        self._send_json(
                            {
                                "ok": False,
                                "too_large": True,
                                "error": "File exceeds the 25 MB RAM preview limit — use Download instead.",
                            },
                            code=413,
                        )
                        return
                    safe_mime, orig_mime = _safe_preview_mime(fname)
                    self.send_response(200)
                    self.send_header("Content-Type", safe_mime)
                    self.send_header("Content-Length", str(len(raw)))
                    self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
                    self.send_header("Pragma", "no-cache")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.send_header("X-Mantis-Zero-Disk", "true")
                    self.send_header("X-Mantis-Original-Mime", orig_mime)
                    self.end_headers()
                    self.wfile.write(raw)
                elif parsed.path == "/api/save-download":
                    fname = str(data.get("name") or data.get("filename") or "").strip()
                    if not fname:
                        self._send_json({"ok": False, "error": "File name is required"}, code=400)
                        return
                    slot_raw = data.get("slot")
                    try:
                        slot_int = int(slot_raw) if slot_raw not in (None, "") else None
                    except (TypeError, ValueError):
                        self._send_json({"ok": False, "error": "Invalid slot"}, code=400)
                        return
                    try:
                        raw, _m = panel_ref.drive.read_file_at_slot(fname, slot=slot_int)
                    except FileNotFoundError:
                        self._send_json({"ok": False, "error": f"File not found: {fname}"}, code=404)
                        return
                    except PermissionError as exc:
                        self._send_json({"ok": False, "error": str(exc)}, code=403)
                        return
                    except Exception as exc:
                        self._send_json({"ok": False, "error": f"Decryption error: {exc}"}, code=500)
                        return
                    try:
                        dest = _unique_download_path(_get_downloads_dir(), fname)
                        dest.write_bytes(raw)
                    except Exception as exc:
                        self._send_json({"ok": False, "error": f"Failed to save file: {exc}"}, code=500)
                        return
                    self._send_json({"ok": True, "path": str(dest), "dir": str(dest.parent), "filename": dest.name, "size": len(raw)})
                elif parsed.path == "/api/reveal-file":
                    try:
                        resolved = Path(str(data.get("path") or "")).resolve()
                        root = _get_downloads_dir().resolve()
                    except Exception:
                        self._send_json({"ok": False, "error": "Invalid path"}, code=400)
                        return
                    if not data.get("path") or root not in resolved.parents or not resolved.is_file():
                        self._send_json({"ok": False, "error": "Only files inside Downloads\\MANTIS can be revealed"}, code=403)
                        return
                    try:
                        if sys.platform == "win32":
                            if os.environ.get("MANTIS_NO_REVEAL") != "1":
                                os.startfile(str(resolved.parent))
                        elif sys.platform == "darwin":
                            import subprocess
                            subprocess.Popen(["open", "-R", str(resolved)])
                        elif os.environ.get("MANTIS_NO_REVEAL") != "1":
                            import subprocess
                            subprocess.Popen(["xdg-open", str(resolved.parent)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    except Exception as exc:
                        self._send_json({"ok": False, "error": f"Failed to open folder: {exc}"}, code=500)
                        return
                    self._send_json({"ok": True})
                elif parsed.path == "/api/network":
                    target = str(data.get("network") or "").strip().lower()
                    if target not in ("devnet", "mainnet"):
                        self._send_json({"ok": False, "error": "Invalid network (expected devnet or mainnet)"}, code=400)
                        return
                    try:
                        res = panel_ref.switch_network(target)
                    except Exception as exc:
                        self._send_json({"ok": False, "error": f"Failed to switch network: {exc}"}, code=500)
                        return
                    self._send_json(res)
                elif parsed.path == "/api/balance/refresh":
                    if not self._require_unlocked():
                        return
                    bal = panel_ref.refresh_balance()
                    sol_usd = 0.0
                    try:
                        sol_usd, _, _ = fetch_sol_usd_price()
                    except Exception:
                        sol_usd = 0.0
                    self._send_json({
                        "ok": True,
                        "balance_sol": bal,
                        "sol_usd_price": sol_usd,
                        "network": panel_ref.network,
                    })
                    return
                elif parsed.path == "/api/airdrop":
                    if panel_ref.network != "devnet":
                        self._send_json({"ok": False, "error": "Free SOL faucet is only available on Devnet"}, code=400)
                        return
                    tor_active = bool(panel_ref.privacy.settings.get("tor_enabled", False))
                    pubkey_b58 = panel_ref.drive.transport.keypair.pubkey_b58
                    try:
                        sig = panel_ref.drive.transport.request_airdrop(1_000_000_000)
                        bal = panel_ref.refresh_balance()
                        self._send_json({"ok": True, "signature": sig, "amount_sol": 1.0, "balance_sol": bal})
                    except Exception as exc:
                        msg = (
                            "Devnet faucet rate-limited this Tor exit IP. Copy your wallet address and claim 1 free SOL at https://faucet.solana.com."
                            if tor_active
                            else "Devnet faucet is busy or rate-limited. Copy your wallet address and claim 1 free SOL at https://faucet.solana.com."
                        )
                        self._send_json(
                            {
                                "ok": False,
                                "rate_limited": True,
                                "tor_active": tor_active,
                                "pubkey": pubkey_b58,
                                "faucet_url": "https://faucet.solana.com",
                                "error": msg,
                            },
                            code=502,
                        )
                elif parsed.path == "/api/custom-rpc":
                    url = str(data.get("url") or "").strip()
                    if url and not url.startswith(("https://", "http://")):
                        self._send_json({"ok": False, "error": "RPC URL must start with https://"}, code=400)
                        return
                    net = panel_ref.network
                    if url and rpc_url_network(url) not in (None, net):
                        self._send_json({"ok": False, "error": rpc_mismatch_error(url, net)}, code=400)
                        return
                    panel_ref._settings = save_settings(panel_ref.data_dir, {f"custom_rpc_{net}": url})
                    try:
                        old_tun = panel_ref.drive.transport.tun
                        nt = MantisTun(fee_mode=old_tun.fee_mode, timeout=15.0, network=net, custom_rpc_url=custom_rpc_for_network(panel_ref._settings, net))
                        nt.probe_all(select_best=True)
                        panel_ref.drive.transport.tun = nt
                    except Exception as exc:
                        self._send_json({"ok": False, "error": f"Saved, but RPC probe failed: {exc}"}, code=502)
                        return
                    self._send_json({"ok": True, "network": net, "custom_rpc_set": bool(url), "dedicated_rpc": nt.has_dedicated_rpc})
                elif parsed.path == "/api/tour-seen":
                    seen = bool(data.get("seen", True))
                    panel_ref._settings = save_settings(panel_ref.data_dir, {"tour_seen": seen})
                    self._send_json({"ok": True, "tour_seen": seen})
                elif parsed.path == "/api/probe":
                    nodes = panel_ref.drive.transport.tun.probe_all(select_best=True)
                    self._send_json({"ok": True, "nodes": nodes})
                elif parsed.path == "/api/wipe":
                    res = panel_ref.drive.wipe_zero_trace(mountpoint=panel_ref.mountpoint)
                    self._send_json({"ok": True, "wipe": res})
                else:
                    self.send_error(404)

        self._server = _LocalHTTPServer((self.host, self.port), Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return f"http://{self.host}:{self.port}"

    def stop(self) -> None:
        self.pending_burners.wipe_all()
        self.privacy.shutdown()
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
