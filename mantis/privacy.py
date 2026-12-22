"""MANTIS Privacy & Tor SOCKS5h Routing (fail-closed, zero DNS leaks)."""

from __future__ import annotations

import socket
import threading
import time
from typing import Any, Optional
from urllib.parse import urlparse

import requests

DEFAULT_TOR_PROXY_URL = "socks5h://127.0.0.1:9050"
DEFAULT_TOR_PORTS = (9050, 9150)  # Tor daemon (9050) + Tor Browser (9150)

DEFAULT_PRIVACY_SETTINGS: dict[str, Any] = {
    "tor_enabled": False,
    "tor_proxy_url": DEFAULT_TOR_PROXY_URL,
    "burner_wallets_enabled": False,
    "padding_enabled": False,
    "auto_wipe_on_exit": True,
    "strip_metadata": True,
}


class TorProxyUnavailableError(ConnectionError):
    """Raised when Anonymous Mode (Tor) is enabled but no local Tor SOCKS5 proxy is reachable."""


def normalize_socks5h_url(url: str) -> str:
    """Normalize proxy URL to socks5h:// so DNS resolution also goes through Tor (zero DNS leak)."""
    u = (url or "").strip() or DEFAULT_TOR_PROXY_URL
    low = u.lower()
    if low.startswith("socks5://"):
        return "socks5h://" + u[len("socks5://"):]
    if low.startswith("socks5h://"):
        return u
    if "://" not in u:
        return "socks5h://" + u
    parsed = urlparse(u)
    if parsed.scheme.lower() not in ("socks5h", "socks5"):
        raise ValueError("Tor proxy URL must use socks5h:// (e.g. socks5h://127.0.0.1:9050)")
    return u


def _parse_host_port(proxy_url: str) -> tuple[str, int]:
    norm = normalize_socks5h_url(proxy_url)
    parsed = urlparse(norm)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 9050
    return host, int(port)


def probe_local_tor_port(host: str = "127.0.0.1", port: int = 9050, timeout_s: float = 0.12) -> bool:
    """Fast local TCP connect probe (<120ms) to check if a Tor SOCKS5 listener is active."""
    try:
        with socket.create_connection((host, int(port)), timeout=timeout_s):
            return True
    except OSError:
        return False


def detect_local_tor_proxy(
    configured_url: str = DEFAULT_TOR_PROXY_URL,
    timeout_s: float = 0.12,
) -> tuple[Optional[str], Optional[int]]:
    """Detect a reachable local Tor SOCKS5h proxy (tries configured URL; if default 9050 is closed, checks 9150)."""
    norm = normalize_socks5h_url(configured_url)
    host, port = _parse_host_port(norm)
    if probe_local_tor_port(host, port, timeout_s=timeout_s):
        return f"socks5h://{host}:{port}", port

    # Auto-fallback to Tor Browser's default port 9150 when using the standard localhost:9050 default
    if host in ("127.0.0.1", "localhost") and port == 9050:
        if probe_local_tor_port(host, 9150, timeout_s=timeout_s):
            return f"socks5h://{host}:9150", 9150

    return None, None


def sanitize_privacy_settings(raw: Optional[dict[str, Any]]) -> dict[str, Any]:
    out = dict(DEFAULT_PRIVACY_SETTINGS)
    if not isinstance(raw, dict):
        return out
    if "tor_enabled" in raw:
        out["tor_enabled"] = bool(raw["tor_enabled"])
    if "tor_proxy_url" in raw and isinstance(raw["tor_proxy_url"], str) and raw["tor_proxy_url"].strip():
        out["tor_proxy_url"] = normalize_socks5h_url(raw["tor_proxy_url"])
    if "burner_wallets_enabled" in raw:
        out["burner_wallets_enabled"] = bool(raw["burner_wallets_enabled"])
    if "padding_enabled" in raw:
        out["padding_enabled"] = bool(raw["padding_enabled"])
    if "auto_wipe_on_exit" in raw:
        out["auto_wipe_on_exit"] = bool(raw["auto_wipe_on_exit"])
    if "strip_metadata" in raw:
        out["strip_metadata"] = bool(raw["strip_metadata"])
    return out


class PrivacyState:
    """Thread-safe runtime privacy settings and Tor SOCKS5h proxy manager."""

    def __init__(self, initial: Optional[dict[str, Any]] = None, tor_manager: Any = None):
        self._lock = threading.Lock()
        self._settings: dict[str, Any] = sanitize_privacy_settings(initial)
        self.tor_manager: Any = tor_manager
        self.last_tor_rtt_ms: Optional[float] = None
        self.last_tor_exit_ok: Optional[bool] = None
        self.last_tor_error: Optional[str] = None

    @property
    def settings(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._settings)

    @property
    def tor_enabled(self) -> bool:
        with self._lock:
            return bool(self._settings["tor_enabled"])

    @property
    def auto_wipe_on_exit(self) -> bool:
        with self._lock:
            return bool(self._settings["auto_wipe_on_exit"])

    def ensure_tor_manager(self) -> Any:
        if self.tor_manager is None:
            from tor_manager import TorManager
            self.tor_manager = TorManager()
        return self.tor_manager

    def shutdown(self) -> None:
        if self.tor_manager is not None:
            try:
                self.tor_manager.stop()
            except Exception:
                pass

    def update(self, updates: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            prev_tor = bool(self._settings["tor_enabled"])
            merged = dict(self._settings)
            merged.update(updates)
            self._settings = sanitize_privacy_settings(merged)
            new_tor = bool(self._settings["tor_enabled"])
            proxy_url = str(self._settings["tor_proxy_url"])
            if "tor_proxy_url" in updates or "tor_enabled" in updates:
                self.last_tor_error = None
                if not new_tor:
                    self.last_tor_exit_ok = None
            out = dict(self._settings)
        # Manage bundled Tor lifecycle outside lock
        if "tor_enabled" in updates:
            if new_tor:
                tm = self.ensure_tor_manager()
                st = tm.start(external_proxy_url=proxy_url)
                if st.get("last_error"):
                    with self._lock:
                        self.last_tor_error = st["last_error"]
            elif prev_tor or self.tor_manager is not None:
                if self.tor_manager is not None:
                    self.tor_manager.stop()
        return out

    def get_proxies_or_raise(self, strict_probe: bool = True) -> Optional[dict[str, str]]:
        """Return requests proxies dict when Tor is ON (fail-closed if bootstrapping or unreachable), or None when Tor is OFF."""
        cfg = self.settings
        if not cfg["tor_enabled"]:
            return None

        # 1. Check managed bundled/external TorManager first
        if self.tor_manager is not None:
            tm_st = self.tor_manager.status_dict()
            if tm_st["mode"] == "bundled":
                if tm_st["ready"] and self.tor_manager.proxy_url:
                    purl = self.tor_manager.proxy_url
                    return {"http": purl, "https": purl}
                pct = int(tm_st.get("bootstrap_pct") or 0)
                msg = f"Bundled Tor is bootstrapping ({pct}%). Requests are blocked (fail-closed) until 100%."
                with self._lock:
                    self.last_tor_exit_ok = False
                    self.last_tor_error = msg
                raise TorProxyUnavailableError(msg)
            if tm_st["mode"] == "external" and self.tor_manager.proxy_url:
                purl = self.tor_manager.proxy_url
                return {"http": purl, "https": purl}

        configured = normalize_socks5h_url(cfg["tor_proxy_url"])
        if strict_probe:
            proxy_url, _port = detect_local_tor_proxy(configured)
            if not proxy_url:
                msg = (
                    "Tor is enabled, but no local Tor SOCKS5 proxy was found on "
                    "127.0.0.1:9050 or 9150. Start Tor or Tor Browser, or disable Anonymous Mode."
                )
                with self._lock:
                    self.last_tor_exit_ok = False
                    self.last_tor_error = msg
                raise TorProxyUnavailableError(msg)
        else:
            proxy_url = configured

        return {"http": proxy_url, "https": proxy_url}

    def create_session(self, strict_probe: bool = True) -> requests.Session:
        """Build a requests.Session configured for Tor SOCKS5h (trust_env=False) when Tor is enabled."""
        proxies = self.get_proxies_or_raise(strict_probe=strict_probe)
        sess = requests.Session()
        if proxies is not None:
            sess.trust_env = False
            sess.proxies.update(proxies)
        return sess

    def test_tor_circuit(self, timeout_s: float = 12.0) -> dict[str, Any]:
        """Explicitly probe the active (bundled or external) Tor proxy and measure live circuit RTT."""
        cfg = self.settings
        proxy_url: Optional[str] = None
        port: Optional[int] = None
        if self.tor_manager is not None and self.tor_manager.proxy_url:
            proxy_url = self.tor_manager.proxy_url
            port = self.tor_manager.socks_port
        else:
            proxy_url, port = detect_local_tor_proxy(cfg["tor_proxy_url"])
        if not proxy_url:
            msg = (
                "No local Tor SOCKS5 proxy was found on 127.0.0.1:9050 or 9150. "
                "Start Tor or Tor Browser first."
            )
            with self._lock:
                self.last_tor_rtt_ms = None
                self.last_tor_exit_ok = False
                self.last_tor_error = msg
            return {
                "ok": False,
                "tor_detected": False,
                "proxy_url": None,
                "port": None,
                "rtt_ms": None,
                "is_tor": False,
                "error": msg,
            }

        sess = requests.Session()
        sess.trust_env = False
        sess.proxies.update({"http": proxy_url, "https": proxy_url})
        t0 = time.perf_counter()
        try:
            r = sess.get("https://check.torproject.org/api/ip", timeout=timeout_s)
            rtt_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            r.raise_for_status()
            body = r.json()
            is_tor = bool(body.get("IsTor", False))
            with self._lock:
                self.last_tor_rtt_ms = rtt_ms
                self.last_tor_exit_ok = is_tor
                self.last_tor_error = None if is_tor else "Connected through proxy, but exit node is not a Tor relay"
            return {
                "ok": is_tor,
                "tor_detected": True,
                "proxy_url": proxy_url,
                "port": port,
                "rtt_ms": rtt_ms,
                "is_tor": is_tor,
                "error": None if is_tor else "Proxy responded, but check.torproject.org reported IsTor=false",
            }
        except Exception as exc:
            msg = f"Tor circuit test failed via {proxy_url}: {exc}"
            with self._lock:
                self.last_tor_rtt_ms = None
                self.last_tor_exit_ok = False
                self.last_tor_error = msg
            return {
                "ok": False,
                "tor_detected": True,
                "proxy_url": proxy_url,
                "port": port,
                "rtt_ms": None,
                "is_tor": False,
                "error": msg,
            }

    def status_dict(self, probe: bool = True) -> dict[str, Any]:
        cfg = self.settings
        tm_st: dict[str, Any] = {
            "mode": "stopped",
            "running": False,
            "ready": False,
            "socks_port": None,
            "bootstrap_pct": 0,
            "bootstrap_summary": "",
            "bundled_available": False,
            "last_error": None,
        }
        if self.tor_manager is not None:
            tm_st = self.tor_manager.status_dict()
        else:
            try:
                from tor_manager import find_tor_binary
                tm_st["bundled_available"] = find_tor_binary() is not None
            except Exception:
                pass

        det_url: Optional[str] = None
        det_port: Optional[int] = None
        if tm_st["mode"] == "bundled" and tm_st["socks_port"]:
            det_port = int(tm_st["socks_port"])
            det_url = f"socks5h://127.0.0.1:{det_port}"
        elif probe:
            det_url, det_port = detect_local_tor_proxy(cfg["tor_proxy_url"])
        with self._lock:
            rtt = self.last_tor_rtt_ms
            exit_ok = self.last_tor_exit_ok
            err = self.last_tor_error or tm_st.get("last_error")
        return {
            "ok": True,
            "settings": cfg,
            "tor_detected": bool(det_url) or bool(tm_st["running"]),
            "tor_ready": bool(tm_st["ready"]) or (bool(det_url) and tm_st["mode"] != "bundled"),
            "tor_mode": tm_st["mode"] if tm_st["mode"] != "stopped" else ("external" if det_url else "stopped"),
            "bootstrap_pct": int(tm_st["bootstrap_pct"]) if tm_st["mode"] == "bundled" else (100 if det_url else 0),
            "bootstrap_summary": tm_st["bootstrap_summary"],
            "bundled_tor_available": bool(tm_st["bundled_available"]),
            "detected_proxy_url": det_url,
            "detected_port": det_port,
            "last_tor_rtt_ms": rtt,
            "last_tor_exit_ok": exit_ok,
            "last_tor_error": err,
            "capabilities": {
                "tor_enabled": "live",
                "auto_wipe_on_exit": "live",
                "padding_enabled": "live",
                "burner_wallets_enabled": "live",
                "strip_metadata": "live",
            },
        }


_ACTIVE_LOCK = threading.Lock()
_ACTIVE_PRIVACY = PrivacyState()


def get_active_privacy() -> PrivacyState:
    with _ACTIVE_LOCK:
        return _ACTIVE_PRIVACY


def set_active_privacy(state: PrivacyState) -> None:
    global _ACTIVE_PRIVACY
    with _ACTIVE_LOCK:
        _ACTIVE_PRIVACY = state
