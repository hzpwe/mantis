"""MANTIS Bundled Tor Lifecycle Manager (zero user setup, ephemeral SocksPort & DataDirectory)."""

from __future__ import annotations

import atexit
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any, Optional

from privacy import detect_local_tor_proxy

_BOOTSTRAP_RE = re.compile(r"Bootstrapped\s+(\d+)%(?:\s+\([^)]+\))?:\s*(.+)")


def find_tor_binary(platform: Optional[str] = None) -> Optional[Path]:
    """Locate bundled Tor binary: MANTIS_TOR_BIN -> app/tor/tor(.exe) -> PATH fallback."""
    env_bin = os.environ.get("MANTIS_TOR_BIN", "").strip()
    if env_bin:
        p = Path(env_bin)
        if p.is_file():
            return p

    plat = platform or sys.platform
    exe_name = "tor.exe" if plat == "win32" else "tor"
    candidates: list[Path] = []

    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        mp = Path(meipass)
        candidates.extend([mp / "tor" / exe_name, mp / "resources" / "tor" / exe_name, mp / exe_name])

    here = Path(__file__).resolve().parent
    exe_dir = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else here
    for root in (exe_dir, exe_dir.parent, here, here.parent):
        candidates.extend([
            root / "tor" / exe_name,
            root / "resources" / "tor" / exe_name,
            root / "src-tauri" / "resources" / "tor" / exe_name,
        ])

    for cand in candidates:
        if cand.is_file():
            return cand

    which = shutil.which("tor")
    if which:
        return Path(which)
    return None


def _bundled_tor_env(tor_bin: Path) -> dict[str, str]:
    """Environment for the bundled Linux Tor: its own libevent/OpenSSL sit next to the binary.

    The PyInstaller backend puts its unpacked folder first in LD_LIBRARY_PATH, so without this Tor either
    does not find libevent or loads the wrong OpenSSL. A system Tor (no libraries next to it) gets the
    original search path back.
    """
    env = dict(os.environ)
    original = env.pop("LD_LIBRARY_PATH_ORIG", None)
    if original is not None:
        env["LD_LIBRARY_PATH"] = original
    elif getattr(sys, "frozen", False):
        env.pop("LD_LIBRARY_PATH", None)
    tor_dir = Path(tor_bin).resolve().parent
    if any(tor_dir.glob("libevent*.so*")):
        rest = env.get("LD_LIBRARY_PATH", "")
        env["LD_LIBRARY_PATH"] = str(tor_dir) + (os.pathsep + rest if rest else "")
    return env


def _pick_free_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class TorManager:
    """Manages an embedded Tor subprocess with isolated temp DataDirectory and live bootstrap tracking."""

    def __init__(self, tor_bin: Optional[Path] = None):
        self._lock = threading.Lock()
        self._explicit_bin = Path(tor_bin) if tor_bin is not None else None
        self._proc: Optional[subprocess.Popen[str]] = None
        self._data_dir: Optional[Path] = None
        self._reader_thread: Optional[threading.Thread] = None
        self.mode: str = "stopped"  # "stopped" | "external" | "bundled" | "error"
        self.socks_port: Optional[int] = None
        self.bootstrap_pct: int = 0
        self.bootstrap_summary: str = ""
        self.last_error: Optional[str] = None
        atexit.register(self.stop)

    @property
    def is_ready(self) -> bool:
        with self._lock:
            if self.mode == "external" and self.socks_port is not None:
                return True
            if self.mode == "bundled" and self._proc is not None and self._proc.poll() is None:
                return self.bootstrap_pct >= 100 and self.socks_port is not None
            return False

    @property
    def proxy_url(self) -> Optional[str]:
        with self._lock:
            if self.socks_port is None:
                return None
            if self.mode == "external":
                return f"socks5h://127.0.0.1:{self.socks_port}"
            if self.mode == "bundled" and self.bootstrap_pct >= 100 and self._proc is not None and self._proc.poll() is None:
                return f"socks5h://127.0.0.1:{self.socks_port}"
            return None

    def resolve_binary(self) -> Optional[Path]:
        if self._explicit_bin is not None:
            return self._explicit_bin if self._explicit_bin.is_file() else None
        return find_tor_binary()

    def start(self, external_proxy_url: str = "socks5h://127.0.0.1:9050") -> dict[str, Any]:
        """Use an existing local Tor proxy if running, else spawn the bundled Tor binary."""
        with self._lock:
            # Already running and alive
            if self.mode == "bundled" and self._proc is not None and self._proc.poll() is None:
                return self._status_unlocked()

            # 1. Check if user already runs Tor (9050) or Tor Browser (9150)
            ext_url, ext_port = detect_local_tor_proxy(external_proxy_url)
            if ext_url and ext_port:
                self.mode = "external"
                self.socks_port = ext_port
                self.bootstrap_pct = 100
                self.bootstrap_summary = f"External Tor :{ext_port}"
                self.last_error = None
                return self._status_unlocked()

            # 2. Otherwise locate & spawn bundled Tor binary
            tor_bin = self.resolve_binary()
            if tor_bin is None:
                self.mode = "error"
                self.socks_port = None
                self.bootstrap_pct = 0
                self.bootstrap_summary = ""
                self.last_error = (
                    "Bundled Tor binary not found and no local Tor proxy is listening on 9050/9150. "
                    "Use a MANTIS app build (includes Tor) or start Tor Browser."
                )
                return self._status_unlocked()

            port = _pick_free_local_port()
            data_dir = Path(tempfile.mkdtemp(prefix="mantis-tor-"))
            cmd = [
                str(tor_bin),
                "--SocksPort",
                f"127.0.0.1:{port}",
                "--DataDirectory",
                str(data_dir),
                "--Log",
                "notice stdout",
                "--AvoidDiskWrites",
                "1",
            ]
            kwargs: dict[str, Any] = {
                "stdout": subprocess.PIPE,
                "stderr": subprocess.STDOUT,
                "text": True,
                "bufsize": 1,
            }
            if sys.platform == "win32":
                kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            elif sys.platform.startswith("linux"):
                kwargs["env"] = _bundled_tor_env(tor_bin)

            try:
                proc = subprocess.Popen(cmd, **kwargs)
            except Exception as exc:
                shutil.rmtree(data_dir, ignore_errors=True)
                self.mode = "error"
                self.socks_port = None
                self.bootstrap_pct = 0
                self.last_error = f"Failed to start bundled Tor: {exc}"
                return self._status_unlocked()

            self._proc = proc
            self._data_dir = data_dir
            self.mode = "bundled"
            self.socks_port = port
            self.bootstrap_pct = 0
            self.bootstrap_summary = "Starting Tor…"
            self.last_error = None

            t = threading.Thread(target=self._read_stdout_loop, args=(proc,), daemon=True)
            self._reader_thread = t
            t.start()
            return self._status_unlocked()

    def _read_stdout_loop(self, proc: subprocess.Popen[str]) -> None:
        stream = proc.stdout
        if stream is None:
            return
        try:
            for line in stream:
                m = _BOOTSTRAP_RE.search(line)
                if m:
                    pct = max(0, min(100, int(m.group(1))))
                    summary = m.group(2).strip()
                    with self._lock:
                        if self._proc is proc:
                            self.bootstrap_pct = pct
                            self.bootstrap_summary = summary
                            if pct >= 100:
                                self.last_error = None
        except Exception:
            pass
        finally:
            rc = proc.poll()
            with self._lock:
                if self._proc is proc and rc not in (None, 0):
                    self.mode = "error"
                    self.bootstrap_pct = 0
                    self.last_error = f"Bundled Tor exited unexpectedly (code {rc})"

    def stop(self) -> None:
        """Terminate managed Tor process and securely remove its temporary DataDirectory."""
        with self._lock:
            proc = self._proc
            data_dir = self._data_dir
            self._proc = None
            self._data_dir = None
            self.mode = "stopped"
            self.socks_port = None
            self.bootstrap_pct = 0
            self.bootstrap_summary = ""
            self.last_error = None

        if proc is not None:
            try:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3.0)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=2.0)
            except Exception:
                pass
            try:
                if proc.stdout is not None:
                    proc.stdout.close()
            except Exception:
                pass

        if data_dir is not None and data_dir.exists():
            shutil.rmtree(data_dir, ignore_errors=True)

    def _status_unlocked(self) -> dict[str, Any]:
        bundled_bin = self.resolve_binary()
        running = (
            self.mode == "external"
            or (self.mode == "bundled" and self._proc is not None and self._proc.poll() is None)
        )
        return {
            "mode": self.mode,
            "running": running,
            "ready": (self.mode == "external") or (running and self.bootstrap_pct >= 100),
            "socks_port": self.socks_port,
            "bootstrap_pct": self.bootstrap_pct,
            "bootstrap_summary": self.bootstrap_summary,
            "bundled_available": bundled_bin is not None,
            "last_error": self.last_error,
        }

    def status_dict(self) -> dict[str, Any]:
        with self._lock:
            return self._status_unlocked()
