"""Tests for MANTIS Bundled Tor Lifecycle Manager (Part A)."""

from __future__ import annotations

import io
import sys
import time
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
MANTIS_DIR = REPO_ROOT / "mantis"
if str(MANTIS_DIR) not in sys.path:
    sys.path.insert(0, str(MANTIS_DIR))

import tor_manager
from privacy import PrivacyState, TorProxyUnavailableError
from tor_manager import TorManager, find_tor_binary


class _FakeTorProc:
    """Mock subprocess.Popen emitting Tor bootstrap log lines."""

    def __init__(self, lines: list[str], delay_s: float = 0.02):
        self._lines = lines
        self._delay_s = delay_s
        self.terminated = False
        self.killed = False
        self._rc: int | None = None
        self.stdout = self._gen()

    def _gen(self):
        for ln in self._lines:
            if self.terminated or self.killed:
                break
            time.sleep(self._delay_s)
            yield ln

    def poll(self) -> int | None:
        return self._rc

    def terminate(self) -> None:
        self.terminated = True
        self._rc = 0

    def kill(self) -> None:
        self.killed = True
        self._rc = -9

    def wait(self, timeout: float | None = None) -> int:
        self._rc = 0
        return 0


def test_find_tor_binary_via_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_bin = tmp_path / "tor"
    fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setenv("MANTIS_TOR_BIN", str(fake_bin))
    assert find_tor_binary() == fake_bin


def test_tor_manager_bootstrap_parsing_fail_closed_and_cleanup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_bin = tmp_path / "tor"
    fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")

    # No external Tor running
    monkeypatch.setattr(tor_manager, "detect_local_tor_proxy", lambda url="": (None, None))

    captured_cmd: list[str] = []
    boot_lines = [
        "Dec 22 02:00:00.000 [notice] Bootstrapped 10% (conn_done): Connected to a relay\n",
        "Dec 22 02:00:01.000 [notice] Bootstrapped 55% (loading_descriptors): Loading relay descriptors\n",
        "Dec 22 02:00:02.000 [notice] Bootstrapped 100% (done): Done\n",
    ]
    fake_proc = _FakeTorProc(boot_lines, delay_s=0.08)

    def _fake_popen(cmd: list[str], **kwargs: Any):
        captured_cmd.extend(cmd)
        return fake_proc

    monkeypatch.setattr(tor_manager.subprocess, "Popen", _fake_popen)

    tm = TorManager(tor_bin=fake_bin)
    ps = PrivacyState({"tor_enabled": False}, tor_manager=tm)

    # Turning Tor ON starts bundled Tor
    ps.update({"tor_enabled": True})
    assert tm.mode == "bundled"
    assert tm.socks_port is not None
    assert "--SocksPort" in captured_cmd
    data_dir = tm._data_dir
    assert data_dir is not None and data_dir.is_dir()

    # While bootstrapping (<100%), PrivacyState MUST fail-closed!
    if tm.bootstrap_pct < 100:
        with pytest.raises(TorProxyUnavailableError, match="bootstrapping"):
            ps.get_proxies_or_raise()

    # Wait for mock bootstrap to reach 100%
    deadline = time.time() + 3.0
    while time.time() < deadline and not tm.is_ready:
        time.sleep(0.03)

    assert tm.bootstrap_pct == 100
    assert tm.is_ready is True
    assert tm.proxy_url == f"socks5h://127.0.0.1:{tm.socks_port}"

    # Once bootstrapped, PrivacyState routes through the managed socks5h:// port
    proxies = ps.get_proxies_or_raise()
    assert proxies == {"http": tm.proxy_url, "https": tm.proxy_url}

    # Turning Tor OFF terminates subprocess and deletes temp DataDirectory
    ps.update({"tor_enabled": False})
    assert fake_proc.terminated is True
    assert tm.mode == "stopped"
    assert not data_dir.exists()
