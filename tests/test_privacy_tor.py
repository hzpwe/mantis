"""Tests for MANTIS Anonymity Pack Phase 1: Privacy Settings, Tor SOCKS5h Fail-Closed Routing, Auto-Wipe on Exit."""

from __future__ import annotations

import http.client
import json
import sys
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
MANTIS_DIR = REPO_ROOT / "mantis"
if str(MANTIS_DIR) not in sys.path:
    sys.path.insert(0, str(MANTIS_DIR))

import hybrid_storage
import privacy
from mantis_drive import MantisDrive
from mantis_panel_server import MantisPanelServer
from mantis_tun import MantisTun, RpcNode
from privacy import (
    PrivacyState,
    TorProxyUnavailableError,
    detect_local_tor_proxy,
    normalize_socks5h_url,
    set_active_privacy,
)
from vault_auth import derive_drive_master_key, generate_mnemonic_12, mnemonic_to_keypair


def _http_req(
    port: int,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    hdrs = dict(headers or {})
    if body is not None and "Content-Type" not in hdrs:
        hdrs["Content-Type"] = "application/json"
    conn.request(method, path, body=body, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read()
    conn.close()
    return resp.status, raw


@pytest.fixture(autouse=True)
def _reset_global_privacy():
    set_active_privacy(PrivacyState())
    yield
    set_active_privacy(PrivacyState())


# ---------------------------------------------------------------------------
# 1. Privacy API endpoints, auth enforcement, and persistence
# ---------------------------------------------------------------------------
def test_privacy_settings_api_auth_and_persistence(tmp_path: Path) -> None:
    srv = MantisPanelServer(port=0, data_dir=tmp_path, network="devnet", api_token="priv-tok-123")
    srv.start()
    try:
        # Missing token rejected with 401
        code, _ = _http_req(srv.port, "GET", "/api/privacy/status")
        assert code == 401

        code, _ = _http_req(srv.port, "POST", "/api/privacy/settings", body=b'{"tor_enabled": true}')
        assert code == 401

        # Foreign Origin rejected with 403
        code, _ = _http_req(
            srv.port,
            "POST",
            "/api/privacy/settings",
            headers={"X-Mantis-Token": "priv-tok-123", "Origin": "https://evil.example"},
            body=b'{"tor_enabled": true}',
        )
        assert code == 403

        hdrs = {"X-Mantis-Token": "priv-tok-123"}
        code, raw = _http_req(srv.port, "GET", "/api/privacy/status", headers=hdrs)
        assert code == 200
        st = json.loads(raw)
        assert st["ok"] is True
        assert st["settings"]["tor_enabled"] is False
        assert st["settings"]["auto_wipe_on_exit"] is True
        assert st["capabilities"]["tor_enabled"] == "live"
        assert st["capabilities"]["auto_wipe_on_exit"] == "live"

        # Update settings via POST (including upgrading socks5:// -> socks5h://)
        code, raw = _http_req(
            srv.port,
            "POST",
            "/api/privacy/settings",
            headers=hdrs,
            body=json.dumps({
                "tor_enabled": True,
                "tor_proxy_url": "socks5://127.0.0.1:9150",
                "padding_enabled": True,
                "burner_wallets_enabled": True,
                "auto_wipe_on_exit": False,
            }).encode(),
        )
        assert code == 200
        st2 = json.loads(raw)
        assert st2["settings"]["tor_enabled"] is True
        assert st2["settings"]["tor_proxy_url"] == "socks5h://127.0.0.1:9150"
        assert st2["settings"]["padding_enabled"] is True
        assert st2["settings"]["burner_wallets_enabled"] is True
        assert st2["settings"]["auto_wipe_on_exit"] is False
    finally:
        srv.stop()

    # Restart server against same data_dir -> settings must persist
    srv2 = MantisPanelServer(port=0, data_dir=tmp_path, network="devnet", api_token="priv-tok-456")
    assert srv2.privacy.settings["tor_enabled"] is True
    assert srv2.privacy.settings["tor_proxy_url"] == "socks5h://127.0.0.1:9150"
    assert srv2.privacy.settings["auto_wipe_on_exit"] is False


# ---------------------------------------------------------------------------
# 2. Fail-closed behavior when Tor is enabled and proxy is unreachable
# ---------------------------------------------------------------------------
def test_tor_fail_closed_blocks_direct_solana_rpc_and_irys(monkeypatch: pytest.MonkeyPatch) -> None:
    # Simulate closed Tor ports (neither 9050 nor 9150 listening)
    monkeypatch.setattr(privacy, "probe_local_tor_port", lambda host="127.0.0.1", port=9050, timeout_s=0.12: False)

    ps = PrivacyState({"tor_enabled": True})
    set_active_privacy(ps)

    # Solana RPC via MantisTun must raise TorProxyUnavailableError and NEVER call session.post
    tun = MantisTun(nodes=[RpcNode(name="Test RPC", url="https://api.devnet.solana.com")])
    post_spy = MagicMock(side_effect=AssertionError("Direct clearnet RPC call leaked while Tor was enabled!"))
    tun.session.post = post_spy

    with pytest.raises(TorProxyUnavailableError, match="9050 or 9150"):
        tun.rpc_call("getSlot", [{"commitment": "confirmed"}])
    assert post_spy.call_count == 0

    # Irys/Arweave via hybrid_storage._privacy_request must also fail-closed
    with pytest.raises(TorProxyUnavailableError, match="9050 or 9150"):
        hybrid_storage._privacy_request("GET", "https://devnet.irys.xyz/info", timeout=5.0)


# ---------------------------------------------------------------------------
# 3. SOCKS5h proxy routing (remote DNS through Tor) for Solana RPC & Irys
# ---------------------------------------------------------------------------
def test_socks5h_used_for_solana_rpc_and_irys(monkeypatch: pytest.MonkeyPatch) -> None:
    assert normalize_socks5h_url("socks5://127.0.0.1:9050") == "socks5h://127.0.0.1:9050"
    assert normalize_socks5h_url("127.0.0.1:9050") == "socks5h://127.0.0.1:9050"

    monkeypatch.setattr(privacy, "probe_local_tor_port", lambda host="127.0.0.1", port=9050, timeout_s=0.12: port == 9050)
    ps = PrivacyState({"tor_enabled": True, "tor_proxy_url": "socks5://127.0.0.1:9050"})
    set_active_privacy(ps)

    # Check MantisTun passes socks5h:// proxies and disables trust_env
    tun = MantisTun(nodes=[RpcNode(name="Test RPC", url="https://api.devnet.solana.com")])
    fake_resp = MagicMock()
    fake_resp.status_code = 200
    fake_resp.json.return_value = {"jsonrpc": "2.0", "id": 1, "result": 123456}
    captured: dict[str, Any] = {}

    def _fake_post(url, json=None, timeout=None, proxies=None):
        captured["proxies"] = proxies
        captured["trust_env"] = tun.session.trust_env
        return fake_resp

    tun.session.post = _fake_post
    slot = tun.rpc_call("getSlot", [{"commitment": "confirmed"}])
    assert slot == 123456
    assert captured["proxies"] == {"http": "socks5h://127.0.0.1:9050", "https": "socks5h://127.0.0.1:9050"}
    assert captured["trust_env"] is False

    # Check hybrid_storage session also uses socks5h:// and trust_env=False
    sess = ps.create_session(strict_probe=True)
    assert sess.trust_env is False
    assert sess.proxies["http"] == "socks5h://127.0.0.1:9050"
    assert sess.proxies["https"] == "socks5h://127.0.0.1:9050"


# ---------------------------------------------------------------------------
# 4. Auto-detection of Tor port 9050 vs Tor Browser port 9150
# ---------------------------------------------------------------------------
def test_auto_detect_tor_port_9050_vs_9150(monkeypatch: pytest.MonkeyPatch) -> None:
    # Case A: 9050 open -> picks 9050
    monkeypatch.setattr(privacy, "probe_local_tor_port", lambda host="127.0.0.1", port=9050, timeout_s=0.12: port == 9050)
    url, port = detect_local_tor_proxy("socks5h://127.0.0.1:9050")
    assert url == "socks5h://127.0.0.1:9050"
    assert port == 9050

    # Case B: 9050 closed, 9150 (Tor Browser) open -> auto-detects 9150
    monkeypatch.setattr(privacy, "probe_local_tor_port", lambda host="127.0.0.1", port=9050, timeout_s=0.12: port == 9150)
    url, port = detect_local_tor_proxy("socks5h://127.0.0.1:9050")
    assert url == "socks5h://127.0.0.1:9150"
    assert port == 9150

    # Case C: both closed -> (None, None)
    monkeypatch.setattr(privacy, "probe_local_tor_port", lambda host="127.0.0.1", port=9050, timeout_s=0.12: False)
    url, port = detect_local_tor_proxy("socks5h://127.0.0.1:9050")
    assert url is None
    assert port is None


# ---------------------------------------------------------------------------
# 5. auto_wipe_on_exit toggle controls POST /api/wipe-on-exit
# ---------------------------------------------------------------------------
def test_auto_wipe_on_exit_toggle_controls_exit_wipe(tmp_path: Path) -> None:
    kp = mnemonic_to_keypair(generate_mnemonic_12())

    class _MinTransport:
        keypair = kp
        tun = MagicMock()

    drv = MantisDrive(_MinTransport(), derive_drive_master_key(kp.seed), pq_signer=None, cache_dir=tmp_path, network="devnet")
    srv = MantisPanelServer(drive=drv, port=0, data_dir=tmp_path, network="devnet", api_token="wipe-tok")
    srv.start()
    try:
        hdrs = {"X-Mantis-Token": "wipe-tok"}

        # Disable auto_wipe_on_exit -> /api/wipe-on-exit must skip wiping
        code, _ = _http_req(srv.port, "POST", "/api/privacy/settings", headers=hdrs, body=b'{"auto_wipe_on_exit": false}')
        assert code == 200

        code, raw = _http_req(srv.port, "POST", "/api/wipe-on-exit", headers=hdrs, body=b"{}")
        assert code == 200
        res = json.loads(raw)
        assert res["wiped"] is False
        assert res.get("skipped") is True
        assert drv.crypto.wiped is False

        # Enable auto_wipe_on_exit -> /api/wipe-on-exit must wipe RAM keys
        code, _ = _http_req(srv.port, "POST", "/api/privacy/settings", headers=hdrs, body=b'{"auto_wipe_on_exit": true}')
        assert code == 200

        code, raw = _http_req(srv.port, "POST", "/api/wipe-on-exit", headers=hdrs, body=b"{}")
        assert code == 200
        res2 = json.loads(raw)
        assert res2["wiped"] is True
        assert drv.crypto.wiped is True
    finally:
        srv.stop()
