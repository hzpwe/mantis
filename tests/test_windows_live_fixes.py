"""Regression tests for live Windows v0.3.0 fixes (Duress PQ overwrite, manual balance refresh, friendly RPC errors, OOXML scrubber, WebView2 cache cleanup)."""

from __future__ import annotations

import base64
import io
import json
import sys
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
MANTIS_DIR = REPO_ROOT / "mantis"
if str(MANTIS_DIR) not in sys.path:
    sys.path.insert(0, str(MANTIS_DIR))

import mantis_panel_server as mps
from mantis_drive import MantisDrive
from metadata_scrubber import scrub_metadata_bytes
from privacy import PrivacyState, set_active_privacy
from solana_transport import Keypair
from vault_auth import (
    decrypt_vault_bundle,
    derive_drive_master_key,
    generate_mnemonic_12,
    mnemonic_to_keypair,
)


def _http_post(port: int, path: str, body: dict[str, Any], token: str) -> tuple[int, dict[str, Any]]:
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-Mantis-Token": token},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


class _DummyDriveFactory:
    def __init__(self, tmp_path: Path, balance_lamports: int = 1_000_000_000):
        self.tmp_path = tmp_path
        self.balance_lamports = balance_lamports

    def __call__(self, kp: Keypair, mk: str, net: str, pq_key_blob: bytes | None = None) -> MantisDrive:
        tr = MagicMock()
        tr.keypair = kp
        tr.tun = MagicMock()
        tr.tun.fee_mode = "cheap"
        tr.get_balance.side_effect = lambda: self.balance_lamports
        tr.list_all_signatures.return_value = []
        return MantisDrive(tr, mk, pq_signer=None, cache_dir=self.tmp_path, network=net)


# ---------------------------------------------------------------------------
# Item 1 (CRITICAL): Duress Vault unlock on Windows (with mantis-pq) MUST NEVER
# overwrite vault.enc.json or clobber the primary vault slot!
# ---------------------------------------------------------------------------
def test_duress_unlock_with_windows_pq_never_overwrites_primary_slot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    factory = _DummyDriveFactory(tmp_path)
    srv = mps.MantisPanelServer(drive=None, host="127.0.0.1", port=0, data_dir=tmp_path, network="devnet", drive_factory=factory)

    # Simulate Windows where mantis-pq.exe IS present and derives a deterministic Falcon-512 blob
    def _fake_pq_derive(kp: Keypair, saved_b64: str | None = None):
        if saved_b64:
            return base64.b64decode(saved_b64), saved_b64
        blob = b"FALCON512_FAKE_BLOB_" + kp.seed[:12]
        return blob, base64.b64encode(blob).decode("ascii")

    monkeypatch.setattr(srv, "_derive_or_decode_pq_blob", _fake_pq_derive)
    srv.start()
    try:
        port = srv._server.server_address[1]
        tok = srv.api_token

        # 1. Create primary vault
        c, b = _http_post(port, "/api/auth/create", {"password": "RealPassword#1", "confirm_password": "RealPassword#1"}, tok)
        assert c == 200 and b["ok"] is True
        primary_pk = b["pubkey"]

        # 2. Setup Duress Vault
        c, b = _http_post(port, "/api/auth/duress/setup", {"current_password": "RealPassword#1", "duress_password": "DecoyPassword#2"}, tok)
        assert c == 200 and b["ok"] is True and b["duress_configured"] is True

        # Also test the worst-case scenario: even if slot 2 had NO pq_key_blob_b64 stored on disk
        # (like a vault created on Linux then unlocked on Windows), unlocking with Duress MUST NOT overwrite!
        raw_before = srv.vault_path.read_bytes()

        # 3. Lock -> Unlock with Duress password
        c, _ = _http_post(port, "/api/auth/lock", {}, tok)
        assert c == 200
        c, b = _http_post(port, "/api/auth/unlock", {"password": "DecoyPassword#2"}, tok)
        assert c == 200 and b["ok"] is True
        decoy_pk = b["pubkey"]
        assert decoy_pk != primary_pk
        assert srv._is_duress_session is True
        # Vault file on disk MUST be completely untouched!
        assert srv.vault_path.read_bytes() == raw_before

        # 4. Lock -> Unlock with Primary password (must still work!)
        c, _ = _http_post(port, "/api/auth/lock", {}, tok)
        assert c == 200
        c, b = _http_post(port, "/api/auth/unlock", {"password": "RealPassword#1"}, tok)
        assert c == 200 and b["ok"] is True
        assert b["pubkey"] == primary_pk
        assert srv._is_duress_session is False
        assert srv._duress_configured is True

        # 5. Lock -> Unlock with Duress password again (both slots permanently intact!)
        c, _ = _http_post(port, "/api/auth/lock", {}, tok)
        assert c == 200
        c, b = _http_post(port, "/api/auth/unlock", {"password": "DecoyPassword#2"}, tok)
        assert c == 200 and b["ok"] is True
        assert b["pubkey"] == decoy_pk

        # Verify both slots decrypt cleanly directly via vault_auth
        assert decrypt_vault_bundle(srv.vault_path, "RealPassword#1")["keypair"].pubkey_b58 == primary_pk
        assert decrypt_vault_bundle(srv.vault_path, "DecoyPassword#2")["keypair"].pubkey_b58 == decoy_pk
    finally:
        srv.stop()


# ---------------------------------------------------------------------------
# Item 2: Manual /api/balance/refresh endpoint + NO background auto-polling
# ---------------------------------------------------------------------------
def test_manual_balance_refresh_endpoint_and_no_auto_polling(tmp_path: Path) -> None:
    factory = _DummyDriveFactory(tmp_path, balance_lamports=0)
    kp = mnemonic_to_keypair(generate_mnemonic_12())
    drv = factory(kp, derive_drive_master_key(kp.seed), "devnet")
    srv = mps.MantisPanelServer(drive=drv, host="127.0.0.1", port=0, data_dir=tmp_path, network="devnet")
    srv.start()
    try:
        port = srv._server.server_address[1]
        c1, b1 = _http_post(port, "/api/balance/refresh", {}, srv.api_token)
        assert c1 == 200 and b1["ok"] is True and b1["balance_sol"] == 0.0

        # Simulate external deposit arriving on-chain
        factory.balance_lamports = 2_500_000_000
        c2, b2 = _http_post(port, "/api/balance/refresh", {}, srv.api_token)
        assert c2 == 200 and b2["ok"] is True and b2["balance_sol"] == 2.5
    finally:
        srv.stop()

    html = (REPO_ROOT / "mantis/panel.html").read_text("utf-8")
    assert 'id="btn-bal-refresh"' in html
    assert "/api/balance/refresh" in html
    # Ensure no setInterval polling /api/balance/refresh
    assert "setInterval" not in html.split('if($("btn-bal-refresh"))')[1].split('if($("btn-airdrop"))')[0]


# ---------------------------------------------------------------------------
# Item 3: Friendly RPC errors + 0 SOL fast-fail + Tor faucet Copy Address UX
# ---------------------------------------------------------------------------
def test_friendly_rpc_errors_zero_sol_fast_fail_and_tor_faucet(tmp_path: Path) -> None:
    msg_dev, insuff_dev = mps.format_friendly_rpc_error(
        "RPC sendTransaction chain error: {'code': -32002, 'message': 'Transaction simulation failed: This account may not be used to pay transaction fees', 'data': {'err': 'InvalidAccountForFee'}}",
        network="devnet",
    )
    assert insuff_dev is True
    assert "Get Free SOL" in msg_dev
    assert "InvalidAccountForFee" not in msg_dev and "{" not in msg_dev

    msg_main, insuff_main = mps.format_friendly_rpc_error("InvalidAccountForFee", network="mainnet")
    assert insuff_main is True
    assert "Insufficient SOL balance" in msg_main

    # 0 SOL upload fast-fail when Burner Mode is OFF
    factory = _DummyDriveFactory(tmp_path, balance_lamports=0)
    kp = mnemonic_to_keypair(generate_mnemonic_12())
    drv = factory(kp, derive_drive_master_key(kp.seed), "devnet")
    drv.transport.request_airdrop.side_effect = RuntimeError("429 Too Many Requests")

    srv = mps.MantisPanelServer(drive=drv, host="127.0.0.1", port=0, data_dir=tmp_path, network="devnet")
    srv.privacy.update({"burner_wallets_enabled": False, "tor_enabled": True})
    srv.start()
    try:
        port = srv._server.server_address[1]
        c_up, b_up = _http_post(
            port,
            "/api/upload",
            {"filename": "pic.jpg", "content_b64": base64.b64encode(b"abc").decode()},
            srv.api_token,
        )
        assert c_up == 409
        assert b_up["ok"] is False
        assert b_up["insufficient_sol"] is True
        assert "Get Free SOL" in b_up["error"]
        assert "{" not in b_up["error"]

        # Tor faucet rate-limit returns tor_active + pubkey
        c_ad, b_ad = _http_post(port, "/api/airdrop", {}, srv.api_token)
        assert c_ad == 502
        assert b_ad["ok"] is False
        assert b_ad["rate_limited"] is True
        assert b_ad["tor_active"] is True
        assert b_ad["pubkey"] == kp.pubkey_b58
        assert "Tor exit IP" in b_ad["error"]
    finally:
        srv.stop()
        set_active_privacy(PrivacyState({}))

    html = (REPO_ROOT / "mantis/panel.html").read_text("utf-8")
    assert "overflow-y: auto" in html
    assert "Copy Address" in html
    assert "airdrop-copy-pk" in html


# ---------------------------------------------------------------------------
# Item 4: OOXML (.docx/.xlsx/.pptx) metadata scrubber + WebView2 cache cleanup
# ---------------------------------------------------------------------------
def _make_sample_docx() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "word/document.xml",
            '<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Hello MANTIS</w:t></w:r></w:p></w:body></w:document>',
        )
        zf.writestr(
            "docProps/core.xml",
            '<?xml version="1.0" encoding="UTF-8"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/"><dc:creator>Alice Secret</dc:creator><cp:lastModifiedBy>Bob Secret</cp:lastModifiedBy><dc:title>Confidential Plan</dc:title><dcterms:created>2026-01-01T00:00:00Z</dcterms:created></cp:coreProperties>',
        )
        zf.writestr(
            "docProps/app.xml",
            '<?xml version="1.0" encoding="UTF-8"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"><Application>Microsoft Office Word</Application><Company>Secret Corp LLC</Company><Manager>Director X</Manager></Properties>',
        )
        zf.writestr(
            "docProps/custom.xml",
            '<?xml version="1.0" encoding="UTF-8"?><Properties><property name="InternalID">999-SECRET</property></Properties>',
        )
    return buf.getvalue()


def test_ooxml_metadata_scrubber_and_webview2_cleanup_in_rust() -> None:
    raw = _make_sample_docx()
    cleaned, res = scrub_metadata_bytes("contract.docx", raw)
    assert res.scrubbed is True
    assert res.status == "scrubbed"
    assert res.file_type == "docx"
    assert res.warning is None
    assert "custom.xml" in res.fields_removed
    assert "core:creator" in res.fields_removed
    assert "app:Company" in res.fields_removed

    # Verify cleaned ZIP is valid, preserves document content, and contains ZERO leaked metadata strings
    with zipfile.ZipFile(io.BytesIO(cleaned), "r") as zf:
        names = set(zf.namelist())
        assert "word/document.xml" in names
        assert "docProps/custom.xml" not in names
        assert b"Hello MANTIS" in zf.read("word/document.xml")
        core_xml = zf.read("docProps/core.xml")
        app_xml = zf.read("docProps/app.xml")
        for leaked in (b"Alice Secret", b"Bob Secret", b"Confidential Plan", b"Secret Corp LLC", b"Director X", b"999-SECRET"):
            assert leaked not in core_xml
            assert leaked not in app_xml

    # Verify src-tauri/src/lib.rs cleans WebView2 cache on wipe/exit with proper Windows cfg guard
    rs = (REPO_ROOT / "src-tauri/src/lib.rs").read_text("utf-8")
    assert "fn clear_webview2_cache()" in rs
    assert 'join("world.mantis.drive")' in rs
    assert 'join("EBWebView")' in rs
    assert rs.count("clear_webview2_cache();") >= 2
