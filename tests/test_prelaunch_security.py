"""Pre-launch security & reliability tests for MANTIS v0.2.1."""

from __future__ import annotations

import base64
import http.client
import json
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
MANTIS_DIR = REPO_ROOT / "mantis"
if str(MANTIS_DIR) not in sys.path:
    sys.path.insert(0, str(MANTIS_DIR))

from mantis_drive import MantisDrive
from mantis_panel_server import MantisPanelServer
from pq_signer import PqSigner, find_pq_binary
from shamir_recovery import recover_vault_from_shards, split_vault_recovery
from solana_transport import Keypair, SolanaDevnetTransport
from vault_auth import (
    decrypt_vault_bundle,
    derive_drive_master_key,
    derive_falcon_seed32,
    generate_mnemonic_12,
    mnemonic_to_keypair,
    save_encrypted_vault,
)


class _DummyTun:
    fee_mode = "cheap"
    has_dedicated_rpc = False

    def probe_all(self, select_best: bool = True) -> list[dict[str, Any]]:
        return []

    def status_dict(self) -> dict[str, Any]:
        return {"healthy_count": 1, "total_nodes": 1, "active_node": "mock", "nodes": []}


class _DummyTransport:
    """Offline mock transport that records balance and airdrop calls without hitting RPC."""

    def __init__(self, kp: Keypair):
        self.keypair = kp
        self.tun = _DummyTun()
        self.balance_lamports = 0
        self.airdrop_calls: list[int] = []

    def get_balance(self) -> int:
        return self.balance_lamports

    def request_airdrop(self, lamports: int = 1_000_000_000) -> str:
        self.airdrop_calls.append(lamports)
        self.balance_lamports += lamports
        return "MockAirdropSig1111111111111111111111111111111"

    def fetch_recent_memos(self, limit: int = 500) -> list[dict[str, Any]]:
        return []


def _http_req(
    port: int,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    hdrs = dict(headers or {})
    if body is not None and "Content-Type" not in hdrs:
        hdrs["Content-Type"] = "application/json"
    conn.request(method, path, body=body, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read()
    resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, resp_hdrs, raw


# ---------------------------------------------------------------------------
# 1. Deterministic 12-word recovery with a DIFFERENT master password
# ---------------------------------------------------------------------------
def test_12_word_restore_with_new_password_decrypts_original_files(tmp_path: Path) -> None:
    """Create drive with password A, encrypt file, wipe & restore on new PC with same 12 words + password B."""
    dir_a = tmp_path / "pc_a"
    dir_b = tmp_path / "pc_b"
    dir_a.mkdir()
    dir_b.mkdir()

    def make_drive_factory(data_dir: Path):
        def _factory(kp: Keypair, master_key: str, network: str) -> MantisDrive:
            return MantisDrive(_DummyTransport(kp), master_key, pq_signer=None, cache_dir=data_dir, network=network)
        return _factory

    srv_a = MantisPanelServer(port=0, data_dir=dir_a, network="devnet", drive_factory=make_drive_factory(dir_a))
    srv_a.start()
    try:
        hdrs_a = {"X-Mantis-Token": srv_a.api_token}
        code, _, raw = _http_req(
            srv_a.port,
            "POST",
            "/api/auth/create",
            headers=hdrs_a,
            body=json.dumps({"password": "OldPassword!1", "confirm_password": "OldPassword!1"}).encode(),
        )
        assert code == 200
        created = json.loads(raw)
        assert created["ok"] is True
        words = created["mnemonic"]
        assert len(words) == 12
        pubkey_a = created["pubkey"]

        # Encrypt a file using PC A's active drive crypto engine
        plaintext = b"Top-secret MANTIS file content surviving laptop loss!"
        sectors = srv_a.drive.crypto.encrypt_sectors(b"file-001", plaintext)
    finally:
        srv_a.stop()

    # Now restore on a brand-new PC (dir_b) using the same 12 words + a DIFFERENT master password
    srv_b = MantisPanelServer(port=0, data_dir=dir_b, network="devnet", drive_factory=make_drive_factory(dir_b))
    srv_b.start()
    try:
        hdrs_b = {"X-Mantis-Token": srv_b.api_token}
        code, _, raw = _http_req(
            srv_b.port,
            "POST",
            "/api/auth/restore",
            headers=hdrs_b,
            body=json.dumps({
                "mnemonic": " ".join(words),
                "password": "BrandNewPassword#99",
                "confirm_password": "BrandNewPassword#99",
            }).encode(),
        )
        assert code == 200
        restored = json.loads(raw)
        assert restored["ok"] is True
        assert restored["pubkey"] == pubkey_a

        # PC B must decrypt PC A's ciphertext cleanly!
        dec = srv_b.drive.crypto.decrypt_memo(sectors[0]); assert dec is not None; recovered_pt = dec[1].data
        assert recovered_pt == plaintext

        # Verify Shamir 3-of-5 recovery also reconstructs the exact same master key
        bundle_b = decrypt_vault_bundle(dir_b / "vault.enc.json", "BrandNewPassword#99")
        shards = split_vault_recovery(bundle_b["mnemonic"], bundle_b["drive_master_key"], threshold=3, total=5)
        rec = recover_vault_from_shards([sh["shard"] for sh in shards[:3]])
        assert rec["master_key"] == derive_drive_master_key(bundle_b["keypair"].seed)
    finally:
        srv_b.stop()


def test_legacy_vault_backward_compatibility(tmp_path: Path) -> None:
    """Legacy vaults that stored the old password as drive_master_key still unlock cleanly."""
    kp = mnemonic_to_keypair(generate_mnemonic_12())
    vp = tmp_path / "vault.enc.json"
    save_encrypted_vault(kp, "LegacyPass123", vp, network="devnet", drive_master_key="LegacyPass123")
    bundle = decrypt_vault_bundle(vp, "LegacyPass123")
    assert bundle["drive_master_key"] == "LegacyPass123"
    assert bundle["keypair"].pubkey_b58 == kp.pubkey_b58


# ---------------------------------------------------------------------------
# 2. Localhost API session token (X-Mantis-Token) + Host & Origin checks
# ---------------------------------------------------------------------------
def test_localhost_api_rejects_missing_wrong_token_and_foreign_origin_host(tmp_path: Path) -> None:
    srv = MantisPanelServer(port=0, data_dir=tmp_path, network="devnet", api_token="test-secret-token-256bit")
    srv.start()
    try:
        # Missing token -> 401
        code, _, _ = _http_req(srv.port, "GET", "/api/auth/state")
        assert code == 401

        # Wrong token -> 401
        code, _, _ = _http_req(srv.port, "GET", "/api/auth/state", headers={"X-Mantis-Token": "wrong-token"})
        assert code == 401

        # Foreign Origin -> 403 even with valid token
        code, _, _ = _http_req(
            srv.port,
            "POST",
            "/api/auth/lock",
            headers={"X-Mantis-Token": srv.api_token, "Origin": "https://evil.example"},
            body=b"{}",
        )
        assert code == 403

        # Foreign Host (DNS rebinding) -> 403 even with valid token
        code, _, _ = _http_req(
            srv.port,
            "GET",
            "/api/auth/state",
            headers={"Host": "evil.example", "X-Mantis-Token": srv.api_token},
        )
        assert code == 403

        # Foreign Host on / -> 403 (prevents leaking injected token via DNS rebinding)
        code, _, _ = _http_req(srv.port, "GET", "/", headers={"Host": "evil.example"})
        assert code == 403

        # Valid Host + valid X-Mantis-Token -> 200
        code, _, raw = _http_req(
            srv.port,
            "GET",
            "/api/auth/state",
            headers={"X-Mantis-Token": srv.api_token},
        )
        assert code == 200
        assert json.loads(raw)["ok"] is True

        # Valid Origin (tauri://localhost) + valid token -> 200
        code, _, raw = _http_req(
            srv.port,
            "POST",
            "/api/auth/lock",
            headers={"X-Mantis-Token": srv.api_token, "Origin": "tauri://localhost"},
            body=b"{}",
        )
        assert code == 200
        assert json.loads(raw)["ok"] is True

        # Root HTML injects window.__MANTIS_TOKEN__
        code, hdrs, html_raw = _http_req(srv.port, "GET", "/")
        assert code == 200
        assert hdrs.get("cache-control") == "no-store"
        assert "test-secret-token-256bit" in html_raw.decode("utf-8")
    finally:
        srv.stop()


# ---------------------------------------------------------------------------
# 3. Falcon-512 key encrypted in vault, NO plaintext file, deterministic recovery
# ---------------------------------------------------------------------------
def test_falcon512_zero_disk_plaintext_and_deterministic_recovery(tmp_path: Path) -> None:
    if find_pq_binary() is None:
        pytest.skip("mantis-pq binary not built on this machine")

    words = generate_mnemonic_12()
    kp = mnemonic_to_keypair(words)
    falcon_seed = derive_falcon_seed32(kp.seed)

    # Derive keypair twice from same 12-word seed -> identical key blob, zero files written
    signer1, blob1 = PqSigner.from_seed(falcon_seed)
    signer2, blob2 = PqSigner.from_seed(falcon_seed)
    assert blob1 == blob2

    # Sign manifest with signer1, verify with signer2 (simulating new PC recovery!)
    manifest = {"v": 1, "rev": 1, "files": {"demo.txt": {"size": 42, "sha256": "abcd"}}}
    sig_res = signer1.sign_manifest(manifest)
    ver_res = signer2.verify_manifest(manifest, sig_res.wire_sig)
    assert ver_res.valid is True

    # Tampered manifest must fail verification
    tampered = {"v": 1, "rev": 1, "files": {"demo.txt": {"size": 99, "sha256": "abcd"}}}
    assert signer2.verify_manifest(tampered, sig_res.wire_sig).valid is False

    # End-to-end via server create -> unlock -> restore on new PC: no plaintext pq-falcon512.key on disk!
    dir_a = tmp_path / "vault_a"
    dir_b = tmp_path / "vault_b"
    dir_a.mkdir()
    dir_b.mkdir()

    srv_a = MantisPanelServer(port=0, data_dir=dir_a, network="devnet")
    srv_a.start()
    try:
        hdrs = {"X-Mantis-Token": srv_a.api_token}
        code, _, raw = _http_req(
            srv_a.port,
            "POST",
            "/api/auth/create",
            headers=hdrs,
            body=json.dumps({"password": "VaultPassA1", "confirm_password": "VaultPassA1"}).encode(),
        )
        assert code == 200
        created = json.loads(raw)
        assert not (dir_a / "pq-falcon512.key").exists()
        assert srv_a.drive is not None and srv_a.drive.pq_signer is not None

        # Encrypted vault stores pq_key_blob_b64 inside AES-256-GCM ciphertext (not plaintext)
        vault_text = (dir_a / "vault.enc.json").read_text("utf-8")
        assert "pq_key_blob_b64" not in vault_text
        bundle_a = decrypt_vault_bundle(dir_a / "vault.enc.json", "VaultPassA1")
        assert len(bundle_a["pq_key_blob_b64"]) > 100

        # Sign a manifest on PC A
        sig_a = srv_a.drive.pq_signer.sign_manifest(manifest)
    finally:
        srv_a.stop()

    # Restore on PC B with a different password -> must verify PC A's Falcon-512 signature!
    srv_b = MantisPanelServer(port=0, data_dir=dir_b, network="devnet")
    srv_b.start()
    try:
        hdrs = {"X-Mantis-Token": srv_b.api_token}
        code, _, raw = _http_req(
            srv_b.port,
            "POST",
            "/api/auth/restore",
            headers=hdrs,
            body=json.dumps({
                "mnemonic": " ".join(created["mnemonic"]),
                "password": "VaultPassB2",
                "confirm_password": "VaultPassB2",
            }).encode(),
        )
        assert code == 200
        assert not (dir_b / "pq-falcon512.key").exists()
        assert srv_b.drive is not None and srv_b.drive.pq_signer is not None
        assert srv_b.drive.pq_signer.verify_manifest(manifest, sig_a.wire_sig).valid is True
    finally:
        srv_b.stop()


# ---------------------------------------------------------------------------
# 4. /api/airdrop blocked on Mainnet, works on Devnet
# ---------------------------------------------------------------------------
def test_airdrop_blocked_on_mainnet_and_works_on_devnet(tmp_path: Path) -> None:
    kp = mnemonic_to_keypair(generate_mnemonic_12())
    tr_main = _DummyTransport(kp)
    drv_main = MantisDrive(tr_main, derive_drive_master_key(kp.seed), pq_signer=None, cache_dir=tmp_path, network="mainnet")

    srv_main = MantisPanelServer(drive=drv_main, port=0, data_dir=tmp_path, network="mainnet")
    srv_main.start()
    try:
        code, _, raw = _http_req(
            srv_main.port,
            "POST",
            "/api/airdrop",
            headers={"X-Mantis-Token": srv_main.api_token},
            body=b"{}",
        )
        assert code == 400
        body = json.loads(raw)
        assert body["ok"] is False
        assert "devnet" in body["error"].lower()
        assert tr_main.airdrop_calls == []
    finally:
        srv_main.stop()

    tr_dev = _DummyTransport(kp)
    drv_dev = MantisDrive(tr_dev, derive_drive_master_key(kp.seed), pq_signer=None, cache_dir=tmp_path, network="devnet")
    srv_dev = MantisPanelServer(drive=drv_dev, port=0, data_dir=tmp_path, network="devnet")
    srv_dev.start()
    try:
        code, _, raw = _http_req(
            srv_dev.port,
            "POST",
            "/api/airdrop",
            headers={"X-Mantis-Token": srv_dev.api_token},
            body=b"{}",
        )
        assert code == 200
        body = json.loads(raw)
        assert body["ok"] is True
        assert body["amount_sol"] == 1.0
        assert body["balance_sol"] == pytest.approx(1.0)
        assert tr_dev.airdrop_calls == [1_000_000_000]
    finally:
        srv_dev.stop()
