"""Tests for MANTIS True Plausible Deniability Duress Vault (Feature 1)."""

from __future__ import annotations

import base64
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

REPO_ROOT = Path(__file__).resolve().parent.parent
MANTIS_DIR = REPO_ROOT / "mantis"
if str(MANTIS_DIR) not in sys.path:
    sys.path.insert(0, str(MANTIS_DIR))

import mantis_panel_server as mps
from vault_auth import (
    SCRYPT_N,
    SCRYPT_P,
    SCRYPT_R,
    VAULT_AAD,
    VAULT_SLOT_BLOCK_SIZE,
    _derive_vault_key,
    decrypt_vault_bundle,
    derive_drive_master_key,
    generate_mnemonic_12,
    mnemonic_to_keypair,
    remove_duress_vault,
    save_encrypted_vault,
    setup_duress_vault,
)


def test_two_slot_indistinguishable_structure_no_duress_flag_on_disk(tmp_path: Path) -> None:
    vp = tmp_path / "vault.enc.json"
    m12 = generate_mnemonic_12()
    kp = mnemonic_to_keypair(m12)

    # Save primary-only vault (slot 2 = random noise)
    save_encrypted_vault(kp, "RealPass#111", vp, mnemonic=m12)
    raw_before = vp.read_text("utf-8")
    doc_before = json.loads(raw_before)
    assert doc_before["v"] == 3
    assert len(doc_before["slots"]) == 2
    assert "duress" not in raw_before.lower()
    assert "decoy" not in raw_before.lower()
    # Both slots have IDENTICAL schema and IDENTICAL ciphertext byte length!
    for sl in doc_before["slots"]:
        assert set(sl.keys()) == {"kdf", "n", "r", "p", "salt_b64", "nonce_b64", "ciphertext_b64"}
        assert len(base64.b64decode(sl["salt_b64"])) == 16
        assert len(base64.b64decode(sl["nonce_b64"])) == 12
        assert len(base64.b64decode(sl["ciphertext_b64"])) == VAULT_SLOT_BLOCK_SIZE + 16

    # Reject identical duress password
    with pytest.raises(ValueError, match="different"):
        setup_duress_vault(vp, "RealPass#111", "RealPass#111")

    # Configure real Duress Vault
    res = setup_duress_vault(vp, "RealPass#111", "DecoyPass#222")
    assert res["ok"] is True and res["duress_configured"] is True

    raw_after = vp.read_text("utf-8")
    doc_after = json.loads(raw_after)
    assert doc_after["v"] == 3
    assert len(doc_after["slots"]) == 2
    assert "duress" not in raw_after.lower()
    assert "decoy" not in raw_after.lower()
    # File size & slot ciphertext sizes remain IDENTICAL!
    assert len(raw_after) == len(raw_before)
    for sl in doc_after["slots"]:
        assert len(base64.b64decode(sl["ciphertext_b64"])) == VAULT_SLOT_BLOCK_SIZE + 16

    # Real password unlocks real vault with duress_configured=True
    b_real = decrypt_vault_bundle(vp, "RealPass#111")
    assert b_real["keypair"].pubkey_b58 == kp.pubkey_b58
    assert b_real["is_duress"] is False
    assert b_real["duress_configured"] is True

    # Duress password unlocks completely separate decoy vault with duress_configured=False (plausible deniability!)
    b_decoy = decrypt_vault_bundle(vp, "DecoyPass#222")
    assert b_decoy["keypair"].pubkey_b58 == res["decoy_pubkey"]
    assert b_decoy["keypair"].pubkey_b58 != kp.pubkey_b58
    assert b_decoy["is_duress"] is True
    assert b_decoy["duress_configured"] is False

    # Wrong password fails cleanly
    with pytest.raises(ValueError, match="Incorrect master password"):
        decrypt_vault_bundle(vp, "TotallyWrong#999")

    # Remove duress vault overwrites decoy slot with random noise; old duress password stops working!
    rem = remove_duress_vault(vp, "RealPass#111")
    assert rem["ok"] is True and rem["duress_configured"] is False
    assert len(vp.read_text("utf-8")) == len(raw_before)
    with pytest.raises(ValueError, match="Incorrect master password"):
        decrypt_vault_bundle(vp, "DecoyPass#222")
    b_real_after = decrypt_vault_bundle(vp, "RealPass#111")
    assert b_real_after["keypair"].pubkey_b58 == kp.pubkey_b58
    assert b_real_after["duress_configured"] is False


def test_legacy_v1_single_slot_vault_unlocks_and_migrates_to_duress_v3(tmp_path: Path) -> None:
    vp = tmp_path / "vault.enc.json"
    m12 = generate_mnemonic_12()
    kp = mnemonic_to_keypair(m12)
    mk = derive_drive_master_key(kp.seed)

    # Hand-craft legacy v1 single-slot vault.enc.json
    salt, nonce = os.urandom(16), os.urandom(12)
    key = _derive_vault_key("LegacyPass#1", salt)
    inner = json.dumps({"v": 2, "seed_b64": base64.b64encode(kp.seed).decode("ascii"), "drive_master_key": mk, "mnemonic": m12}).encode("utf-8")
    ct = AESGCM(key).encrypt(nonce, inner, VAULT_AAD)
    vp.write_text(json.dumps({
        "v": 1, "kdf": "scrypt", "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P,
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
        "pubkey": kp.pubkey_b58, "network": "devnet",
    }), encoding="utf-8")

    b_leg = decrypt_vault_bundle(vp, "LegacyPass#1")
    assert b_leg["keypair"].pubkey_b58 == kp.pubkey_b58
    assert b_leg["is_duress"] is False

    # Migrates seamlessly to v3 2-slot on setup_duress_vault
    setup_duress_vault(vp, "LegacyPass#1", "NewDecoy#2")
    assert json.loads(vp.read_text("utf-8"))["v"] == 3
    assert decrypt_vault_bundle(vp, "LegacyPass#1")["keypair"].pubkey_b58 == kp.pubkey_b58
    assert decrypt_vault_bundle(vp, "NewDecoy#2")["is_duress"] is True


def test_panel_api_plausible_deniability_in_decoy_session(tmp_path: Path) -> None:
    def _mock_factory(kp, mk, net, pq_blob=None):
        drv = MagicMock()
        drv.crypto.wiped = False
        drv.transport.keypair = kp
        drv.network = net
        return drv

    panel = mps.MantisPanelServer(
        port=0,
        data_dir=tmp_path,
        api_token="dur-api-tok",
        drive_factory=_mock_factory,
    )
    panel.start()

    def _req(method: str, path: str, body: dict | None = None):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(
            f"http://127.0.0.1:{panel.port}{path}",
            data=data,
            headers={"Content-Type": "application/json", "X-Mantis-Token": "dur-api-tok"},
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8"))

    try:
        c, created = _req("POST", "/api/auth/create", {"password": "RealVault#1", "confirm_password": "RealVault#1"})
        assert c == 200 and created["ok"] is True
        real_pk = created["pubkey"]

        # Set up Duress Vault
        c, setup = _req("POST", "/api/auth/duress/setup", {"current_password": "RealVault#1", "duress_password": "DecoyVault#2"})
        assert c == 200 and setup["duress_configured"] is True

        # In real session: privacy/status & auth/state report duress_configured=True
        _, ps_real = _req("GET", "/api/privacy/status")
        _, as_real = _req("GET", "/api/auth/state")
        assert ps_real["duress_configured"] is True
        assert as_real["duress_configured"] is True

        # Lock and unlock with DECOY password
        _req("POST", "/api/auth/lock", {})
        c, unl_decoy = _req("POST", "/api/auth/unlock", {"password": "DecoyVault#2"})
        assert c == 200 and unl_decoy["ok"] is True
        assert unl_decoy["pubkey"] != real_pk

        # Strict Plausible Deniability: decoy session MUST report duress_configured=False everywhere!
        _, ps_decoy = _req("GET", "/api/privacy/status")
        _, as_decoy = _req("GET", "/api/auth/state")
        assert ps_decoy["duress_configured"] is False
        assert as_decoy["duress_configured"] is False
    finally:
        panel.stop()
