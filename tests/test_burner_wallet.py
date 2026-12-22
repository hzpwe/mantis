"""Tests for MANTIS One-Time Burner Upload Wallets (Part C / Phase 3)."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
MANTIS_DIR = REPO_ROOT / "mantis"
if str(MANTIS_DIR) not in sys.path:
    sys.path.insert(0, str(MANTIS_DIR))

import burner_wallet
import stealth_chain
import mantis_drive
from burner_wallet import BurnerWallet, PendingBurnerStore, prepare_burner_transport
from mantis_drive import MantisDrive
from privacy import PrivacyState, set_active_privacy
from vault_auth import derive_drive_master_key, generate_mnemonic_12, mnemonic_to_keypair


def test_burner_wallet_ram_only_and_wipe_zeroes_seed() -> None:
    bw = BurnerWallet()
    kp = bw.require_keypair()
    assert len(kp.seed) == 32
    assert any(b != 0 for b in bw._seed_buf)

    ok = bw.wipe()
    assert ok is True
    assert bw.wiped is True
    assert bw.keypair is None
    assert all(b == 0 for b in bw._seed_buf)
    with pytest.raises(PermissionError):
        bw.require_keypair()


def test_devnet_burner_upload_uses_burner_keypair_wipes_in_finally_and_decrypts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    main_kp = mnemonic_to_keypair(generate_mnemonic_12())
    tx_store: dict[str, tuple[str, str, int, int]] = {}
    sig_counter = [0]

    def _record_memos(sender_pk: str, memos: list[str]):
        out = []
        for m in memos:
            sig_counter[0] += 1
            sig = f"Sig{sig_counter[0]}_{sender_pk[:6]}"
            tx_store[sig] = (sig, m, 5000, 1000 + sig_counter[0])
            out.append((sig, len(m)))
        return out

    class _MockMainTransport:
        def __init__(self, kp):
            self.keypair = kp
            self.tun = MagicMock()
            self.tun.fee_mode = "cheap"
            self.sent_by: list[str] = []

        def send_memos_parallel(self, memos, progress_cb=None):
            self.sent_by.append(self.keypair.pubkey_b58)
            return _record_memos(self.keypair.pubkey_b58, memos)

        def fetch_memos_parallel(self, sigs):
            return [tx_store[s] for s in sigs]

    burner_senders: list[str] = []
    airdrop_targets: list[str] = []

    class _MockBurnerTransport:
        def __init__(self, kp, tun=None):
            self.keypair = kp
            self.tun = tun
            self._bal = 0

        def get_balance(self) -> int:
            return self._bal

        def request_airdrop(self, lamports: int = 1_000_000_000) -> str:
            airdrop_targets.append(self.keypair.pubkey_b58)
            self._bal += lamports
            return "DevnetBurnerAirdropSig"

        def send_memos_parallel(self, memos, progress_cb=None):
            burner_senders.append(self.keypair.pubkey_b58)
            return _record_memos(self.keypair.pubkey_b58, memos)

    monkeypatch.setattr(burner_wallet, "SolanaDevnetTransport", _MockBurnerTransport)
    monkeypatch.setattr(stealth_chain, "SolanaDevnetTransport", _MockBurnerTransport)

    main_tr = _MockMainTransport(main_kp)
    drv = MantisDrive(main_tr, derive_drive_master_key(main_kp.seed), pq_signer=None, cache_dir=tmp_path, network="devnet")
    bw = BurnerWallet()
    burner_pk = bw.pubkey_b58
    assert burner_pk != main_kp.pubkey_b58

    payload = b"Burner-uploaded secret file with padding!"
    try:
        set_active_privacy(PrivacyState({"burner_wallets_enabled": True, "padding_enabled": True}))
        m = drv.write_file("anon.txt", payload, storage_mode="inline", burner_wallet=bw)
        assert m.used_burner is True
        assert m.burner_key_wiped is True
        assert bw.wiped is True
        assert all(b == 0 for b in bw._seed_buf)

        # File chunks were sent by the BURNER wallet (NOT main wallet) and funded via Devnet airdrop!
        assert burner_senders[0] == burner_pk
        assert burner_pk in airdrop_targets
        assert m.stealth_epoch == 0

        # Reading with bypass_cache=True decrypts the burner-uploaded sectors and unpads back to exact bytes!
        recovered, _ = drv.read_file("anon.txt", bypass_cache=True)
        assert recovered == payload
    finally:
        set_active_privacy(PrivacyState())


def test_burner_key_wiped_even_on_upload_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    main_kp = mnemonic_to_keypair(generate_mnemonic_12())
    main_tr = MagicMock()
    main_tr.keypair = main_kp
    main_tr.tun = MagicMock()
    main_tr.tun.fee_mode = "cheap"

    def _boom(*args, **kwargs):
        raise RuntimeError("Simulated Devnet faucet failure")

    monkeypatch.setattr(mantis_drive, "prepare_burner_transport", _boom)

    drv = MantisDrive(main_tr, derive_drive_master_key(main_kp.seed), pq_signer=None, cache_dir=tmp_path, network="devnet")
    bw = BurnerWallet()
    with pytest.raises(RuntimeError, match="Simulated Devnet faucet failure"):
        drv.write_file("fail.txt", b"data", storage_mode="inline", use_burner=True, burner_wallet=bw)
    # Key MUST still be wiped in finally block!
    assert bw.wiped is True
    assert all(b == 0 for b in bw._seed_buf)


def test_mainnet_refuses_silent_main_to_burner_funding(monkeypatch: pytest.MonkeyPatch) -> None:
    main_tr = MagicMock()
    main_tr.tun = MagicMock()
    bw = BurnerWallet()

    class _ZeroBalMainnetTransport:
        def __init__(self, kp, tun=None):
            self.keypair = kp
            self.tun = tun

        def get_balance(self) -> int:
            return 0

    monkeypatch.setattr(burner_wallet, "SolanaDevnetTransport", _ZeroBalMainnetTransport)

    # Without explicit allow_main_wallet_funding=True, MUST raise PermissionError and NEVER call transfer_sol
    with pytest.raises(PermissionError, match="external source"):
        prepare_burner_transport(main_tr, bw, network="mainnet", required_lamports=5_000_000, allow_main_wallet_funding=False)
    assert main_tr.transfer_sol.call_count == 0

    # With explicit allow_main_wallet_funding=True, transfers SOL and returns burner transport
    tr_out = prepare_burner_transport(main_tr, bw, network="mainnet", required_lamports=5_000_000, allow_main_wallet_funding=True)
    assert main_tr.transfer_sol.call_count == 1
    assert tr_out.keypair.pubkey_b58 == bw.pubkey_b58
    bw.wipe()


def test_mainnet_burner_qr_prepare_status_cancel_and_single_deposit_upload(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import base64
    import json
    import urllib.error
    import urllib.request
    import mantis_panel_server as mps

    main_kp = mnemonic_to_keypair(generate_mnemonic_12())
    balances: dict[str, int] = {}
    transfers: list[tuple[str, str, int]] = []
    tx_store: dict[str, tuple[str, str, int, int]] = {}
    sig_n = [0]

    class _FakeTun:
        fee_mode = "cheap"
        def status_dict(self):
            return {"active_node": "mainnet-rpc", "latency_ms": 25, "fee_mode": "cheap", "nodes": []}

    class _FakeMainnetTransport:
        def __init__(self, kp, tun=None):
            self.keypair = kp
            self.tun = tun or _FakeTun()

        def get_balance(self) -> int:
            return int(balances.get(self.keypair.pubkey_b58, 0))

        def transfer_sol(self, dest_pk: str, lamports: int) -> str:
            transfers.append((self.keypair.pubkey_b58, dest_pk, lamports))
            balances[dest_pk] = balances.get(dest_pk, 0) + lamports
            return "TransferSig"

        def send_memos_parallel(self, memos, progress_cb=None):
            out = []
            for m in memos:
                sig_n[0] += 1
                sig = f"MnSig{sig_n[0]}"
                tx_store[sig] = (sig, m, 5000, 20000 + sig_n[0])
                out.append((sig, len(m)))
            return out

        def fetch_memos_parallel(self, sigs, on_batch_cb=None):
            return [tx_store[s] for s in sigs if s in tx_store]

    monkeypatch.setattr(burner_wallet, "SolanaDevnetTransport", _FakeMainnetTransport)
    monkeypatch.setattr(stealth_chain, "SolanaDevnetTransport", _FakeMainnetTransport)
    monkeypatch.setattr(mps, "SolanaDevnetTransport", _FakeMainnetTransport)

    main_tr = _FakeMainnetTransport(main_kp)
    drv = MantisDrive(main_tr, derive_drive_master_key(main_kp.seed), pq_signer=None, cache_dir=tmp_path / "cache", network="mainnet")

    panel = mps.MantisPanelServer(port=0, data_dir=tmp_path / "data", api_token="bqr-test-tok", network="mainnet")
    panel.drive = drv
    panel._unlocked = True
    panel.privacy.update({"burner_wallets_enabled": True, "padding_enabled": False})
    panel.start()

    def _post(path: str, body: dict):
        req = urllib.request.Request(
            f"http://127.0.0.1:{panel.port}{path}",
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-Mantis-Token": "bqr-test-tok"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8"))

    try:
        # 1. Prepare burner #1 and cancel it -> immediately wiped from RAM!
        c1, p1 = _post("/api/privacy/burner/prepare", {"size_bytes": 1024})
        assert c1 == 200 and p1["ok"] is True
        assert "<svg" in p1["qr_svg"]
        assert p1["qr_data_url"].startswith("data:image/svg+xml;base64,")
        assert p1["single_deposit_covers_stealth"] is True
        bw1 = panel.pending_burners.peek(p1["burner_id"])
        assert bw1 is not None

        c_can, j_can = _post("/api/privacy/burner/cancel", {"burner_id": p1["burner_id"]})
        assert c_can == 200 and j_can["wiped"] is True
        assert bw1.wiped is True and all(b == 0 for b in bw1._seed_buf)

        c_404, _ = _post("/api/privacy/burner/status", {"burner_id": p1["burner_id"]})
        assert c_404 == 404

        # 2. Prepare burner #2 -> status unfunded -> external deposit -> status funded -> Mainnet upload succeeds!
        c2, p2 = _post("/api/privacy/burner/prepare", {"size_bytes": 2048})
        assert c2 == 200 and p2["ok"] is True
        bid2, bpk2, req2 = p2["burner_id"], p2["burner_pubkey"], p2["required_lamports"]

        cs0, js0 = _post("/api/privacy/burner/status", {"burner_id": bid2})
        assert cs0 == 200 and js0["funded"] is False and js0["balance_lamports"] == 0

        # Simulate ONE external deposit to bpk2
        balances[bpk2] = req2
        cs1, js1 = _post("/api/privacy/burner/status", {"burner_id": bid2})
        assert cs1 == 200 and js1["funded"] is True

        # Upload with burner_id -> succeeds with ZERO hidden second unfunded address error,
        # and main vault wallet was NEVER involved in any transfer!
        cu, ju = _post("/api/upload", {
            "filename": "mainnet_secret.txt",
            "content_b64": base64.b64encode(b"Mainnet single-deposit burner + stealth!").decode("ascii"),
            "burner_id": bid2,
        })
        assert cu == 200 and ju["ok"] is True
        assert ju["actual"]["used_burner"] is True
        assert ju["actual"]["burner_key_wiped"] is True
        assert ju["actual"]["stealth_epoch"] == 0
        # Only transfer was burner -> stealth (NEVER main wallet!)
        assert len(transfers) == 1
        assert transfers[0][0] == bpk2
        assert transfers[0][0] != main_kp.pubkey_b58
    finally:
        panel.stop()
        set_active_privacy(PrivacyState())
