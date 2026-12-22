"""Tests for MANTIS HD Stealth Manifest Chain (Upgrade 1)."""

from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
MANTIS_DIR = REPO_ROOT / "mantis"
if str(MANTIS_DIR) not in sys.path:
    sys.path.insert(0, str(MANTIS_DIR))

import burner_wallet
import stealth_chain
from burner_wallet import BurnerWallet
from mantis_drive import MantisDrive
from privacy import PrivacyState, set_active_privacy
from stealth_chain import StealthManifestChain, derive_stealth_keypair, prepare_stealth_transport
from vault_auth import derive_drive_master_key, generate_mnemonic_12, mnemonic_to_keypair


def test_deterministic_stealth_derivation_and_distinct_addresses() -> None:
    m12 = generate_mnemonic_12()
    kp_a = mnemonic_to_keypair(m12)
    kp_b = mnemonic_to_keypair(m12)

    s0_a = derive_stealth_keypair(kp_a.seed, 0)
    s0_b = derive_stealth_keypair(kp_b.seed, 0)
    s1 = derive_stealth_keypair(kp_a.seed, 1)
    s2 = derive_stealth_keypair(kp_a.seed, 2)

    # Identical across fresh instances from the same 12 words
    assert s0_a.pubkey_b58 == s0_b.pubkey_b58
    assert s0_a.seed == s0_b.seed

    # Distinct from main address and from each other
    addrs = {kp_a.pubkey_b58, s0_a.pubkey_b58, s1.pubkey_b58, s2.pubkey_b58}
    assert len(addrs) == 4

    # Wipe zeroes RAM seed buffer
    chain = StealthManifestChain(kp_a.seed)
    assert chain.wipe() is True
    assert all(b == 0 for b in chain._seed_buf)
    with pytest.raises(PermissionError):
        chain.derive_keypair(0)


def test_stealth_manifest_write_and_12_word_recovery_with_time_machine(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Full end-to-end simulation:
    1. Legacy v0.2.0 file written to main address (rev=1).
    2. Stealth+Burner file #1 written to burner chunks + stealth epoch 0 manifest (rev=2).
    3. Stealth+Burner file #2 written to burner chunks + stealth epoch 1 manifest (rev=3).
    4. Brand-new PC restores from ONLY the 12-word mnemonic (empty cache dir) and recovers
       ALL 3 files AND ALL 3 Time Machine snapshots across main + stealth addresses!
    """
    m12 = generate_mnemonic_12()
    main_kp = mnemonic_to_keypair(m12)

    # Simulated Solana blockchain ledger: address -> list[sig_info], sig -> (sig, memo, fee, slot)
    addr_sigs: dict[str, list[dict]] = {}
    tx_store: dict[str, tuple[str, str, int, int]] = {}
    counter = [0]

    def _record(sender_pk: str, memos: list[str]) -> list[tuple[str, int]]:
        out = []
        for m in memos:
            counter[0] += 1
            slot = 5000 + counter[0]
            sig = f"Sig{counter[0]}_{sender_pk[:6]}"
            tx_store[sig] = (sig, m, 5000, slot)
            addr_sigs.setdefault(sender_pk, []).insert(0, {"signature": sig, "slot": slot, "blockTime": 1700000000 + counter[0], "err": None})
            out.append((sig, len(m)))
        return out

    class _SimTransport:
        def __init__(self, kp, tun=None):
            self.keypair = kp
            self.tun = tun or MagicMock(fee_mode="cheap")
            self._bal = 1_000_000_000

        def get_balance(self) -> int:
            return self._bal

        def request_airdrop(self, lamports: int = 1_000_000_000) -> str:
            self._bal += lamports
            return "AirdropSig"

        def send_memos_parallel(self, memos, progress_cb=None):
            return _record(self.keypair.pubkey_b58, memos)

        def fetch_memos_parallel(self, sigs, on_batch_cb=None):
            rows = [tx_store[s] for s in sigs if s in tx_store]
            if on_batch_cb is not None and rows:
                on_batch_cb(rows)
            return rows

        def list_all_signatures(self, limit_total=None, stop_before=None, address=None):
            target = address or self.keypair.pubkey_b58
            return list(addr_sigs.get(target, []))

    monkeypatch.setattr(burner_wallet, "SolanaDevnetTransport", _SimTransport)
    monkeypatch.setattr(stealth_chain, "SolanaDevnetTransport", _SimTransport)

    drv1 = MantisDrive(_SimTransport(main_kp), derive_drive_master_key(main_kp.seed), pq_signer=None, cache_dir=tmp_path / "pc1", network="devnet")
    try:
        # 1) Standard (legacy main address) write: rev 1
        set_active_privacy(PrivacyState({"burner_wallets_enabled": False, "padding_enabled": False}))
        m1 = drv1.write_file("legacy.txt", b"Legacy v0.2.0 file", storage_mode="inline")
        assert m1.stealth_epoch is None
        assert main_kp.pubkey_b58 in addr_sigs

        # 2) Burner + Stealth Epoch 0 write: rev 2
        set_active_privacy(PrivacyState({"burner_wallets_enabled": True, "padding_enabled": True}))
        m2 = drv1.write_file("stealth_one.txt", b"Stealth epoch zero secret", storage_mode="inline")
        assert m2.used_burner is True
        assert m2.stealth_epoch == 0
        s0_pk = derive_stealth_keypair(main_kp.seed, 0).pubkey_b58
        assert s0_pk in addr_sigs
        assert m2.stealth_pubkey.startswith(s0_pk[:6])

        # 3) Burner + Stealth Epoch 1 write: rev 3
        m3 = drv1.write_file("stealth_two.txt", b"Stealth epoch one secret", storage_mode="inline")
        assert m3.used_burner is True
        assert m3.stealth_epoch == 1
        s1_pk = derive_stealth_keypair(main_kp.seed, 1).pubkey_b58
        assert s1_pk in addr_sigs
        assert s1_pk != s0_pk != main_kp.pubkey_b58

        # 4) Brand-new PC with ONLY the 12 words & empty cache dir!
        fresh_kp = mnemonic_to_keypair(m12)
        drv2 = MantisDrive(_SimTransport(fresh_kp), derive_drive_master_key(fresh_kp.seed), pq_signer=None, cache_dir=tmp_path / "pc2_fresh", network="devnet")
        drv2.sync_from_chain(gap_limit=3)

        files = drv2.list_files()
        assert set(files.keys()) == {"legacy.txt", "stealth_one.txt", "stealth_two.txt"}

        # All 3 files decrypt to exact original bytes (unpadded!)
        assert drv2.read_file("legacy.txt", bypass_cache=True)[0] == b"Legacy v0.2.0 file"
        assert drv2.read_file("stealth_one.txt", bypass_cache=True)[0] == b"Stealth epoch zero secret"
        assert drv2.read_file("stealth_two.txt", bypass_cache=True)[0] == b"Stealth epoch one secret"

        # Time Machine sees ALL 3 snapshots across main + stealth epochs sorted newest first!
        snaps = drv2.list_snapshots()
        assert [s["rev"] for s in snaps] == [3, 2, 1]
        # Stealth chain advanced next_epoch to 2 automatically after discovery!
        assert drv2.stealth_chain is not None
        assert drv2.stealth_chain.next_epoch() == 2
    finally:
        set_active_privacy(PrivacyState())


def test_mainnet_stealth_refuses_silent_main_funding(monkeypatch: pytest.MonkeyPatch) -> None:
    main_kp = mnemonic_to_keypair(generate_mnemonic_12())
    s0_kp = derive_stealth_keypair(main_kp.seed, 0)
    main_tr = MagicMock()
    main_tr.tun = MagicMock()

    class _ZeroBal:
        def __init__(self, kp, tun=None):
            self.keypair = kp
            self.tun = tun

        def get_balance(self) -> int:
            return 0

    monkeypatch.setattr(stealth_chain, "SolanaDevnetTransport", _ZeroBal)
    with pytest.raises(PermissionError, match="external source"):
        prepare_stealth_transport(main_tr, s0_kp, network="mainnet", allow_main_wallet_funding=False)
    assert main_tr.transfer_sol.call_count == 0
