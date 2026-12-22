"""Regression tests for all 8 MANTIS v0.3.0 audit fixes (4 CRITICAL + 4 HIGH)."""

from __future__ import annotations

import base64
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
MANTIS_DIR = REPO_ROOT / "mantis"
if str(MANTIS_DIR) not in sys.path:
    sys.path.insert(0, str(MANTIS_DIR))

import mantis_drive
import mantis_panel_server as mps
import tor_manager
import vault_auth
from burner_wallet import BurnerWallet
from mantis_drive import MantisDrive, cleanup_legacy_disk_caches
from metadata_scrubber import scrub_metadata_bytes
from privacy import PrivacyState, set_active_privacy
from shamir_recovery import split_vault_recovery
from solana_transport import Keypair
from tor_manager import TorManager
from vault_auth import (
    decrypt_vault_bundle,
    derive_drive_master_key,
    generate_mnemonic_12,
    mnemonic_to_keypair,
    save_encrypted_vault,
    setup_duress_vault,
)


class _SimTransport:
    """In-memory transport recording every wallet pubkey that sends memos."""

    def __init__(self, kp: Keypair, store: dict[str, tuple[str, int, int]], sent_by: list[str]):
        self.keypair = kp
        self._store = store
        self._sent_by = sent_by
        self._seq = 0
        self.tun = MagicMock()
        self.tun.fee_mode = "cheap"

    def get_balance(self) -> int:
        return 5_000_000_000

    def send_memos_parallel(self, memos: list[str], progress_cb=None):
        out = []
        for m in memos:
            self._seq += 1
            sig = f"sig_{self.keypair.pubkey_b58[:6]}_{self._seq}_{len(self._store)}"
            self._store[sig] = (m, 5000, 100 + len(self._store))
            self._sent_by.append(self.keypair.pubkey_b58)
            out.append((sig, len(m)))
        return out

    def fetch_memos_parallel(self, sigs: list[str]):
        return [(s, self._store[s][0], self._store[s][1], self._store[s][2]) for s in sigs if s in self._store]

    def list_all_signatures(self, limit=None, address=None):
        return []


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


# ---------------------------------------------------------------------------
# Fix 1: PyInstaller mantis.spec hiddenimports + requirements-windows.txt
# ---------------------------------------------------------------------------
def test_mantis_spec_hiddenimports_and_pysocks() -> None:
    spec_text = (REPO_ROOT / "mantis.spec").read_text("utf-8")
    for mod in (
        "socks",
        "urllib3.contrib.socks",
        "tor_manager",
        "privacy",
        "burner_wallet",
        "stealth_chain",
        "padding",
        "metadata_scrubber",
    ):
        assert f'"{mod}"' in spec_text, f"Missing hiddenimport {mod} in mantis.spec"

    req_win = (REPO_ROOT / "requirements-windows.txt").read_text("utf-8")
    assert "PySocks" in req_win


# ---------------------------------------------------------------------------
# Fix 2: Zero pubkey filenames in ~/.mantis/ + legacy cache cleanup
# ---------------------------------------------------------------------------
def test_zero_pubkey_filenames_on_disk_and_legacy_cleanup(tmp_path: Path) -> None:
    kp = mnemonic_to_keypair(generate_mnemonic_12())
    # Plant legacy v0.2.0 pubkey-named cache files
    legacy_tx = tmp_path / f"tx_cache_devnet_{kp.pubkey_b58[:12]}.json"
    legacy_db = tmp_path / f"mantis_blind_index_devnet_{kp.pubkey_b58[:12]}.db"
    legacy_tx.write_text('{"entries":{}}', encoding="utf-8")
    legacy_db.write_bytes(b"SQLite format 3\x00")

    store: dict[str, tuple[str, int, int]] = {}
    sent_by: list[str] = []
    tr = _SimTransport(kp, store, sent_by)
    drv = MantisDrive(tr, derive_drive_master_key(kp.seed), pq_signer=None, cache_dir=tmp_path, network="devnet")

    # Legacy files MUST have been cleaned up on init
    assert not legacy_tx.exists()
    assert not legacy_db.exists()

    # Upload + save_tx_cache + blind index search must create ZERO files containing any pubkey
    drv.write_file("secret.txt", b"top secret payload", storage_mode="inline", use_burner=False)
    drv.save_tx_cache()
    assert drv.blind_index is not None
    assert len(drv.blind_index.search(query="secret")) == 1
    assert drv.tx_cache_path() is None

    leftover = [p.name for p in tmp_path.iterdir()]
    assert leftover == [], f"Unexpected disk files created in cache_dir: {leftover}"

    # Re-plant a legacy file and ensure wipe_zero_trace removes it too
    legacy_tx.write_text("{}", encoding="utf-8")
    w = drv.wipe_zero_trace()
    assert w["tx_cache_removed"] is True
    assert not legacy_tx.exists()


# ---------------------------------------------------------------------------
# Fix 3: delete_file() respects Burner Mode + HD Stealth Manifest Chain
# ---------------------------------------------------------------------------
def test_delete_file_stealth_routing_zero_main_wallet_leak(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    kp = mnemonic_to_keypair(generate_mnemonic_12())
    store: dict[str, tuple[str, int, int]] = {}
    sent_by: list[str] = []
    main_tr = _SimTransport(kp, store, sent_by)
    drv = MantisDrive(main_tr, derive_drive_master_key(kp.seed), pq_signer=None, cache_dir=tmp_path, network="devnet")

    # Seed one file without burner first
    drv.write_file("doc.txt", b"hello", storage_mode="inline", use_burner=False)
    sent_by.clear()

    def _fake_prep_burner(base_tr, bw, net, required_lamports=0, allow_main_wallet_funding=False):
        return _SimTransport(bw.require_keypair(), store, sent_by)

    def _fake_prep_stealth(base_tr, skp, net, required_lamports=0, allow_main_wallet_funding=False, funder_transport=None):
        return _SimTransport(skp, store, sent_by)

    monkeypatch.setattr(mantis_drive, "prepare_burner_transport", _fake_prep_burner)
    monkeypatch.setattr(mantis_drive, "prepare_stealth_transport", _fake_prep_stealth)

    set_active_privacy(PrivacyState({"burner_wallets_enabled": True}))
    try:
        m = drv.delete_file("doc.txt")
    finally:
        set_active_privacy(PrivacyState({"burner_wallets_enabled": False}))

    assert m.used_burner is True
    assert m.stealth_epoch is not None
    assert m.burner_key_wiped is True
    assert len(sent_by) > 0
    # Main vault pubkey MUST NOT appear in any delete transaction!
    assert kp.pubkey_b58 not in sent_by


def test_mainnet_delete_without_burner_returns_burner_required(tmp_path: Path) -> None:
    kp = mnemonic_to_keypair(generate_mnemonic_12())
    store: dict[str, tuple[str, int, int]] = {}
    sent_by: list[str] = []
    main_tr = _SimTransport(kp, store, sent_by)
    drv = MantisDrive(main_tr, derive_drive_master_key(kp.seed), pq_signer=None, cache_dir=tmp_path, network="mainnet")
    drv.write_file("secret.txt", b"hello", storage_mode="inline", use_burner=False)
    sent_by.clear()

    srv = mps.MantisPanelServer(drive=drv, host="127.0.0.1", port=0, data_dir=tmp_path, network="mainnet")
    srv.privacy.update({"burner_wallets_enabled": True})
    srv.start()
    try:
        port = srv._server.server_address[1]
        code, body = _http_post(port, "/api/delete", {"filename": "secret.txt"}, srv.api_token)
        assert code == 409
        assert body["ok"] is False
        assert body["burner_required"] is True
        # Main wallet must NEVER have been used
        assert sent_by == []
    finally:
        srv.stop()
        set_active_privacy(PrivacyState({}))


# ---------------------------------------------------------------------------
# Fix 4: Accurate hybrid burner quote + Mainnet failure retention + /refund
# ---------------------------------------------------------------------------
def test_hybrid_burner_accurate_lamports_quote(tmp_path: Path) -> None:
    kp = mnemonic_to_keypair(generate_mnemonic_12())
    main_tr = _SimTransport(kp, {}, [])
    fake_backend = MagicMock()
    fake_backend.name = "irys-arweave"
    # Simulate a 100 MiB Arweave quote of 50_000_000 lamports (0.05 SOL)
    fake_backend.get_price.return_value = 50_000_000

    drv = MantisDrive(
        main_tr,
        derive_drive_master_key(kp.seed),
        pq_signer=None,
        cache_dir=tmp_path,
        network="mainnet",
        storage_mode="hybrid",
        hybrid_backend=fake_backend,
    )
    q = drv.compute_burner_required_lamports(100 * 1024 * 1024, storage_mode="hybrid", padding_enabled=False)
    # Must reflect live Irys quote (~50M) * 1.20 + 1.5M stealth gas > 60_000_000 lamports (NOT hardcoded 5_000_000!)
    assert q["required_lamports"] >= 60_000_000


def test_mainnet_burner_retained_on_failure_and_refund_endpoint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    kp = mnemonic_to_keypair(generate_mnemonic_12())
    dest_kp = mnemonic_to_keypair(generate_mnemonic_12())
    main_tr = _SimTransport(kp, {}, [])
    drv = MantisDrive(main_tr, derive_drive_master_key(kp.seed), pq_signer=None, cache_dir=tmp_path, network="mainnet")

    def _boom(*args, **kwargs):
        raise RuntimeError("Simulated Irys upload outage")

    monkeypatch.setattr(mantis_drive, "prepare_burner_transport", _boom)

    srv = mps.MantisPanelServer(drive=drv, host="127.0.0.1", port=0, data_dir=tmp_path, network="mainnet")
    srv.privacy.update({"burner_wallets_enabled": True})
    srv.start()
    try:
        port = srv._server.server_address[1]
        bid, bw = srv.pending_burners.create(required_lamports=10_000_000)

        code, body = _http_post(
            port,
            "/api/upload",
            {"filename": "big.bin", "content_b64": base64.b64encode(b"payload").decode(), "burner_id": bid},
            srv.api_token,
        )
        assert code == 500
        assert body["ok"] is False
        assert body["burner_recoverable"] is True
        assert body["burner_id"] == bid
        # Burner key MUST still be intact in RAM & pending_burners!
        assert bw.wiped is False
        assert srv.pending_burners.peek(bid) is bw

        # Invalid destination address rejected
        code_bad, _ = _http_post(port, "/api/privacy/burner/refund", {"burner_id": bid, "destination": "not-valid"}, srv.api_token)
        assert code_bad == 400
        assert bw.wiped is False

        # Mock SolanaDevnetTransport for refund sweep
        swept: dict[str, Any] = {}

        class _FakeRefundTr:
            def __init__(self, keypair, tun=None):
                self.keypair = keypair

            def get_balance(self) -> int:
                return 25_000_000

            def transfer_sol(self, to_pubkey_b58: str, lamports: int) -> str:
                swept["to"] = to_pubkey_b58
                swept["lamports"] = lamports
                return "refund_sig_xyz"

        monkeypatch.setattr(mps, "SolanaDevnetTransport", _FakeRefundTr)
        code_ref, ref_body = _http_post(
            port,
            "/api/privacy/burner/refund",
            {"burner_id": bid, "destination": dest_kp.pubkey_b58},
            srv.api_token,
        )
        assert code_ref == 200
        assert ref_body["ok"] is True
        assert ref_body["tx_sig"] == "refund_sig_xyz"
        assert ref_body["refunded_lamports"] == 25_000_000 - 5_000
        assert ref_body["wiped"] is True
        assert swept == {"to": dest_kp.pubkey_b58, "lamports": 24_995_000}
        assert bw.wiped is True
        assert srv.pending_burners.peek(bid) is None
    finally:
        srv.stop()
        set_active_privacy(PrivacyState({}))


# ---------------------------------------------------------------------------
# Fix 5: Duress Vault hardening (str mnemonic + Shamir + constant-work + shuffle)
# ---------------------------------------------------------------------------
def test_duress_vault_decoy_shamir_constant_work_and_initial_shuffle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vp = tmp_path / "vault.enc.json"
    words = generate_mnemonic_12()
    kp = mnemonic_to_keypair(words)

    # 1. Initial save_encrypted_vault shuffles the 2 slots (check both orders occur)
    seen_indices: set[int] = set()
    for i in range(16):
        p_i = tmp_path / f"v_{i}.enc.json"
        save_encrypted_vault(kp, "RealPass#111", p_i, mnemonic=" ".join(words))
        b = decrypt_vault_bundle(p_i, "RealPass#111")
        seen_indices.add(b["slot_index"])
        if len(seen_indices) == 2:
            break
    assert seen_indices == {0, 1}, "save_encrypted_vault did not shuffle initial slots"

    # 2. setup_duress_vault stores mnemonic as str so Shamir 3-of-5 works in decoy vault
    save_encrypted_vault(kp, "RealPass#111", vp, mnemonic=" ".join(words))
    setup_duress_vault(vp, "RealPass#111", "DecoyPass#222")
    decoy = decrypt_vault_bundle(vp, "DecoyPass#222")
    assert decoy["is_duress"] is True
    assert isinstance(decoy["mnemonic"], str)
    shards = split_vault_recovery(decoy["mnemonic"], decoy["drive_master_key"])
    assert len(shards) == 5

    # 3. decrypt_vault_bundle evaluates BOTH slots (constant-work, no early break)
    calls = 0
    orig_try = vault_auth._try_decrypt_slot_dict

    def _counting_try(slot_doc, pw):
        nonlocal calls
        calls += 1
        return orig_try(slot_doc, pw)

    monkeypatch.setattr(vault_auth, "_try_decrypt_slot_dict", _counting_try)
    decrypt_vault_bundle(vp, "RealPass#111")
    assert calls == 2, f"Expected constant-work 2 slot evaluations, got {calls}"


# ---------------------------------------------------------------------------
# Fix 6: Post-bootstrap Tor crash sets mode == "error"
# ---------------------------------------------------------------------------
def test_tor_post_bootstrap_crash_sets_error_mode(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_bin = tmp_path / "tor"
    fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setattr(tor_manager, "detect_local_tor_proxy", lambda url="": (None, None))

    class _CrashingTorProc:
        def __init__(self):
            self._rc = None
            self.stdout = self._gen()

        def _gen(self):
            yield "Dec 22 02:00:00.000 [notice] Bootstrapped 100% (done): Done\n"
            time.sleep(0.05)
            # Simulate unexpected crash AFTER reaching 100% bootstrap
            self._rc = 1

        def poll(self):
            return self._rc

        def terminate(self):
            self._rc = 0

        def kill(self):
            self._rc = -9

        def wait(self, timeout=None):
            return self._rc if self._rc is not None else 0

    proc = _CrashingTorProc()
    monkeypatch.setattr(tor_manager.subprocess, "Popen", lambda *a, **kw: proc)

    tm = TorManager(tor_bin=fake_bin)
    tm.start()

    deadline = time.time() + 3.0
    while time.time() < deadline and tm.mode != "error":
        time.sleep(0.02)

    assert tm.mode == "error"
    assert tm.is_ready is False
    assert tm.last_error and "exited unexpectedly" in tm.last_error
    tm.stop()


# ---------------------------------------------------------------------------
# Fix 7 & Fix 8: Metadata scrubber warnings + Downloads\MANTIS wipe notice
# ---------------------------------------------------------------------------
def test_metadata_scrubber_warnings_and_wipe_copy(tmp_path: Path) -> None:
    # Unsupported formats return status="unsupported_format" + clear warning
    for fname in ("video.mp4", "photo.heic", "archive.zip", "scan.tiff"):
        raw = b"PK\x03\x04dummydata"
        out, res = scrub_metadata_bytes(fname, raw)
        assert out == raw
        assert res.scrubbed is False
        assert res.status == "unsupported_format"
        assert res.warning and "does not support" in res.warning

    # PDF with compressed /ObjStm returns status="pdf_compressed_streams_detected" + clear warning
    pdf_objstm = b"%PDF-1.5\n1 0 obj\n<< /Type /ObjStm /Filter /FlateDecode /N 1 >>\nstream\nabc\nendstream\nendobj\n%%EOF"
    _, res_pdf = scrub_metadata_bytes("compressed.pdf", pdf_objstm)
    assert res_pdf.status == "pdf_compressed_streams_detected"
    assert res_pdf.warning and "compressed streams" in res_pdf.warning

    # upload_with_guard surfaces metadata_warning
    kp = mnemonic_to_keypair(generate_mnemonic_12())
    drv = MantisDrive(_SimTransport(kp, {}, []), derive_drive_master_key(kp.seed), pq_signer=None, cache_dir=tmp_path, network="devnet")
    up_res = drv.upload_with_guard("clip.mp4", b"\x00\x00\x00\x18ftypmp42", storage_mode="inline", use_burner=False)
    assert up_res["ok"] is True
    assert up_res["metadata_warning"] and "MP4" in up_res["metadata_warning"]
    assert up_res["actual"]["metadata_status"] == "unsupported_format"

    # panel.html contains Downloads\MANTIS warning in wipe modal, metadata warning toast, and burner recovery UI
    html = (REPO_ROOT / "mantis" / "panel.html").read_text("utf-8")
    assert "Downloads\\MANTIS" in html
    assert "remain unencrypted on disk until you delete them manually" in html
    assert 'id="meta-warn-toast"' in html
    assert 'id="bqr-recovery"' in html
    assert 'id="bqr-refund-btn"' in html
