"""Tests for MANTIS v0.3.0 UX polish: 429/rate-limit RPC backoff, loading animations, segmented network switch, process-tree exit cleanup & Mermaid diagram."""

from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
MANTIS_DIR = REPO_ROOT / "mantis"
if str(MANTIS_DIR) not in sys.path:
    sys.path.insert(0, str(MANTIS_DIR))

import mantis_tun
from mantis_tun import MantisTun


def test_rpc_429_and_rate_limit_retries_automatically_and_succeeds(monkeypatch: pytest.MonkeyPatch) -> None:
    sleeps: list[float] = []
    monkeypatch.setattr(mantis_tun.time, "sleep", lambda s: sleeps.append(s))

    tun = MantisTun(network="devnet", timeout=5.0)
    tun.nodes = [tun.nodes[0]]

    responses = [
        MagicMock(status_code=429, headers={}),
        MagicMock(status_code=200, headers={}, json=lambda: {"jsonrpc": "2.0", "id": 1, "error": {"code": -32005, "message": "Too many requests"}}),
        MagicMock(status_code=200, headers={}, json=lambda: {"jsonrpc": "2.0", "id": 1, "result": 123456789}),
    ]
    for r in responses:
        r.raise_for_status = MagicMock()

    calls = 0

    def _fake_post(*args, **kwargs):
        nonlocal calls
        res = responses[calls]
        calls += 1
        return res

    monkeypatch.setattr(tun.session, "post", _fake_post)

    slot = tun.rpc_call("getSlot", [{"commitment": "confirmed"}])
    assert slot == 123456789
    assert calls == 3
    assert tun.rate_limit_hits == 2
    assert len(sleeps) == 2


def test_rpc_non_transient_chain_error_fails_immediately_without_retry(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mantis_tun.time, "sleep", lambda s: None)
    tun = MantisTun(network="devnet", timeout=5.0)
    tun.nodes = [tun.nodes[0]]

    calls = 0

    def _fake_post(*args, **kwargs):
        nonlocal calls
        calls += 1
        r = MagicMock(
            status_code=200,
            headers={},
            json=lambda: {
                "jsonrpc": "2.0",
                "id": 1,
                "error": {"code": -32002, "message": "Transaction simulation failed: InvalidAccountForFee"},
            },
        )
        r.raise_for_status = MagicMock()
        return r

    monkeypatch.setattr(tun.session, "post", _fake_post)

    with pytest.raises(RuntimeError, match="InvalidAccountForFee"):
        tun.rpc_call("sendTransaction", ["abc"])
    assert calls == 1


def test_panel_loading_animations_segmented_net_toggle_rust_exit_and_readme_mermaid() -> None:
    html = (REPO_ROOT / "mantis/panel.html").read_text("utf-8")
    for token in (
        "async function withBtnLoading(",
        ".mantis-spinner",
        ".mantis-progress-bar",
        ".mantis-table-loader",
        "Syncing encrypted files from Solana…",
        "Decrypting in RAM — zero disk writes…",
        'id="net-btn-devnet"',
        'id="net-btn-mainnet"',
        'id="up-prog-wrap"',
    ):
        assert token in html, f"Missing UI polish token in panel.html: {token}"

    rs = (REPO_ROOT / "src-tauri/src/lib.rs").read_text("utf-8")
    assert "fn kill_process_tree(" in rs
    assert '"taskkill"' in rs
    assert '"/F", "/T", "/PID"' in rs
    assert "st.wipe_and_kill_child();" in rs

    readme = (REPO_ROOT / "README.md").read_text("utf-8")
    assert (chr(96) * 3 + "mermaid") in readme
    assert "Bundled Tor 16.0.4" in readme


def test_hybrid_file_with_padding_and_metadata_scrubber_roundtrip(tmp_path: Path) -> None:
    """Regression test: Hybrid (>= 4 KB) + File-Size Padding ON + Metadata Scrubber ON must verify SHA-256 and decrypt byte-for-byte."""
    import struct
    from mantis_drive import MantisDrive
    from metadata_scrubber import scrub_metadata_bytes
    from privacy import PrivacyState, set_active_privacy
    from vault_auth import derive_drive_master_key, generate_mnemonic_12, mnemonic_to_keypair

    # Build a valid > 8 KB JPEG with an APP1 EXIF/GPS segment
    exif_body = b"Exif\x00\x00GPS_SECRET_COORD"
    app1 = b"\xff\xe1" + struct.pack(">H", len(exif_body) + 2) + exif_body
    scan_payload = b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00" + (b"\x11\x22\x33\x44" * 2500) + b"\xff\xd9"
    raw_jpg = b"\xff\xd8" + app1 + scan_payload
    expected_clean, scrub_res = scrub_metadata_bytes("photo.jpg", raw_jpg)
    assert scrub_res.scrubbed is True
    assert b"GPS_SECRET_COORD" not in expected_clean

    blobs: dict[str, bytes] = {}

    class _MemHybridBackend:
        name = "irys-arweave"
        def get_price(self, byte_size: int) -> int:
            return 0
        def upload_blob(self, data: bytes, filename: str = "") -> str:
            cid = f"cid_{len(blobs)}"
            blobs[cid] = data
            return cid
        def download_blob(self, cid: str) -> bytes:
            return blobs[cid]

    class _MemTr:
        def __init__(self, kp):
            self.keypair = kp
            self.tun = MagicMock()
            self.tun.fee_mode = "cheap"
            self._store = {}
        def get_balance(self) -> int:
            return 5_000_000_000
        def send_memos_parallel(self, memos, progress_cb=None):
            out = []
            for m in memos:
                sig = f"sig_{len(self._store)}"
                self._store[sig] = (m, 5000, 100 + len(self._store))
                out.append((sig, len(m)))
            return out
        def fetch_memos_parallel(self, sigs):
            return [(s, self._store[s][0], self._store[s][1], self._store[s][2]) for s in sigs if s in self._store]
        def list_all_signatures(self, limit=None, address=None):
            return []

    kp = mnemonic_to_keypair(generate_mnemonic_12())
    drv = MantisDrive(
        _MemTr(kp),
        derive_drive_master_key(kp.seed),
        pq_signer=None,
        cache_dir=tmp_path,
        network="devnet",
        storage_mode="hybrid",
        hybrid_threshold_bytes=4096,
        hybrid_backend=_MemHybridBackend(),
    )
    set_active_privacy(PrivacyState({"padding_enabled": True, "strip_metadata": True, "burner_wallets_enabled": False}))
    try:
        m = drv.write_file("photo.jpg", raw_jpg, storage_mode="hybrid", padding_enabled=True, use_burner=False)
        assert m.storage == "hybrid"
        assert m.metadata_stripped is True
        # Force full hybrid download + decryption + unpad + SHA-256 verification (bypassing RAM cache!)
        recovered, _ = drv.read_file("photo.jpg", bypass_cache=True)
        assert recovered == expected_clean
        assert b"GPS_SECRET_COORD" not in recovered
    finally:
        set_active_privacy(PrivacyState({}))
