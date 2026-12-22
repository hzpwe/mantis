"""Tests for fast post-unlock & network-switch sync: inline memos, JSON-RPC batching, two-phase primary-first sync, parallel probe, and fast UI polling."""

from __future__ import annotations

import sys
import time
from pathlib import Path
from typing import Any, Optional
from unittest.mock import MagicMock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "mantis"))

from crypto_engine import CryptoEngine
from mantis_drive import MantisDrive
from mantis_panel_server import MantisPanelServer
from mantis_tun import MantisTun, RpcNode
from solana_transport import Keypair, extract_inline_memo


def test_extract_inline_memo_variants():
    # Exact ASCII memo
    ok, txt = extract_inline_memo({"signature": "s1", "memo": "[5] hello"})
    assert ok is True and txt == "hello"

    # Exact UTF-8 multi-byte memo
    body = "привет"
    n_bytes = len(body.encode("utf-8"))
    ok, txt = extract_inline_memo({"signature": "s2", "memo": f"[{n_bytes}] {body}"})
    assert ok is True and txt == body

    # Explicit None -> non-memo tx (e.g. faucet airdrop / SOL transfer) -> skip getTransaction
    ok, txt = extract_inline_memo({"signature": "s3", "memo": None})
    assert ok is True and txt is None

    # Explicit empty string -> no memo -> skip getTransaction
    ok, txt = extract_inline_memo({"signature": "s4", "memo": ""})
    assert ok is True and txt is None

    # Omitted 'memo' key (legacy mock / exotic RPC) -> must fall back to getTransaction
    ok, txt = extract_inline_memo({"signature": "s5"})
    assert ok is False and txt is None

    # Truncated memo (declared length > actual bytes) -> must fall back to getTransaction
    ok, txt = extract_inline_memo({"signature": "s6", "memo": "[100] short"})
    assert ok is False and txt is None


def test_rpc_batch_call_maps_ids_and_falls_back_on_http_400():
    tun = MantisTun(nodes=[RpcNode(name="MockNode", url="https://rpc.example")], timeout=3.0)

    # 1) Normal JSON-RPC 2.0 batch (out-of-order response ids)
    resp = MagicMock()
    resp.status_code = 200
    resp.raise_for_status = lambda: None
    resp.json.return_value = [
        {"jsonrpc": "2.0", "id": 1, "result": "res-1"},
        {"jsonrpc": "2.0", "id": 0, "result": "res-0"},
    ]
    tun.session.post = MagicMock(return_value=resp)
    out = tun.rpc_batch_call([("getSlot", []), ("getVersion", [])])
    assert out == ["res-0", "res-1"]
    assert tun.session.post.call_count == 1  # single HTTP POST!

    # 2) Node rejects batch with HTTP 400 -> graceful fallback to rpc_call
    resp_400 = MagicMock()
    resp_400.status_code = 400
    tun.session.post = MagicMock(return_value=resp_400)
    tun.rpc_call = MagicMock(side_effect=lambda m, p: f"single:{m}")
    out2 = tun.rpc_batch_call([("getSlot", []), ("getVersion", [])])
    assert out2 == ["single:getSlot", "single:getVersion"]
    assert tun.rpc_call.call_count == 2


def test_probe_all_runs_in_parallel():
    nodes = [RpcNode(name=f"N{i}", url=f"https://n{i}.example") for i in range(3)]
    tun = MantisTun(nodes=nodes, timeout=2.0)

    def _slow_post(url, **kwargs):
        time.sleep(0.15)
        r = MagicMock()
        r.status_code = 200
        r.json.return_value = {"jsonrpc": "2.0", "id": 1, "result": 12345}
        return r

    tun.session.post = _slow_post
    t0 = time.perf_counter()
    tun.probe_all(select_best=True)
    dt = time.perf_counter() - t0
    assert all(n.healthy for n in nodes)
    # 3 nodes * 0.15s = 0.45s sequential; parallel should finish well under 0.35s
    assert dt < 0.35


def test_sync_from_chain_inline_memo_zero_get_tx_and_primary_first(tmp_path):
    kp = Keypair.generate()
    crypto = CryptoEngine("fast-sync-pw", kp.pubkey_bytes)
    manifest = {
        "v": 1,
        "rev": 7,
        "files": {
            "hello.txt": {"size": 5, "n": 1, "sectors": ["sec_sig_1"], "sha256": "abc123", "mtime": 1700000000, "storage": "inline"},
        },
    }
    man_memo = crypto.encrypt_manifest_chunks(manifest)[0]
    man_inline = f"[{len(man_memo.encode('utf-8'))}] {man_memo}"

    events: list[str] = []
    fetch_calls: list[list[str]] = []
    batch_stealth_calls: list[list[str]] = []

    class InlineMockTransport:
        def __init__(self):
            self.keypair = kp

        def list_all_signatures(self, limit_total=None, stop_before=None, address=None):
            events.append("primary_list")
            return [
                {"signature": "airdrop_sig_1", "slot": 100, "blockTime": 1700000001, "err": None, "memo": None},
                {"signature": "man_sig_1", "slot": 101, "blockTime": 1700000002, "err": None, "memo": man_inline},
                {"signature": "failed_sig_1", "slot": 102, "blockTime": 1700000003, "err": {"InstructionError": [0, "Custom"]}, "memo": None},
            ]

        def list_signatures_batch(self, addresses: list[str], limit_total=None):
            # Primary manifest MUST already be populated BEFORE stealth discovery runs!
            events.append(f"stealth_batch:{len(addresses)}:files={list(drv.list_files().keys())}")
            batch_stealth_calls.append(list(addresses))
            return {a: [] for a in addresses}

        def fetch_memos_parallel(self, sigs: list[str], on_batch_cb=None):
            fetch_calls.append(list(sigs))
            return []

    tr = InlineMockTransport()
    drv = MantisDrive(tr, "fast-sync-pw", crypto=crypto, cache_dir=tmp_path)
    drv.sync_from_chain(gap_limit=5)

    # Zero getTransaction calls!
    assert fetch_calls == []
    # Single batched stealth call for all 5 gap_limit epochs!
    assert len(batch_stealth_calls) == 1
    assert len(batch_stealth_calls[0]) == 5
    # Primary manifest was decoded BEFORE stealth discovery even started!
    assert events == ["primary_list", "stealth_batch:5:files=['hello.txt']"]
    assert "hello.txt" in drv.list_files()


def test_switch_network_is_non_blocking_and_starts_bg_sync(tmp_path):
    kp = Keypair.generate()
    crypto = CryptoEngine("net-pw", kp.pubkey_bytes)

    class DummyTun:
        fee_mode = "cheap"
        has_dedicated_rpc = False
        def probe_all(self, select_best=True): return []
        def status_dict(self): return {"healthy_count": 1, "total_nodes": 1, "active_node": "mock"}

    class DummyTransport:
        def __init__(self):
            self.keypair = kp
            self.tun = DummyTun()
        def get_balance(self): return 0
        def list_all_signatures(self, **kw): return []
        def fetch_memos_parallel(self, sigs, on_batch_cb=None): return []

    drv = MantisDrive(DummyTransport(), "net-pw", crypto=crypto, cache_dir=tmp_path, network="mainnet")
    srv = MantisPanelServer(drive=drv, data_dir=tmp_path, network="mainnet")

    started = []
    srv._start_bg_sync = lambda d: started.append(d)

    t0 = time.perf_counter()
    res = srv.switch_network("devnet")
    dt = time.perf_counter() - t0

    assert res["ok"] is True
    assert res["network"] == "devnet"
    assert res["syncing"] is True
    assert dt < 0.5  # instantaneous!
    assert len(started) == 1
    assert started[0] is srv.drive
    assert srv.drive.network == "devnet"


def test_panel_html_has_fast_sync_polling():
    html = (ROOT / "mantis" / "panel.html").read_text(encoding="utf-8")
    assert "SYNC_POLL_TIMER" in html
    assert "_syncFastPoll" in html
    assert "700" in html
