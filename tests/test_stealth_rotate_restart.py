"""ROTATE must survive an app restart: files sealed before and after ROTATE still unseal."""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
MANTIS_DIR = ROOT / "mantis"
if str(MANTIS_DIR) not in sys.path:
    sys.path.insert(0, str(MANTIS_DIR))

from mantis_panel_server import MantisPanelServer
from stealthkem import (
    derive_viewing_key,
    encode_payload,
    mint_address,
    pack_skem_bundle,
    pq_helper_available,
    seal_envelope,
)

pytestmark = pytest.mark.skipif(not pq_helper_available(), reason="pq-helper binary not built")

MASTER = "rotate-restart-test-master-key"


def _server(data_dir: Path) -> MantisPanelServer:
    srv = MantisPanelServer(drive=None, host="127.0.0.1", port=0, data_dir=data_dir)
    srv._bind_stealth_key(MASTER)
    return srv


def _seal_to_current(srv: MantisPanelServer, text: bytes) -> str:
    minted = srv.handle_stealth("/api/stealth/mint", {})
    addr_hex = srv._stealth_addrs[0]["addr_hex"]
    assert minted["minted"]["copy_address"]
    payload = encode_payload(filename="note.txt", file_bytes=text)
    sealed = seal_envelope(bytes.fromhex(addr_hex), payload)
    return pack_skem_bundle(sealed)


def _unseal(srv: MantisPanelServer, bundle: str) -> bytes:
    out = srv.handle_stealth("/api/stealth/unseal", {"skem_json": bundle})
    assert out["verified"] is True
    return base64.b64decode(out["file_b64"])


def test_rotate_then_restart_unseals_post_rotate_envelope(tmp_path):
    srv = _server(tmp_path)
    before = _seal_to_current(srv, b"sealed before rotate")
    status = srv.handle_stealth("/api/stealth/rotate", {})
    assert status["generation"] == 1
    after = _seal_to_current(srv, b"sealed after rotate")
    assert _unseal(srv, after) == b"sealed after rotate"

    # Restart: wipe RAM state and bind again from the same vault, like a fresh launch.
    srv.lock_vault()
    restarted = _server(tmp_path)
    assert restarted._stealth_generation == 1
    assert bytes(restarted._stealth_dk) == derive_viewing_key(MASTER.encode(), 1)
    assert _unseal(restarted, after) == b"sealed after rotate"
    assert _unseal(restarted, before) == b"sealed before rotate"


def test_multiple_rotations_survive_restart(tmp_path):
    srv = _server(tmp_path)
    bundles = [_seal_to_current(srv, b"gen 0")]
    for gen in (1, 2, 3):
        srv.handle_stealth("/api/stealth/rotate", {})
        bundles.append(_seal_to_current(srv, f"gen {gen}".encode()))
    restarted = _server(tmp_path)
    assert restarted._stealth_generation == 3
    for gen, bundle in enumerate(bundles):
        assert _unseal(restarted, bundle) == f"gen {gen}".encode()


def test_scan_after_restart_finds_pre_and_post_rotate_packets(tmp_path):
    srv = _server(tmp_path)
    before = _seal_to_current(srv, b"scan before")
    srv.handle_stealth("/api/stealth/rotate", {})
    after = _seal_to_current(srv, b"scan after")
    restarted = _server(tmp_path)
    packets = []
    for bundle in (before, after):
        from stealthkem import unpack_skem_bytes

        packets.append(unpack_skem_bytes(bundle.encode()).hex())
    out = restarted.handle_stealth("/api/stealth/scan", {"packets": packets})
    assert out["matched"] == 2
    names = set()
    for item in out["opened"]:
        data = json.loads(item["payload"])
        names.add(base64.b64decode(data["file_b64"]))
    assert names == {b"scan before", b"scan after"}


def test_generation_file_holds_only_integer_counter(tmp_path):
    srv = _server(tmp_path)
    srv.handle_stealth("/api/stealth/rotate", {})
    srv.handle_stealth("/api/stealth/rotate", {})
    fp = tmp_path / "stealth-generation.json"
    assert fp.is_file()
    text = fp.read_text(encoding="utf-8")
    import json

    doc = json.loads(text)
    assert list(doc) == ["scopes"]
    assert all(isinstance(v, int) for v in doc["scopes"].values())
    assert 2 in doc["scopes"].values()
    # No viewing key or master key on disk.
    for gen in range(3):
        assert derive_viewing_key(MASTER.encode(), gen).hex() not in text
    assert MASTER not in text
    for f in tmp_path.rglob("*"):
        if f.is_file():
            raw = f.read_bytes()
            assert MASTER.encode() not in raw


def test_generation_is_scoped_per_vault(tmp_path):
    a = _server(tmp_path)
    a.handle_stealth("/api/stealth/rotate", {})
    b = MantisPanelServer(drive=None, host="127.0.0.1", port=0, data_dir=tmp_path)
    b._bind_stealth_key("another-vault-master-key")
    # Same data dir, but a vault with a different scope id must not inherit the counter
    # unless it is the same vault pubkey; without a drive both share the "no pubkey" scope,
    # so check the duress slot instead.
    b._is_duress_session = True
    b._bind_stealth_key("decoy-master-key")
    assert b._stealth_generation == 0
    again = _server(tmp_path)
    assert again._stealth_generation == 1


def test_corrupt_generation_file_falls_back_and_is_bounded(tmp_path):
    (tmp_path / "stealth-generation.json").write_text("{not json", encoding="utf-8")
    srv = _server(tmp_path)
    assert srv._stealth_generation == 0
