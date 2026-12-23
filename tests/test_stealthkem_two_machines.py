"""End-to-end two-machine Zcash x StealthKEM transfer tests (v0.4.2)."""

from __future__ import annotations

import base64
import hashlib
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "mantis") not in sys.path:
    sys.path.insert(0, str(ROOT / "mantis"))

from mantis_panel_server import MantisPanelServer
from stealthkem import (
    ADDR_BYTES,
    StealthKemError,
    decode_copy_address,
    encode_copy_address,
    pq_helper_available,
)

pytestmark = pytest.mark.skipif(
    not pq_helper_available(),
    reason="pq-helper binary not built",
)


def _make_server(tmp_path: Path, name: str, master_key: str) -> MantisPanelServer:
    srv = MantisPanelServer(drive=None, host="127.0.0.1", port=0, data_dir=tmp_path / name)
    srv._bind_stealth_key(master_key)
    return srv


def test_copy_address_roundtrip_and_validation():
    raw = os.urandom(ADDR_BYTES)
    encoded = encode_copy_address(raw)
    assert encoded.startswith("skem1_")
    assert len(encoded) > 2000
    assert decode_copy_address(encoded) == raw
    # Tolerates whitespace / line wraps from chat apps
    wrapped = encoded[:500] + "\n  " + encoded[500:1000] + "\r\n" + encoded[1000:]
    assert decode_copy_address(wrapped) == raw
    # Accepts raw 3,168-char hex
    assert decode_copy_address(raw.hex()) == raw

    for bad in ["", "skem1_", "skem1_not-valid-length", "skem1_!!!", "deadbeef", "u1abc123"]:
        with pytest.raises(StealthKemError):
            decode_copy_address(bad)


def test_two_machines_seal_and_unseal_128kb_binary(tmp_path: Path):
    machine_a = _make_server(tmp_path, "machine_a", "machine-a-vault-master-key-alpha")
    machine_b = _make_server(tmp_path, "machine_b", "machine-b-vault-master-key-bravo")

    # Machine A mints a ghost address and exports its full copyable skem1_... string
    mint_res = machine_a.handle_stealth("/api/stealth/mint", {})
    assert mint_res["ok"] is True
    copy_addr = mint_res["minted"]["copy_address"]
    assert copy_addr.startswith("skem1_")
    assert len(copy_addr) > 2000
    assert mint_res["addresses"][0]["copy_address"] == copy_addr

    # Machine B (which has NOT minted any address and has NO access to Machine A's key)
    # seals a 128 KB binary payload directly to Machine A's copy_address
    payload_bytes = os.urandom(128 * 1024)
    expected_sha256 = hashlib.sha256(payload_bytes).hexdigest()
    seal_res = machine_b.handle_stealth(
        "/api/stealth/seal",
        {
            "recipient_address": copy_addr,
            "filename": "secret.png",
            "file_b64": base64.b64encode(payload_bytes).decode("ascii"),
            "attachment": "secret.png",
        },
    )
    assert seal_res["ok"] is True
    assert seal_res["sealed_for_recipient"] is True
    assert seal_res["download_name"] == "secret.png.skem"
    skem_json = seal_res["skem_json"]

    # Machine B MUST NOT be able to unseal the envelope sealed for Machine A
    with pytest.raises(StealthKemError):
        machine_b.handle_stealth("/api/stealth/unseal", {"skem_json": skem_json})

    # Machine A unseals the .skem envelope and recovers exact filename + byte-for-byte SHA-256
    unseal_res = machine_a.handle_stealth("/api/stealth/unseal", {"skem_json": skem_json})
    assert unseal_res["ok"] is True
    assert unseal_res["verified"] is True
    assert unseal_res["filename"] == "secret.png"
    assert unseal_res["has_file"] is True
    recovered = base64.b64decode(unseal_res["file_b64"])
    assert len(recovered) == len(payload_bytes)
    assert hashlib.sha256(recovered).hexdigest() == expected_sha256

    # Simulate Machine A restarting (fresh MantisPanelServer instance with same vault master key):
    # Root Viewing Key is deterministically derived from master key, so it still unseals!
    machine_a_restarted = _make_server(tmp_path, "machine_a_restart", "machine-a-vault-master-key-alpha")
    unseal_after_restart = machine_a_restarted.handle_stealth("/api/stealth/unseal", {"skem_json": skem_json})
    assert unseal_after_restart["ok"] is True
    assert hashlib.sha256(base64.b64decode(unseal_after_restart["file_b64"])).hexdigest() == expected_sha256


def test_malformed_recipient_rejected_and_self_seal_and_trial_scan(tmp_path: Path):
    srv = _make_server(tmp_path, "self_machine", "self-test-master-key-charlie")

    # Malformed recipient_address is rejected cleanly
    with pytest.raises(StealthKemError):
        srv.handle_stealth("/api/stealth/seal", {"recipient_address": "skem1_broken"})

    # Self-seal with empty recipient_address auto-mints an address if none exists
    data = b"self-test-payload-v0.4.2"
    seal_res = srv.handle_stealth(
        "/api/stealth/seal",
        {
            "recipient_address": "",
            "filename": "note.txt",
            "file_b64": base64.b64encode(data).decode("ascii"),
        },
    )
    assert seal_res["ok"] is True
    assert seal_res["sealed_for_recipient"] is False

    # Unseal own envelope
    opened = srv.handle_stealth("/api/stealth/unseal", {"skem_json": seal_res["skem_json"]})
    assert opened["ok"] is True
    assert opened["filename"] == "note.txt"
    assert base64.b64decode(opened["file_b64"]) == data

    # Trial Scan matches our own sealed envelope among decoys
    scan = srv.handle_stealth("/api/stealth/scan", {})
    assert scan["ok"] is True
    assert scan["packets"] == 8
    assert scan["matched"] >= 1
