"""End-to-end two-machine Zcash x StealthKEM transfer tests (v0.4.3)."""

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
    data = b"self-test-payload-v0.4.3"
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


def test_save_to_downloads_sanitizes_dedups_and_guards_actions(tmp_path: Path):
    srv = _make_server(tmp_path, "dl_machine", "dl-test-master-key-delta")
    srv._downloads_dir = tmp_path / "Downloads"

    # Before any file is sealed, copy-file and reveal-file must reject cleanly
    with pytest.raises(StealthKemError):
        srv.handle_stealth("/api/stealth/copy-file", {})
    with pytest.raises(StealthKemError):
        srv.handle_stealth("/api/stealth/reveal-file", {})

    # Seal with path-traversal filename + save_to_downloads=True
    payload = b"hello-downloads-v0.4.3"
    r1 = srv.handle_stealth(
        "/api/stealth/seal",
        {
            "filename": r"../../evil\secret:photo?.png",
            "file_b64": base64.b64encode(payload).decode("ascii"),
            "save_to_downloads": True,
        },
    )
    assert r1["ok"] is True
    p1 = Path(r1["saved_path"])
    assert p1.is_file()
    assert p1.parent == (tmp_path / "Downloads").resolve()
    assert p1.name == "secret_photo_.png.skem"
    assert srv._last_saved_skem_path == p1

    # Second save with same filename auto-dedups to -1.skem
    r2 = srv.handle_stealth(
        "/api/stealth/seal",
        {
            "filename": "secret_photo_.png",
            "file_b64": base64.b64encode(payload).decode("ascii"),
            "save_to_downloads": True,
        },
    )
    p2 = Path(r2["saved_path"])
    assert p2.is_file()
    assert p2.name == "secret_photo_.png-1.skem"
    assert srv._last_saved_skem_path == p2

    # Unsealing the saved file from disk recovers exact bytes
    opened = srv.handle_stealth("/api/stealth/unseal", {"skem_json": p2.read_text(encoding="utf-8")})
    assert opened["ok"] is True
    assert base64.b64decode(opened["file_b64"]) == payload


def test_send_via_solana_tags_zcash_and_unseals_roundtrip(tmp_path: Path):
    from types import SimpleNamespace

    sender = _make_server(tmp_path, "sol_sender", "sol-sender-master-key-echo")
    recipient = _make_server(tmp_path, "sol_recipient", "sol-recipient-master-key-foxtrot")
    sender._downloads_dir = tmp_path / "Downloads"

    # Recipient mints a StealthKEM ghost address
    mint_res = recipient.handle_stealth("/api/stealth/mint", {})
    ghost_addr = mint_res["minted"]["copy_address"]

    # Sender seals a file to recipient's ghost address and saves to Downloads
    secret_bytes = b"solana-delivered-zcash-skem-payload-v0.4.3-" + os.urandom(2048)
    seal_res = sender.handle_stealth(
        "/api/stealth/seal",
        {
            "recipient_address": ghost_addr,
            "filename": "classified.png",
            "file_b64": base64.b64encode(secret_bytes).decode("ascii"),
            "save_to_downloads": True,
        },
    )
    assert seal_res["ok"] is True

    # Mock drive layer on sender + recipient
    stored_blobs: dict[str, bytes] = {}
    share_records: dict[str, dict] = {}

    class _FakeSenderDrive:
        def write_file(self, filename: str, data: bytes):
            stored_blobs[filename] = data
            return {"filename": filename, "size": len(data)}

        def share_file(self, filename: str, recip: str, send_on_chain: bool = False, note: str = ""):
            tok = f"mantis-share://v1:mock-{filename}"
            share_records[tok] = {
                "filename": filename,
                "recipient": recip,
                "send_on_chain": send_on_chain,
                "note": note,
                "bytes": stored_blobs[filename],
            }
            return {
                "ok": True,
                "filename": filename,
                "recipient": recip,
                "tx_sig": "5MockSolanaTxSigZcashSkem1111111111111111111",
                "explorer_url": "https://explorer.solana.com/tx/5MockSolanaTxSigZcashSkem1111111111111111111?cluster=devnet",
                "share_token": tok,
                "note": note,
            }

    class _FakeRecipientDrive:
        def decrypt_share_token(self, token: str):
            rec = share_records[token]
            grant = SimpleNamespace(
                filename=rec["filename"],
                sender_pubkey="SenderPubkey11111111111111111111111111111111",
                note=rec["note"],
            )
            return grant, rec["bytes"]

    sender.drive = _FakeSenderDrive()
    recipient.drive = _FakeRecipientDrive()

    send_res = sender.handle_stealth(
        "/api/stealth/send-via-solana",
        {"recipient": "RecipientSolanaWallet11111111111111111111111"},
    )
    assert send_res["ok"] is True
    assert send_res["tx_sig"].startswith("5MockSolanaTxSig")
    assert "[ZCASH·SKEM]" in send_res["note"]
    tok = send_res["share_token"]
    assert share_records[tok]["send_on_chain"] is True
    assert "[ZCASH·SKEM]" in share_records[tok]["note"]

    # Recipient clicks 1-click UNSEAL on the incoming Zcash share
    unsealed = recipient.handle_stealth("/api/stealth/unseal-share", {"token": tok})
    assert unsealed["ok"] is True
    assert unsealed["verified"] is True
    assert unsealed["filename"] == "classified.png"
    assert "[ZCASH·SKEM]" in unsealed["note"]
    assert base64.b64decode(unsealed["file_b64"]) == secret_bytes
