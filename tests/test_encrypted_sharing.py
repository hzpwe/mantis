"""Comprehensive unit & integration tests for MANTIS Zero-Trust Encrypted File Sharing (ECDH + MNTS v1)."""

from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path
from typing import Any, Optional

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "mantis"))

from encrypted_sharing import (
    _P,
    create_share_envelope,
    decrypt_share_envelope,
    decrypt_shared_container,
    ed25519_pubkey_to_x25519,
    ed25519_seed_to_x25519_private,
)
from mantis_drive import MantisDrive
from solana_transport import Keypair, b58encode, build_share_memo_transaction


class _SharedBackend:
    name = "irys-arweave"

    def __init__(self) -> None:
        self.blobs: dict[str, bytes] = {}
        self.upload_count = 0

    def get_price(self, byte_size: int) -> int:
        return 0

    def upload_blob(
        self,
        blob: bytes,
        filename: str,
        tags: Optional[list[tuple[str, str]]] = None,
    ) -> str:
        self.upload_count += 1
        cid = f"ar_sh_{self.upload_count}_{hashlib.sha256(blob).hexdigest()[:16]}"
        self.blobs[cid] = bytes(blob)
        return cid

    def download_blob(self, cid: str) -> bytes:
        if cid not in self.blobs:
            raise FileNotFoundError(cid)
        return self.blobs[cid]


class _FakeTun:
    fee_mode = "cheap"


class _SharedChainBus:
    """In-memory Solana memo ledger shared between Alice and Bob transports."""

    def __init__(self) -> None:
        self.txs: list[tuple[str, str, int, int, set[str]]] = []
        self._slot = 5000
        self._seq = 0

    def append(self, memo: str, accounts: set[str]) -> tuple[str, int]:
        self._seq += 1
        self._slot += 1
        sig = f"bus_sig_{self._seq:06d}"
        self.txs.append((sig, memo, 5000, self._slot, set(accounts)))
        return sig, len(memo)


class _BusTransport:
    def __init__(self, kp: Keypair, bus: _SharedChainBus) -> None:
        self.keypair = kp
        self.tun = _FakeTun()
        self.bus = bus

    def send_memos_parallel(self, memos: list[str], progress_cb: Any = None) -> list[tuple[str, int]]:
        out = []
        for m in memos:
            out.append(self.bus.append(m, {self.keypair.pubkey_b58}))
        return out

    def send_share_memo(self, recipient_pubkey_bytes: bytes, memo_text: str) -> tuple[str, int]:
        recip_b58 = b58encode(recipient_pubkey_bytes)
        return self.bus.append(memo_text, {self.keypair.pubkey_b58, recip_b58})

    def fetch_memos_parallel(
        self, sigs: list[str], on_batch_cb: Any = None
    ) -> list[tuple[str, Optional[str], int, int]]:
        by_sig = {sig: (sig, m, fee, slot) for sig, m, fee, slot, _ in self.bus.txs}
        rows = [by_sig.get(s, (s, None, 5000, 0)) for s in sigs]
        if on_batch_cb is not None:
            on_batch_cb(rows)
        return rows

    def list_all_signatures(self, limit_total: Any = None, stop_before: Any = None) -> list[dict[str, Any]]:
        out = []
        for sig, _m, _fee, slot, accts in reversed(self.bus.txs):
            if self.keypair.pubkey_b58 in accts:
                out.append({"signature": sig, "slot": slot, "blockTime": 1700000000 + slot, "err": None})
        return out[:limit_total] if limit_total else out


# ---------------------------------------------------------------------------
# 1. RFC 7748 Ed25519 -> X25519 Conversion Identity & Point Validation
# ---------------------------------------------------------------------------

def test_ed25519_to_x25519_identity_across_10_random_keypairs() -> None:
    for _ in range(10):
        kp = Keypair.generate()
        x_priv = ed25519_seed_to_x25519_private(kp.seed)
        derived_x_pub = x_priv.public_key().public_bytes_raw()
        converted_x_pub = ed25519_pubkey_to_x25519(kp.pubkey_bytes)
        assert converted_x_pub == derived_x_pub


def test_ed25519_to_x25519_rejects_invalid_and_low_order_points() -> None:
    # Wrong length
    with pytest.raises(ValueError):
        ed25519_pubkey_to_x25519(b"\x00" * 31)

    # Identity point (y = 1)
    with pytest.raises(ValueError, match="low-order"):
        ed25519_pubkey_to_x25519((1).to_bytes(32, "little"))

    # Order-2 point (y = p - 1)
    with pytest.raises(ValueError, match="low-order"):
        ed25519_pubkey_to_x25519((_P - 1).to_bytes(32, "little"))

    # Order-4 point (y = 0)
    with pytest.raises(ValueError, match="low-order"):
        ed25519_pubkey_to_x25519((0).to_bytes(32, "little"))

    # y >= p
    with pytest.raises(ValueError, match=">= p"):
        ed25519_pubkey_to_x25519(_P.to_bytes(32, "little"))

    # Off-curve point (find first small y >= 2 not on Edwards25519)
    found_off_curve = False
    for y in range(2, 50):
        try:
            ed25519_pubkey_to_x25519(y.to_bytes(32, "little"))
        except ValueError as exc:
            if "not on Edwards25519" in str(exc):
                found_off_curve = True
                break
    assert found_off_curve is True


# ---------------------------------------------------------------------------
# 2. Full Alice -> Bob Share Roundtrip (Hybrid + Inline + On-Chain Inbox)
# ---------------------------------------------------------------------------

def test_alice_to_bob_hybrid_and_inline_share_roundtrip(tmp_path: Path) -> None:
    alice_kp = Keypair.generate()
    bob_kp = Keypair.generate()
    eve_kp = Keypair.generate()
    bus = _SharedChainBus()
    backend = _SharedBackend()

    alice = MantisDrive(
        transport=_BusTransport(alice_kp, bus),  # type: ignore[arg-type]
        master_key="alice-secret-password",
        pq_signer=None,
        cache_dir=tmp_path / "alice",
        network="devnet",
        storage_mode="auto",
        hybrid_threshold_bytes=32 * 1024,
        hybrid_backend=backend,
    )
    bob = MantisDrive(
        transport=_BusTransport(bob_kp, bus),  # type: ignore[arg-type]
        master_key="bob-completely-different-password",
        pq_signer=None,
        cache_dir=tmp_path / "bob",
        network="devnet",
        storage_mode="auto",
        hybrid_backend=backend,
    )
    eve = MantisDrive(
        transport=_BusTransport(eve_kp, bus),  # type: ignore[arg-type]
        master_key="eve-password",
        pq_signer=None,
        cache_dir=tmp_path / "eve",
        network="devnet",
        storage_mode="auto",
        hybrid_backend=backend,
    )

    # 1) Hybrid file (> 32 KiB): Alice shares without re-uploading!
    big_data = os.urandom(64 * 1024)
    alice.write_file("design.psd", big_data)
    uploads_before_share = backend.upload_count
    sh_hybrid = alice.share_file("design.psd", bob_kp.pubkey_b58, send_on_chain=True, note="Final cover")
    assert backend.upload_count == uploads_before_share  # Zero re-upload!
    assert sh_hybrid["share_token"].startswith("mantis-share://v1:")
    assert sh_hybrid["tx_sig"] is not None

    # Bob opens via token directly
    grant_b, pt_b = bob.decrypt_share_token(sh_hybrid["share_token"])
    assert pt_b == big_data
    assert grant_b.filename == "design.psd"
    assert grant_b.note == "Final cover"
    assert grant_b.sender_pubkey == alice_kp.pubkey_b58

    # Bob also discovers it automatically via on-chain inbox scan
    inbox = bob.scan_incoming_shares(limit=20)
    assert len(inbox) == 1
    assert inbox[0]["filename"] == "design.psd"
    assert inbox[0]["tx_sig"] == sh_hybrid["tx_sig"]

    # 2) Inline small file (<= 32 KiB): Alice auto-packs into fresh MNTH without leaking master key
    small_data = b"top secret contract terms"
    alice.write_file("terms.txt", small_data)
    sh_inline = alice.share_file("terms.txt", bob_kp.pubkey_b58, send_on_chain=False)
    assert backend.upload_count == uploads_before_share + 1
    grant_s, pt_s = bob.decrypt_share_token(sh_inline["share_token"])
    assert pt_s == small_data
    assert grant_s.filename == "terms.txt"

    # 3) Security: Eve CANNOT decrypt Bob's share token or see it in her inbox
    with pytest.raises(ValueError, match="Cannot decrypt share envelope"):
        eve.decrypt_share_token(sh_hybrid["share_token"])
    assert eve.scan_incoming_shares(limit=20) == []


# ---------------------------------------------------------------------------
# 3. Tamper & Recipient-Binding AAD Security Checks
# ---------------------------------------------------------------------------

def test_tampered_token_tampered_container_and_aad_binding() -> None:
    alice_kp = Keypair.generate()
    bob_kp = Keypair.generate()
    eve_kp = Keypair.generate()
    file_key = os.urandom(32)
    fid = os.urandom(8)

    tok, memo = create_share_envelope(
        recipient_pubkey_bytes=bob_kp.pubkey_bytes,
        sender_pubkey_b58=alice_kp.pubkey_b58,
        filename="secret.bin",
        size=100,
        sha256="aa" * 32,
        file_id=fid.hex(),
        cid="ar_test_cid",
        merkle_root="bb" * 32,
        file_key=file_key,
    )

    # Single character tamper in token fails authentication
    mid_ch = "A" if tok[-3] != "A" else "B"
    with pytest.raises(ValueError):
        decrypt_share_envelope(tok[:-3] + mid_ch + tok[-2:], bob_kp.seed, bob_kp.pubkey_bytes)

    # Recipient-binding AAD: even with Bob's private seed, passing Eve's pubkey as AAD fails
    with pytest.raises(ValueError):
        decrypt_share_envelope(tok, bob_kp.seed, eve_kp.pubkey_bytes)

    # Tampered MNTH container fails Merkle root verification
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from hybrid_storage import encrypt_hybrid_container, unwrap_file_key

    master = AESGCM(os.urandom(32))
    raw = os.urandom(40 * 1024)
    container, fid2, mr2, wk2, tc2 = encrypt_hybrid_container(raw, master)
    fk2 = unwrap_file_key(master, wk2, fid2)
    tok2, _ = create_share_envelope(
        recipient_pubkey_bytes=bob_kp.pubkey_bytes,
        sender_pubkey_b58=alice_kp.pubkey_b58,
        filename="check.bin",
        size=len(raw),
        sha256=hashlib.sha256(raw).hexdigest(),
        file_id=fid2.hex(),
        cid="ar_check",
        merkle_root=mr2.hex(),
        file_key=fk2,
        total_chunks=tc2,
    )
    grant2 = decrypt_share_envelope(tok2, bob_kp.seed, bob_kp.pubkey_bytes)
    assert decrypt_shared_container(container, grant2) == raw

    bad_container = bytearray(container)
    bad_container[-5] ^= 0x01
    with pytest.raises(ValueError, match="Merkle root mismatch"):
        decrypt_shared_container(bytes(bad_container), grant2)


# ---------------------------------------------------------------------------
# 4. Solana build_share_memo_transaction Serialization & Signature Verification
# ---------------------------------------------------------------------------

def test_build_share_memo_transaction_includes_recipient_and_verifies() -> None:
    alice = Keypair.generate()
    bob = Keypair.generate()
    fake_bh = b58encode(os.urandom(32))
    _, memo_b64 = create_share_envelope(
        recipient_pubkey_bytes=bob.pubkey_bytes,
        sender_pubkey_b58=alice.pubkey_b58,
        filename="report.pdf",
        size=123456,
        sha256="cc" * 32,
        file_id="0102030405060708",
        cid="2fx2HjhgdQH5t679NUUUqrn9J32dwuwEXxCgDTVRXeHH",
        merkle_root="dd" * 32,
        file_key=os.urandom(32),
        note="Q4 numbers",
    )

    tx = build_share_memo_transaction(alice, bob.pubkey_bytes, fake_bh, memo_b64)
    assert len(tx) <= 1232

    # Parse legacy tx: shortvec(1) + sig(64) + message
    assert tx[0] == 1
    sig = tx[1:65]
    msg = tx[65:]

    # Header: 1 required signer, 0 readonly signed, 3 readonly unsigned (recipient + Memo + ComputeBudget)
    assert msg[0:3] == bytes([1, 0, 3])
    # Account keys count = 4: [0]=alice, [1]=bob (readonly non-signer), [2]=Memo, [3]=ComputeBudget
    assert msg[3] == 4
    assert msg[4:36] == alice.pubkey_bytes
    assert msg[36:68] == bob.pubkey_bytes

    # Verify Ed25519 signature over message
    Ed25519PublicKey.from_public_bytes(alice.pubkey_bytes).verify(sig, msg)
