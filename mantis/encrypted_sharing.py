"""MANTIS Zero-Trust Encrypted File Sharing: RFC 7748 Ed25519->X25519 ECDH + MNTS v1 Envelopes."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
import time
import zlib
from dataclasses import dataclass
from typing import Any, Optional

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from hybrid_storage import (
    CONTAINER_HDR_FMT,
    CONTAINER_HDR_SIZE,
    CONTAINER_MAGIC,
    CONTAINER_VERSION,
    DEFAULT_CHUNK_SIZE,
    NONCE_SIZE,
    TAG_SIZE,
    compute_merkle_root,
)

SHARE_MAGIC = b"MNTS"
SHARE_VERSION = 1
SHARE_TOKEN_PREFIX = "mantis-share://v1:"
SHARE_HDR_SIZE = 4 + 1 + 32 + 12  # magic(4) + version(1) + eph_pub(32) + nonce(12) = 49 bytes

# Curve25519 / Edwards25519 field prime and twisted Edwards constant d
_P = (1 << 255) - 19
_D = (-121665 * pow(121666, _P - 2, _P)) % _P

# Precomputed y-coordinates of all 8 low-order torsion points on Edwards25519
_LOW_ORDER_Y: frozenset[int] = frozenset({
    0,
    1,
    _P - 1,
    26617408020502170632287687167233609607298591687569731477066713684188029449964,
    _P - 26617408020502170632287687167233609607298591687569731477066713684188029449964,
})


@dataclass
class ShareGrant:
    filename: str
    size: int
    sha256: str
    file_id: str
    cid: str
    merkle_root: str
    file_key: bytes
    chunk_size: int
    total_chunks: int
    sender_pubkey: str
    ts: int
    note: str = ""
    tx_sig: Optional[str] = None
    token: Optional[str] = None

    def public_dict(self) -> dict[str, Any]:
        return {
            "filename": self.filename,
            "size": self.size,
            "sha256": self.sha256[:12],
            "file_id": self.file_id,
            "cid": self.cid,
            "gateway_url": f"https://gateway.irys.xyz/{self.cid}" if self.cid else None,
            "sender": self.sender_pubkey,
            "ts": self.ts,
            "note": self.note,
            "tx_sig": self.tx_sig,
            "token": self.token,
        }


# ---------------------------------------------------------------------------
# 1. Pure-Python RFC 7748 Ed25519 <-> X25519 Conversion
# ---------------------------------------------------------------------------

def ed25519_pubkey_to_x25519(pubkey_bytes: bytes) -> bytes:
    """
    Convert a 32-byte compressed Ed25519 public key to its birationally equivalent
    32-byte Montgomery X25519 public key (RFC 7748), rejecting off-curve and low-order points.
    """
    if not isinstance(pubkey_bytes, (bytes, bytearray)) or len(pubkey_bytes) != 32:
        raise ValueError("Ed25519 public key must be exactly 32 bytes")
    raw = bytes(pubkey_bytes)
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    if y >= _P:
        raise ValueError("Invalid Ed25519 public key: y coordinate >= p")
    if y in _LOW_ORDER_Y:
        raise ValueError("Invalid Ed25519 public key: identity or low-order torsion point")

    # Verify point lies on Edwards25519: x^2 = (y^2 - 1) / (d*y^2 + 1) mod p is a quadratic residue
    y2 = (y * y) % _P
    num = (y2 - 1) % _P
    den = (_D * y2 + 1) % _P
    if den == 0:
        raise ValueError("Invalid Ed25519 public key: singular denominator")
    x2 = (num * pow(den, _P - 2, _P)) % _P
    if x2 == 0:
        raise ValueError("Invalid Ed25519 public key: low-order point")
    # Euler criterion: x2^((p-1)/2) mod p == 1 iff x2 is a quadratic residue mod p
    if pow(x2, (_P - 1) // 2, _P) != 1:
        raise ValueError("Invalid Ed25519 public key: point is not on Edwards25519 curve")

    # Birational map: u = (1 + y) / (1 - y) mod p
    u = ((1 + y) * pow((1 - y) % _P, _P - 2, _P)) % _P
    if u == 0:
        raise ValueError("Invalid Ed25519 public key: degenerate Montgomery u=0")
    return u.to_bytes(32, "little")


def ed25519_seed_to_x25519_private(seed_bytes: bytes) -> X25519PrivateKey:
    """Convert a 32-byte Ed25519 private seed into the corresponding X25519PrivateKey (RFC 8032/7748)."""
    if not isinstance(seed_bytes, (bytes, bytearray)) or len(seed_bytes) != 32:
        raise ValueError("Ed25519 private seed must be exactly 32 bytes")
    h = bytearray(hashlib.sha512(bytes(seed_bytes)).digest()[:32])
    h[0] &= 248
    h[31] &= 127
    h[31] |= 64
    return X25519PrivateKey.from_private_bytes(bytes(h))


def _derive_share_sym_key(
    shared_secret: bytes,
    eph_pub_bytes: bytes,
    recipient_x25519_bytes: bytes,
) -> bytes:
    if all(b == 0 for b in shared_secret):
        raise ValueError("Rejected all-zero X25519 shared secret")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=eph_pub_bytes + recipient_x25519_bytes,
        info=b"MANTIS-SHARE-V1",
    ).derive(shared_secret)


# ---------------------------------------------------------------------------
# 2. MNTS v1 Encrypted Share Envelope (Token + Solana Memo)
# ---------------------------------------------------------------------------

def _encode_envelope_token(env_bytes: bytes) -> str:
    b64u = base64.urlsafe_b64encode(env_bytes).rstrip(b"=").decode("ascii")
    return f"{SHARE_TOKEN_PREFIX}{b64u}"


def _decode_envelope_bytes(token_or_memo: str) -> bytes:
    s = (token_or_memo or "").strip()
    if not s:
        raise ValueError("Share token is empty")
    if s.startswith(SHARE_TOKEN_PREFIX):
        b64u = s[len(SHARE_TOKEN_PREFIX) :].strip()
        pad = "=" * ((4 - len(b64u) % 4) % 4)
        return base64.urlsafe_b64decode(b64u + pad)
    return base64.b64decode(s)


def create_share_envelope(
    *,
    recipient_pubkey_bytes: bytes,
    sender_pubkey_b58: str,
    filename: str,
    size: int,
    sha256: str,
    file_id: str,
    cid: str,
    merkle_root: str,
    file_key: bytes,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    total_chunks: int = 1,
    note: str = "",
    ts: Optional[int] = None,
) -> tuple[str, str]:
    """
    Create an ECDH-encrypted MNTS v1 share envelope for recipient_pubkey_bytes.
    Returns (share_token, memo_b64) where share_token starts with mantis-share://v1:.
    """
    if len(file_key) != 32:
        raise ValueError("file_key must be exactly 32 bytes")
    recip_x25519_bytes = ed25519_pubkey_to_x25519(recipient_pubkey_bytes)
    recip_x25519_pub = X25519PublicKey.from_public_bytes(recip_x25519_bytes)

    eph_priv = X25519PrivateKey.generate()
    eph_pub_bytes = eph_priv.public_key().public_bytes_raw()
    shared = eph_priv.exchange(recip_x25519_pub)
    sym_key = _derive_share_sym_key(shared, eph_pub_bytes, recip_x25519_bytes)

    payload_obj: dict[str, Any] = {
        "f": filename.lstrip("/"),
        "sz": int(size),
        "h": str(sha256),
        "fid": str(file_id),
        "cid": str(cid),
        "mr": str(merkle_root),
        "k": base64.b64encode(file_key).decode("ascii"),
        "cs": int(chunk_size),
        "tc": int(total_chunks),
        "from": str(sender_pubkey_b58),
        "ts": int(ts if ts is not None else time.time()),
    }
    clean_note = (note or "").strip()[:140]
    if clean_note:
        payload_obj["note"] = clean_note

    raw_json = json.dumps(payload_obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    compressed = zlib.compress(raw_json, level=9)

    nonce = os.urandom(NONCE_SIZE)
    aad = SHARE_MAGIC + bytes([SHARE_VERSION]) + eph_pub_bytes + bytes(recipient_pubkey_bytes)
    ciphertext = AESGCM(sym_key).encrypt(nonce, compressed, aad)

    env_bytes = SHARE_MAGIC + bytes([SHARE_VERSION]) + eph_pub_bytes + nonce + ciphertext
    share_token = _encode_envelope_token(env_bytes)
    memo_b64 = base64.b64encode(env_bytes).decode("ascii")
    return share_token, memo_b64


def decrypt_share_envelope(
    token_or_memo: str,
    recipient_seed: bytes,
    recipient_pubkey_bytes: bytes,
) -> ShareGrant:
    """
    Decrypt an MNTS v1 share token or Solana Memo using the recipient's Ed25519 wallet key.
    Raises ValueError if invalid, tampered, or not addressed to this wallet.
    """
    try:
        env = _decode_envelope_bytes(token_or_memo)
    except Exception as exc:
        raise ValueError(f"Malformed share token encoding: {exc}") from exc

    if len(env) < SHARE_HDR_SIZE + TAG_SIZE + 1:
        raise ValueError("Share envelope is truncated")
    if env[:4] != SHARE_MAGIC:
        raise ValueError("Invalid share envelope magic header")
    version = env[4]
    if version != SHARE_VERSION:
        raise ValueError(f"Unsupported share envelope version: {version}")

    eph_pub_bytes = env[5:37]
    nonce = env[37:49]
    ciphertext = env[49:]

    recip_x25519_priv = ed25519_seed_to_x25519_private(recipient_seed)
    recip_x25519_bytes = ed25519_pubkey_to_x25519(recipient_pubkey_bytes)
    try:
        eph_pub = X25519PublicKey.from_public_bytes(eph_pub_bytes)
        shared = recip_x25519_priv.exchange(eph_pub)
        sym_key = _derive_share_sym_key(shared, eph_pub_bytes, recip_x25519_bytes)
        aad = SHARE_MAGIC + bytes([version]) + eph_pub_bytes + bytes(recipient_pubkey_bytes)
        compressed = AESGCM(sym_key).decrypt(nonce, ciphertext, aad)
        raw_json = zlib.decompress(compressed)
        obj = json.loads(raw_json.decode("utf-8"))
    except Exception as exc:
        raise ValueError("Cannot decrypt share envelope: wrong recipient wallet or tampered token") from exc

    file_key = base64.b64decode(obj["k"])
    if len(file_key) != 32:
        raise ValueError("Invalid file encryption key inside share envelope")

    return ShareGrant(
        filename=str(obj["f"]),
        size=int(obj["sz"]),
        sha256=str(obj["h"]),
        file_id=str(obj["fid"]),
        cid=str(obj["cid"]),
        merkle_root=str(obj["mr"]),
        file_key=file_key,
        chunk_size=int(obj.get("cs", DEFAULT_CHUNK_SIZE)),
        total_chunks=int(obj.get("tc", 1)),
        sender_pubkey=str(obj.get("from", "")),
        ts=int(obj.get("ts", 0)),
        note=str(obj.get("note", "")),
        token=_encode_envelope_token(env),
    )


def try_decrypt_share_memo(
    memo_text: str,
    recipient_seed: bytes,
    recipient_pubkey_bytes: bytes,
) -> Optional[ShareGrant]:
    """Fast-path check for scanning on-chain memos; returns ShareGrant or None if not an MNTS drop for us."""
    if not memo_text or len(memo_text) < 60:
        return None
    if not memo_text.startswith("TU5U"):
        return None
    try:
        return decrypt_share_envelope(memo_text, recipient_seed, recipient_pubkey_bytes)
    except Exception:
        return None


# ---------------------------------------------------------------------------
# 3. Decrypt Shared MNTH Container Using ShareGrant FEK
# ---------------------------------------------------------------------------

def decrypt_shared_container(container: bytes, grant: ShareGrant) -> bytes:
    """Verify MNTH header, file_id, Merkle root, decrypt chunks with grant.file_key, and verify SHA-256."""
    if len(container) < CONTAINER_HDR_SIZE:
        raise ValueError("Shared container is truncated")
    magic, version, fid, _chunk_size, total_chunks = struct.unpack(
        CONTAINER_HDR_FMT, container[:CONTAINER_HDR_SIZE]
    )
    if magic != CONTAINER_MAGIC:
        raise ValueError("Invalid shared container magic header")
    if version != CONTAINER_VERSION:
        raise ValueError(f"Unsupported shared container version: {version}")
    if fid.hex() != grant.file_id:
        raise ValueError("Container file_id does not match share grant")

    frames: list[bytes] = []
    leaf_hashes: list[bytes] = []
    offset = CONTAINER_HDR_SIZE
    for _ in range(total_chunks):
        if offset + 4 > len(container):
            raise ValueError("Truncated chunk length prefix")
        (frame_len,) = struct.unpack(">I", container[offset : offset + 4])
        offset += 4
        frame = container[offset : offset + frame_len]
        if len(frame) != frame_len or frame_len < NONCE_SIZE + TAG_SIZE:
            raise ValueError("Corrupted encrypted chunk")
        offset += frame_len
        frames.append(frame)
        leaf_hashes.append(hashlib.sha256(b"\x00" + frame).digest())

    if offset != len(container):
        raise ValueError("Unexpected trailing bytes in shared container")

    actual_root = compute_merkle_root(leaf_hashes).hex()
    if actual_root != grant.merkle_root:
        raise ValueError(
            f"Merkle root mismatch: expected {grant.merkle_root}, got {actual_root}"
        )

    file_cipher = AESGCM(grant.file_key)
    plaintext = bytearray()
    for idx, frame in enumerate(frames):
        aad = struct.pack(">8sII", fid, idx, total_chunks)
        plaintext.extend(file_cipher.decrypt(frame[:NONCE_SIZE], frame[NONCE_SIZE:], aad))

    result = bytes(plaintext)
    if grant.sha256 and hashlib.sha256(result).hexdigest() != grant.sha256:
        raise ValueError("Plaintext SHA-256 mismatch after shared file decryption")
    return result
