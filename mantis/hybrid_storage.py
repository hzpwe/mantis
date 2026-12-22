"""MANTIS Hybrid Decentralized Storage: MNTH Encrypted Container + Pure-Python ANS-104 Irys/Arweave Backend."""

from __future__ import annotations

import base64
import hashlib
import os
import struct
from dataclasses import dataclass
from typing import Any, Callable, Optional, Protocol

import requests

from privacy import get_active_privacy


def _privacy_request(method: str, url: str, **kwargs: Any) -> requests.Response:
    sess = get_active_privacy().create_session(strict_probe=True)
    return sess.request(method, url, **kwargs)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

CONTAINER_MAGIC = b"MNTH"
CONTAINER_VERSION = 1
DEFAULT_CHUNK_SIZE = 256 * 1024  # 256 KiB per encrypted chunk
NONCE_SIZE = 12
TAG_SIZE = 16
CONTAINER_HDR_FMT = ">4sB8sII"  # magic(4), version(1), file_id(8), chunk_size(4), total_chunks(4) = 21 bytes
CONTAINER_HDR_SIZE = struct.calcsize(CONTAINER_HDR_FMT)

HYBRID_AUTO_THRESHOLD_BYTES = 4 * 1024      # 32 KiB default auto-hybrid threshold
HYBRID_HARD_LIMIT_BYTES = 1024 * 1024 * 1024  # 1 GB cap for hybrid mode

ANS104_SIG_TYPE_SOLANA = 2  # Ed25519 Solana (64-byte sig, 32-byte owner)
IRYS_DEVNET_URL = "https://devnet.irys.xyz"
IRYS_MAINNET_URL = "https://uploader.irys.xyz"
IRYS_FREE_THRESHOLD_BYTES = 100 * 1024  # Irys subsidizes DataItems < 100 KiB
DEFAULT_GATEWAYS = (
    "https://gateway.irys.xyz",
    "https://arweave.net",
    "https://ar-io.net",
)


@dataclass
class HybridBlobResult:
    file_id_hex: str
    backend: str
    cid: str
    merkle_root_hex: str
    wrapped_key_b64: str
    plaintext_size: int
    ciphertext_size: int
    plaintext_sha256: str
    chunk_size: int
    total_chunks: int


class StorageBackend(Protocol):
    name: str

    def upload_blob(
        self,
        blob: bytes,
        filename: str,
        tags: Optional[list[tuple[str, str]]] = None,
    ) -> str: ...

    def download_blob(self, cid: str) -> bytes: ...

    def get_price(self, byte_size: int) -> int: ...


# ---------------------------------------------------------------------------
# 1. Domain-separated SHA-256 Merkle Tree + MNTH Encrypted Container
# ---------------------------------------------------------------------------

def compute_merkle_root(leaf_hashes: list[bytes]) -> bytes:
    """Compute domain-separated SHA-256 Merkle root over leaf hashes."""
    if not leaf_hashes:
        return hashlib.sha256(b"").digest()
    level = list(leaf_hashes)
    while len(level) > 1:
        nxt: list[bytes] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(hashlib.sha256(b"\x01" + left + right).digest())
        level = nxt
    return level[0]


def wrap_file_key(master_aesgcm: AESGCM, file_key: bytes, file_id: bytes) -> str:
    """Wrap a random 32-byte per-file key (FEK) with the vault master AES-256-GCM cipher."""
    nonce = os.urandom(NONCE_SIZE)
    ct = master_aesgcm.encrypt(nonce, file_key, file_id)
    return base64.b64encode(nonce + ct).decode("ascii")


def unwrap_file_key(master_aesgcm: AESGCM, wrapped_key_b64: str, file_id: bytes) -> bytes:
    """Unwrap a per-file key (FEK) using the vault master AES-256-GCM cipher."""
    raw = base64.b64decode(wrapped_key_b64)
    if len(raw) < NONCE_SIZE + TAG_SIZE + 32:
        raise ValueError("Invalid wrapped file key length")
    return master_aesgcm.decrypt(raw[:NONCE_SIZE], raw[NONCE_SIZE:], file_id)


def encrypt_hybrid_container(
    data: bytes,
    master_aesgcm: AESGCM,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    file_id: Optional[bytes] = None,
    progress_cb: Optional[Callable[[int, int], None]] = None,
) -> tuple[bytes, bytes, bytes, str, int]:
    """
    Encrypt plaintext bytes into a self-describing MNTH container.
    Returns (container_bytes, file_id, merkle_root, wrapped_key_b64, total_chunks).
    """
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    fid = file_id if file_id is not None else os.urandom(8)
    if len(fid) != 8:
        raise ValueError("file_id must be exactly 8 bytes")

    file_key = os.urandom(32)
    file_cipher = AESGCM(file_key)
    wrapped_key_b64 = wrap_file_key(master_aesgcm, file_key, fid)

    view = memoryview(data)
    total_chunks = 1 if len(view) == 0 else (len(view) + chunk_size - 1) // chunk_size

    out = bytearray(struct.pack(CONTAINER_HDR_FMT, CONTAINER_MAGIC, CONTAINER_VERSION, fid, chunk_size, total_chunks))
    leaf_hashes: list[bytes] = []

    for idx in range(total_chunks):
        start = idx * chunk_size
        chunk = view[start : start + chunk_size]
        nonce = os.urandom(NONCE_SIZE)
        aad = struct.pack(">8sII", fid, idx, total_chunks)
        ct = file_cipher.encrypt(nonce, chunk, aad)
        frame = nonce + ct
        out.extend(struct.pack(">I", len(frame)))
        out.extend(frame)
        leaf_hashes.append(hashlib.sha256(b"\x00" + frame).digest())
        if progress_cb is not None:
            try:
                progress_cb(idx + 1, total_chunks)
            except Exception:
                pass

    merkle_root = compute_merkle_root(leaf_hashes)
    return bytes(out), fid, merkle_root, wrapped_key_b64, total_chunks


def decrypt_hybrid_container(
    container: bytes,
    master_aesgcm: AESGCM,
    expected_file_id_hex: str,
    expected_merkle_root_hex: str,
    wrapped_key_b64: str,
) -> bytes:
    """Verify MNTH header, file_id, and Merkle root, unwrap FEK, and decrypt all chunks."""
    if len(container) < CONTAINER_HDR_SIZE:
        raise ValueError("Hybrid container is truncated")
    magic, version, fid, _chunk_size, total_chunks = struct.unpack(
        CONTAINER_HDR_FMT, container[:CONTAINER_HDR_SIZE]
    )
    if magic != CONTAINER_MAGIC:
        raise ValueError("Invalid hybrid container magic header")
    if version != CONTAINER_VERSION:
        raise ValueError(f"Unsupported hybrid container version: {version}")
    if fid.hex() != expected_file_id_hex:
        raise ValueError("Container file_id does not match Solana manifest")

    view = memoryview(container)
    spans: list[tuple[int, int]] = []
    leaf_hashes: list[bytes] = []
    offset = CONTAINER_HDR_SIZE
    for _ in range(total_chunks):
        if offset + 4 > len(view):
            raise ValueError("Truncated chunk length prefix")
        (frame_len,) = struct.unpack(">I", view[offset : offset + 4])
        offset += 4
        if offset + frame_len > len(view) or frame_len < NONCE_SIZE + TAG_SIZE:
            raise ValueError("Corrupted encrypted chunk")
        frame = view[offset : offset + frame_len]
        spans.append((offset, frame_len))
        offset += frame_len
        leaf_hashes.append(hashlib.sha256(b"\x00" + frame).digest())

    if offset != len(view):
        raise ValueError("Unexpected trailing bytes in hybrid container")

    actual_root = compute_merkle_root(leaf_hashes).hex()
    if actual_root != expected_merkle_root_hex:
        raise ValueError(
            f"Merkle root mismatch: expected {expected_merkle_root_hex}, got {actual_root}"
        )

    file_key = unwrap_file_key(master_aesgcm, wrapped_key_b64, fid)
    file_cipher = AESGCM(file_key)

    plaintext = bytearray()
    for idx, (start, frame_len) in enumerate(spans):
        frame = view[start : start + frame_len]
        aad = struct.pack(">8sII", fid, idx, total_chunks)
        plaintext.extend(file_cipher.decrypt(frame[:NONCE_SIZE], frame[NONCE_SIZE:], aad))
    return bytes(plaintext)


# ---------------------------------------------------------------------------
# 2. Pure-Python ANS-104 Solana DataItem Builder & Ed25519 Verifier
# ---------------------------------------------------------------------------

def encode_avro_zigzag(n: int) -> bytes:
    """Encode signed 64-bit integer using Apache Avro ZigZag varint encoding."""
    zz = (n << 1) ^ (n >> 63)
    out = bytearray()
    while (zz & ~0x7F) != 0:
        out.append((zz & 0x7F) | 0x80)
        zz >>= 7
    out.append(zz & 0x7F)
    return bytes(out)


def encode_ans104_tags(tags: Optional[list[tuple[str, str]]]) -> bytes:
    """Encode ANS-104 tags array as Apache Avro binary."""
    if not tags:
        return b""
    buf = bytearray(encode_avro_zigzag(len(tags)))
    for name, value in tags:
        nb = name.encode("utf-8")
        vb = value.encode("utf-8")
        buf.extend(encode_avro_zigzag(len(nb)))
        buf.extend(nb)
        buf.extend(encode_avro_zigzag(len(vb)))
        buf.extend(vb)
    buf.append(0)
    return bytes(buf)


def ans104_deep_hash(item: bytes | list[Any]) -> bytes:
    """Compute Arweave/ANS-104 recursive SHA-384 deep-hash."""
    if isinstance(item, (bytes, bytearray)):
        raw = bytes(item)
        tag = b"blob" + str(len(raw)).encode("ascii")
        return hashlib.sha384(
            hashlib.sha384(tag).digest() + hashlib.sha384(raw).digest()
        ).digest()
    tag = b"list" + str(len(item)).encode("ascii")
    acc = hashlib.sha384(tag).digest()
    for sub in item:
        acc = hashlib.sha384(acc + ans104_deep_hash(sub)).digest()
    return acc


def build_ans104_data_item(
    keypair: Any,
    data: bytes,
    tags: Optional[list[tuple[str, str]]] = None,
    target: bytes = b"",
    anchor: bytes = b"",
) -> tuple[bytes, str]:
    """
    Build and Ed25519-sign an ANS-104 DataItem (signature_type=2 for Solana).
    Returns (raw_data_item_bytes, base64url_id).
    """
    if target and len(target) != 32:
        raise ValueError("ANS-104 target must be 32 bytes when present")
    if anchor and len(anchor) != 32:
        raise ValueError("ANS-104 anchor must be 32 bytes when present")

    owner = bytes(keypair.pubkey_bytes)
    if len(owner) != 32:
        raise ValueError("Solana public key must be 32 bytes")

    tag_list = list(tags or [])
    tags_bytes = encode_ans104_tags(tag_list)

    signing_digest = ans104_deep_hash([
        b"dataitem",
        b"1",
        str(ANS104_SIG_TYPE_SOLANA).encode("ascii"),
        owner,
        target,
        anchor,
        tags_bytes,
        data,
    ])
    signature = bytes(keypair.sign(signing_digest))
    if len(signature) != 64:
        raise ValueError("Ed25519 signature must be 64 bytes")

    buf = bytearray()
    buf.extend(struct.pack("<H", ANS104_SIG_TYPE_SOLANA))
    buf.extend(signature)
    buf.extend(owner)
    if target:
        buf.append(1)
        buf.extend(target)
    else:
        buf.append(0)
    if anchor:
        buf.append(1)
        buf.extend(anchor)
    else:
        buf.append(0)
    buf.extend(struct.pack("<QQ", len(tag_list), len(tags_bytes)))
    buf.extend(tags_bytes)
    buf.extend(data)

    item_id = base64.urlsafe_b64encode(hashlib.sha256(signature).digest()).rstrip(b"=").decode("ascii")
    return bytes(buf), item_id


def verify_ans104_data_item(raw_item: bytes) -> bool:
    """Parse an ANS-104 Solana DataItem and verify its SHA-384 deep-hash Ed25519 signature."""
    if len(raw_item) < 2 + 64 + 32 + 2 + 16:
        return False
    (sig_type,) = struct.unpack("<H", raw_item[0:2])
    if sig_type != ANS104_SIG_TYPE_SOLANA:
        return False
    sig = raw_item[2:66]
    owner = raw_item[66:98]
    off = 98
    t_flag = raw_item[off]
    off += 1
    if t_flag == 1:
        target = raw_item[off : off + 32]
        off += 32
    elif t_flag == 0:
        target = b""
    else:
        return False
    a_flag = raw_item[off]
    off += 1
    if a_flag == 1:
        anchor = raw_item[off : off + 32]
        off += 32
    elif a_flag == 0:
        anchor = b""
    else:
        return False
    if off + 16 > len(raw_item):
        return False
    _num_tags, num_tag_bytes = struct.unpack("<QQ", raw_item[off : off + 16])
    off += 16
    if off + num_tag_bytes > len(raw_item):
        return False
    tags_bytes = raw_item[off : off + num_tag_bytes]
    data = raw_item[off + num_tag_bytes :]

    digest = ans104_deep_hash([
        b"dataitem",
        b"1",
        str(sig_type).encode("ascii"),
        owner,
        target,
        anchor,
        tags_bytes,
        data,
    ])
    try:
        Ed25519PublicKey.from_public_bytes(owner).verify(sig, digest)
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# 3. Irys / Arweave Storage Backend (Paid Directly From Solana Wallet)
# ---------------------------------------------------------------------------

class IrysArweaveBackend:
    """Permanent Arweave storage via Irys, signed and funded directly by the user's Solana wallet."""

    name = "irys-arweave"

    def __init__(
        self,
        network: str = "devnet",
        keypair: Any = None,
        transport: Any = None,
        node_url: Optional[str] = None,
        gateways: Optional[tuple[str, ...]] = None,
        timeout: float = 30.0,
    ):
        self.network = "mainnet" if network == "mainnet" else "devnet"
        self.node_url = (node_url or (IRYS_MAINNET_URL if self.network == "mainnet" else IRYS_DEVNET_URL)).rstrip("/")
        self.keypair = keypair
        self.transport = transport
        self.gateways = gateways or DEFAULT_GATEWAYS
        self.timeout = timeout
        self._cached_deposit_addr: Optional[str] = None

    def get_info(self) -> dict[str, Any]:
        r = _privacy_request("GET", f"{self.node_url}/info", timeout=min(self.timeout, 12.0))
        r.raise_for_status()
        return r.json()

    def get_deposit_address(self) -> str:
        if self._cached_deposit_addr:
            return self._cached_deposit_addr
        info = self.get_info()
        addr = str((info.get("addresses") or {}).get("solana") or "").strip()
        if not addr:
            raise RuntimeError("Irys node /info did not return a Solana deposit address")
        self._cached_deposit_addr = addr
        return addr

    def get_price(self, byte_size: int) -> int:
        """Query Irys storage price in Solana lamports (0 for subsidized uploads < 100 KiB)."""
        sz = max(1, int(byte_size))
        if sz < IRYS_FREE_THRESHOLD_BYTES:
            return 0
        r = _privacy_request("GET", f"{self.node_url}/price/solana/{sz}", timeout=min(self.timeout, 10.0))
        r.raise_for_status()
        return int(r.text.strip())

    def get_balance(self, address: Optional[str] = None) -> int:
        addr = address or (self.keypair.pubkey_b58 if self.keypair is not None else "")
        if not addr:
            raise ValueError("Solana address is required to check Irys balance")
        r = _privacy_request("GET", 
            f"{self.node_url}/account/balance/solana",
            params={"address": addr},
            timeout=min(self.timeout, 10.0),
        )
        r.raise_for_status()
        body = r.json()
        return int(body.get("balance", 0))

    def fund_if_needed(self, required_lamports: int, transport: Any = None) -> Optional[str]:
        """Top up the user's Irys Solana account if balance < required_lamports."""
        if required_lamports <= 0:
            return None
        tr = transport or self.transport
        if tr is None:
            raise RuntimeError("Solana transport is required to fund Irys storage")
        cur_bal = self.get_balance(tr.keypair.pubkey_b58)
        if cur_bal >= required_lamports:
            return None
        # Add 15% safety margin for price fluctuation
        deficit = int((required_lamports - cur_bal) * 1.15) + 1_000
        deposit_addr = self.get_deposit_address()
        tx_sig = tr.transfer_sol(deposit_addr, deficit)
        # Notify Irys node of the confirmed Solana funding transaction
        resp = _privacy_request("POST", 
            f"{self.node_url}/account/balance/solana",
            json={"tx_id": tx_sig},
            timeout=self.timeout,
        )
        if resp.status_code not in (200, 201, 202):
            raise RuntimeError(f"Irys funding confirmation failed ({resp.status_code}): {resp.text[:200]}")
        return tx_sig

    def upload_blob(
        self,
        blob: bytes,
        filename: str,
        tags: Optional[list[tuple[str, str]]] = None,
    ) -> str:
        """Sign an ANS-104 DataItem with the user's Solana keypair and upload it to Irys/Arweave."""
        if self.keypair is None:
            raise RuntimeError("Solana keypair is required to sign Irys DataItems")
        item_tags = [
            ("Content-Type", "application/octet-stream"),
            ("App-Name", "MANTIS-Drive"),
            ("App-Version", "1"),
            ("Container-Format", "MNTH-v1"),
        ]
        if tags:
            item_tags.extend(tags)

        raw_item, fallback_id = build_ans104_data_item(self.keypair, blob, tags=item_tags)

        if len(raw_item) >= IRYS_FREE_THRESHOLD_BYTES:
            price = self.get_price(len(raw_item))
            self.fund_if_needed(price)

        resp = _privacy_request("POST", 
            f"{self.node_url}/tx/solana",
            data=raw_item,
            headers={"Content-Type": "application/octet-stream"},
            timeout=max(self.timeout, 120.0),
        )
        if resp.status_code == 402:
            # Explicit top-up retry if price shifted right before upload
            price = self.get_price(len(raw_item))
            self.fund_if_needed(max(price, 10_000))
            resp = _privacy_request("POST", 
                f"{self.node_url}/tx/solana",
                data=raw_item,
                headers={"Content-Type": "application/octet-stream"},
                timeout=max(self.timeout, 120.0),
            )
        if resp.status_code not in (200, 201):
            raise RuntimeError(f"Irys upload failed ({resp.status_code}): {resp.text[:300]}")
        try:
            return str(resp.json().get("id") or fallback_id)
        except Exception:
            return fallback_id

    def download_blob(self, cid: str) -> bytes:
        """Download an encrypted MNTH container from Irys / Arweave gateways with automatic fallback."""
        urls = [f"{gw.rstrip('/')}/{cid}" for gw in self.gateways]
        if self.network == "devnet":
            urls.insert(1, f"{self.node_url}/tx/{cid}/data")
        last_err: Optional[str] = None
        for url in urls:
            try:
                r = _privacy_request("GET", url, timeout=max(self.timeout, 60.0))
                if r.status_code == 200 and r.content:
                    return r.content
                last_err = f"{url} -> HTTP {r.status_code}"
            except Exception as exc:
                last_err = f"{url} -> {exc}"
        raise RuntimeError(f"Failed to download hybrid blob {cid} from Arweave/Irys gateways ({last_err})")


def upload_hybrid_file(
    data: bytes,
    master_aesgcm: AESGCM,
    backend: StorageBackend,
    progress_cb: Optional[Callable[[int, int], None]] = None,
) -> HybridBlobResult:
    """Encrypt plaintext into MNTH container and upload to the configured decentralized backend."""
    container, fid, merkle_root, wrapped_key_b64, total_chunks = encrypt_hybrid_container(
        data=data,
        master_aesgcm=master_aesgcm,
        progress_cb=progress_cb,
    )
    cid = backend.upload_blob(container, f"{fid.hex()}.mnth")
    return HybridBlobResult(
        file_id_hex=fid.hex(),
        backend=backend.name,
        cid=cid,
        merkle_root_hex=merkle_root.hex(),
        wrapped_key_b64=wrapped_key_b64,
        plaintext_size=len(data),
        ciphertext_size=len(container),
        plaintext_sha256=hashlib.sha256(data).hexdigest(),
        chunk_size=DEFAULT_CHUNK_SIZE,
        total_chunks=total_chunks,
    )


def download_hybrid_file(
    meta: dict[str, Any],
    master_aesgcm: AESGCM,
    backend: StorageBackend,
) -> bytes:
    """Download, verify Merkle root + SHA-256, and decrypt a hybrid file described by a Solana manifest entry."""
    cid = str(meta["cid"])
    file_id_hex = str(meta.get("file_id") or meta["id"])
    merkle_root_hex = str(meta["merkle_root"])
    wrapped_key_b64 = str(meta["wrapped_key"])

    container = backend.download_blob(cid)
    plaintext = decrypt_hybrid_container(
        container=container,
        master_aesgcm=master_aesgcm,
        expected_file_id_hex=file_id_hex,
        expected_merkle_root_hex=merkle_root_hex,
        wrapped_key_b64=wrapped_key_b64,
    )
    from padding import unpad_plaintext

    unpadded = unpad_plaintext(plaintext)
    expected_sha = str(meta.get("sha256") or "")
    if expected_sha and hashlib.sha256(unpadded).hexdigest() != expected_sha:
        if hashlib.sha256(plaintext).hexdigest() != expected_sha:
            raise ValueError("Plaintext SHA-256 mismatch after hybrid decryption")
        return plaintext
    return unpadded
