"""MANTIS-DISK Cryptographic & Sector Engine (AES-256-GCM + Zero-Trace Mutable Key Buffer + PQ Sig Memo)."""

from __future__ import annotations

import base64
import json
import os
import struct
import zlib
from dataclasses import dataclass
from typing import Any, Optional

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = b"MNT1"
KIND_SECTOR = 1
KIND_MANIFEST = 2
KIND_PQ_SIG = 3
HEADER_FMT = ">4sB8sHH"  # magic(4), kind(1), file_id(8), sector_idx(2), total_sectors(2) = 17 bytes
HEADER_SIZE = struct.calcsize(HEADER_FMT)
NONCE_SIZE = 12

# 690 bytes raw fits <= 1,232B Solana tx limit in BOTH cheap and fast (+SetComputeUnitPrice) modes
DEFAULT_SECTOR_SIZE = 680


def derive_key_buffer(master_key: str, pubkey_bytes: bytes) -> bytearray:
    salt = b"MANTIS-DISK-V1:" + pubkey_bytes
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=200_000,
    )
    return bytearray(kdf.derive(master_key.encode("utf-8")))


def zero_bytearray(buf: bytearray) -> None:
    for i in range(len(buf)):
        buf[i] = 0


@dataclass
class DecryptedSector:
    file_id: bytes
    sector_idx: int
    total_sectors: int
    data: bytes


@dataclass
class DecryptedManifestChunk:
    manifest_id: bytes
    chunk_idx: int
    total_chunks: int
    data: bytes


@dataclass
class DecryptedPqSig:
    manifest_sha256: bytes
    wire_sig: bytes


class CryptoEngine:
    def __init__(self, master_key: str, pubkey_bytes: bytes, sector_size: int = DEFAULT_SECTOR_SIZE):
        self.key_buf: bytearray = derive_key_buffer(master_key, pubkey_bytes)
        self.aesgcm: Optional[AESGCM] = AESGCM(bytes(self.key_buf))
        self.sector_size = sector_size
        self.wiped = False

    def wipe_key(self) -> bool:
        zero_bytearray(self.key_buf)
        self.aesgcm = None
        self.wiped = True
        return all(b == 0 for b in self.key_buf)

    def _require_cipher(self) -> AESGCM:
        if self.wiped or self.aesgcm is None:
            raise RuntimeError("CryptoEngine key has been wiped")
        return self.aesgcm

    def _encrypt_blob(self, plaintext: bytes) -> str:
        aesgcm = self._require_cipher()
        nonce = os.urandom(NONCE_SIZE)
        ciphertext = aesgcm.encrypt(nonce, plaintext, None)
        return base64.b64encode(nonce + ciphertext).decode("ascii")

    def _decrypt_blob(self, memo_b64: str) -> Optional[bytes]:
        try:
            aesgcm = self._require_cipher()
            raw = base64.b64decode(memo_b64, validate=True)
            if len(raw) < NONCE_SIZE + 16 + HEADER_SIZE:
                return None
            nonce = raw[:NONCE_SIZE]
            ciphertext = raw[NONCE_SIZE:]
            return aesgcm.decrypt(nonce, ciphertext, None)
        except Exception:
            return None

    def encrypt_sectors(self, file_id: bytes, data: bytes) -> list[str]:
        if len(file_id) != 8:
            raise ValueError("file_id must be 8 bytes")
        if len(data) == 0:
            chunks = [b""]
        else:
            chunks = [
                data[i : i + self.sector_size]
                for i in range(0, len(data), self.sector_size)
            ]
        total = len(chunks)
        memos: list[str] = []
        for idx, chunk in enumerate(chunks):
            header = struct.pack(HEADER_FMT, MAGIC, KIND_SECTOR, file_id, idx, total)
            memos.append(self._encrypt_blob(header + chunk))
        return memos

    def encrypt_manifest_chunks(self, manifest: dict[str, Any]) -> list[str]:
        """Encrypt manifest into 1 or more <=1232B-safe Solana Memo v2 chunks (100% backward compatible)."""
        raw_json = json.dumps(manifest, separators=(",", ":"), sort_keys=True).encode("utf-8")
        compressed = zlib.compress(raw_json, level=9)
        if len(compressed) <= self.sector_size:
            header = struct.pack(HEADER_FMT, MAGIC, KIND_MANIFEST, b"\x00" * 8, 0, 1)
            return [self._encrypt_blob(header + compressed)]
        mid = os.urandom(8)
        parts = [
            compressed[i : i + self.sector_size]
            for i in range(0, len(compressed), self.sector_size)
        ]
        total = len(parts)
        return [
            self._encrypt_blob(struct.pack(HEADER_FMT, MAGIC, KIND_MANIFEST, mid, idx, total) + part)
            for idx, part in enumerate(parts)
        ]

    def encrypt_manifest(self, manifest: dict[str, Any]) -> str:
        chunks = self.encrypt_manifest_chunks(manifest)
        if len(chunks) > 1:
            raise ValueError(f"Manifest requires {len(chunks)} chunks; use encrypt_manifest_chunks()")
        return chunks[0]

    def encrypt_pq_sig(self, manifest_sha256: bytes, wire_sig: bytes) -> str:
        """Encrypt a solana-pq-wire Falcon-512 manifest attestation into a single Solana Memo v2 tx."""
        if len(manifest_sha256) != 32:
            raise ValueError("manifest_sha256 must be 32 bytes")
        header = struct.pack(HEADER_FMT, MAGIC, KIND_PQ_SIG, manifest_sha256[:8], 0, 1)
        return self._encrypt_blob(header + manifest_sha256 + wire_sig)

    def decrypt_memo(self, memo_b64: str) -> Optional[tuple[int, Any]]:
        pt = self._decrypt_blob(memo_b64)
        if pt is None or len(pt) < HEADER_SIZE:
            return None
        magic, kind, file_id, sector_idx, total_sectors = struct.unpack(
            HEADER_FMT, pt[:HEADER_SIZE]
        )
        if magic != MAGIC:
            return None
        body = pt[HEADER_SIZE:]
        if kind == KIND_SECTOR:
            return (
                KIND_SECTOR,
                DecryptedSector(
                    file_id=file_id,
                    sector_idx=sector_idx,
                    total_sectors=total_sectors,
                    data=body,
                ),
            )
        if kind == KIND_MANIFEST:
            if total_sectors > 1:
                return (
                    KIND_MANIFEST,
                    DecryptedManifestChunk(
                        manifest_id=file_id,
                        chunk_idx=sector_idx,
                        total_chunks=total_sectors,
                        data=body,
                    ),
                )
            raw_json = zlib.decompress(body)
            return (KIND_MANIFEST, json.loads(raw_json.decode("utf-8")))
        if kind == KIND_PQ_SIG and len(body) > 32:
            return (
                KIND_PQ_SIG,
                DecryptedPqSig(manifest_sha256=body[:32], wire_sig=body[32:]),
            )
        return None
