"""MANTIS File-Size Padding (Phase 2): fixed bucket ladder, zero-breaking-change unpad."""

from __future__ import annotations

import os
import struct

PAD_MAGIC = b"MNTPAD01"
PAD_HEADER_LEN = len(PAD_MAGIC) + 8  # 16 bytes: 8-byte magic + 8-byte big-endian orig_len

# Standard bucket ladder: 64 KiB, 256 KiB, 1 MiB, 4 MiB, 16 MiB, 64 MiB, 256 MiB
BUCKET_SIZES: tuple[int, ...] = (
    64 * 1024,
    256 * 1024,
    1 * 1024 * 1024,
    4 * 1024 * 1024,
    16 * 1024 * 1024,
    64 * 1024 * 1024,
    256 * 1024 * 1024,
)
OVERFLOW_STEP = 64 * 1024 * 1024


def padded_size_for(orig_len: int) -> int:
    """Return the exact padded bucket size for a plaintext of length orig_len."""
    if orig_len < 0:
        raise ValueError("orig_len must be non-negative")
    needed = orig_len + PAD_HEADER_LEN
    for bucket in BUCKET_SIZES:
        if needed <= bucket:
            return bucket
    # Above 256 MiB, round up to next 64 MiB multiple
    rem = needed % OVERFLOW_STEP
    return needed if rem == 0 else needed + (OVERFLOW_STEP - rem)


def pad_plaintext(data: bytes) -> bytes:
    """Wrap plaintext with MNTPAD01 header + cryptographically random padding up to the bucket size."""
    orig_len = len(data)
    target = padded_size_for(orig_len)
    pad_len = target - PAD_HEADER_LEN - orig_len
    header = PAD_MAGIC + struct.pack(">Q", orig_len)
    return header + data + (os.urandom(pad_len) if pad_len > 0 else b"")


def unpad_plaintext(blob: bytes) -> bytes:
    """Strip MNTPAD01 padding if present; return unpadded v0.2.0 blobs completely unchanged."""
    if len(blob) >= PAD_HEADER_LEN and blob[: len(PAD_MAGIC)] == PAD_MAGIC:
        (orig_len,) = struct.unpack(">Q", blob[len(PAD_MAGIC) : PAD_HEADER_LEN])
        if orig_len <= len(blob) - PAD_HEADER_LEN:
            return blob[PAD_HEADER_LEN : PAD_HEADER_LEN + orig_len]
    return blob
