"""MANTIS Emergency Recovery: GF(256) Shamir's Secret Sharing (AES 0x11B) + Vault Recovery Bundle."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import zlib
from typing import Any, Optional

from qr_svg import qr_to_svg

SHARD_PREFIX = "MANTIS-SHARD-V1"

_EXP = [0] * 512
_LOG = [0] * 256


def _init_gf256() -> None:
    x = 1
    for i in range(255):
        _EXP[i] = x
        _LOG[x] = i
        x2 = x << 1
        if x2 & 0x100:
            x2 ^= 0x11B
        x = x2 ^ x
    for i in range(255, 512):
        _EXP[i] = _EXP[i - 255]


_init_gf256()


def gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def gf_inv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError("Cannot invert 0 in GF(256)")
    return _EXP[255 - _LOG[a]]


def gf_div(a: int, b: int) -> int:
    if b == 0:
        raise ZeroDivisionError("Division by zero in GF(256)")
    if a == 0:
        return 0
    return _EXP[_LOG[a] + 255 - _LOG[b]]


def _eval_poly(coeffs: list[int], x: int) -> int:
    acc = 0
    for c in reversed(coeffs):
        acc = gf_mul(acc, x) ^ c
    return acc


def _lagrange_at_zero(xs: list[int], ys: list[int]) -> int:
    k = len(xs)
    secret_byte = 0
    for i in range(k):
        xi = xs[i]
        num = 1
        den = 1
        for j in range(k):
            if i == j:
                continue
            xj = xs[j]
            num = gf_mul(num, xj)
            den = gf_mul(den, xi ^ xj)
        li = gf_div(num, den)
        secret_byte ^= gf_mul(ys[i], li)
    return secret_byte


def _shard_crc32(body: str) -> str:
    return f"{zlib.crc32(body.encode('ascii')) & 0xFFFFFFFF:08x}"


def split_secret(secret: bytes, threshold: int, total: int) -> list[str]:
    """
    Split secret bytes into total Shamir shards requiring any threshold shards to reconstruct.
    Prepends a 4-byte SHA-256 checksum to verify reconstruction integrity and appends CRC32 per shard.
    """
    if not isinstance(secret, (bytes, bytearray)) or len(secret) == 0:
        raise ValueError("Secret must be non-empty bytes")
    if not (2 <= threshold <= total <= 255):
        raise ValueError("Threshold and total must satisfy 2 <= threshold <= total <= 255")

    raw_secret = bytes(secret)
    checksum = hashlib.sha256(raw_secret).digest()[:4]
    payload = checksum + raw_secret
    group_id = os.urandom(4).hex()

    share_bufs = [bytearray(len(payload)) for _ in range(total)]
    for bi, byte_val in enumerate(payload):
        rand_coeffs = os.urandom(threshold - 1)
        coeffs = [byte_val] + list(rand_coeffs)
        for idx in range(total):
            share_bufs[idx][bi] = _eval_poly(coeffs, idx + 1)

    shards: list[str] = []
    for idx in range(total):
        b64u = base64.urlsafe_b64encode(bytes(share_bufs[idx])).rstrip(b"=").decode("ascii")
        body = f"{SHARD_PREFIX} {threshold}-{total}-{idx + 1}-{group_id}-{b64u}"
        crc = _shard_crc32(body)
        shards.append(f"{body}-{crc}")
    return shards


def parse_shard(shard_str: str) -> dict[str, Any]:
    """Parse and validate a single MANTIS-SHARD-V1 string including CRC32 typo check."""
    s = (shard_str or "").strip()
    if s.startswith(f"{SHARD_PREFIX} "):
        sep = " "
        rest = s[len(SHARD_PREFIX) + 1 :].strip()
    elif s.startswith(f"{SHARD_PREFIX}:"):
        sep = ":"
        rest = s[len(SHARD_PREFIX) + 1 :].strip()
    else:
        raise ValueError("Invalid shard prefix (expected MANTIS-SHARD-V1 ...)")
    head_parts = rest.split("-", 4)
    if len(head_parts) != 5 or "-" not in head_parts[4]:
        raise ValueError("Malformed shard format")
    thr_s, tot_s, idx_s, group_id, tail = head_parts
    b64u, crc_hex = tail.rsplit("-", 1)
    body = f"{SHARD_PREFIX}{sep}{thr_s}-{tot_s}-{idx_s}-{group_id}-{b64u}"
    expected_crc = _shard_crc32(body)
    if crc_hex.lower() != expected_crc:
        raise ValueError(f"Shard #{idx_s} CRC32 checksum failed — check for typos")

    try:
        threshold = int(thr_s)
        total = int(tot_s)
        index = int(idx_s)
    except ValueError as exc:
        raise ValueError("Invalid shard numeric fields") from exc
    if not (2 <= threshold <= total <= 255) or not (1 <= index <= total):
        raise ValueError("Shard threshold/total/index out of valid range")
    if len(group_id) != 8:
        raise ValueError("Invalid shard group_id")

    pad = "=" * ((4 - len(b64u) % 4) % 4)
    try:
        share_bytes = base64.urlsafe_b64decode(b64u + pad)
    except Exception as exc:
        raise ValueError(f"Invalid shard base64 payload: {exc}") from exc
    if len(share_bytes) < 5:
        raise ValueError("Shard payload is too short")

    return {
        "threshold": threshold,
        "total": total,
        "index": index,
        "group_id": group_id.lower(),
        "share_bytes": share_bytes,
    }


def combine_shards(shards: list[str]) -> bytes:
    """Reconstruct secret bytes from >= threshold valid Shamir shards and verify SHA-256 checksum."""
    if not shards:
        raise ValueError("At least 2 shards are required")
    parsed = [parse_shard(sh) for sh in shards]
    ref = parsed[0]
    threshold = ref["threshold"]
    total = ref["total"]
    group_id = ref["group_id"]
    payload_len = len(ref["share_bytes"])

    seen_indices: set[int] = set()
    for p in parsed:
        if p["group_id"] != group_id:
            raise ValueError("Shards belong to different recovery groups (mismatched group_id)")
        if p["threshold"] != threshold or p["total"] != total:
            raise ValueError("Shards have mismatched threshold/total parameters")
        if len(p["share_bytes"]) != payload_len:
            raise ValueError("Shards have mismatched payload lengths")
        if p["index"] in seen_indices:
            raise ValueError(f"Duplicate shard index #{p['index']}")
        seen_indices.add(p["index"])

    if len(parsed) < threshold:
        raise ValueError(f"Not enough shards: got {len(parsed)}, need at least {threshold}")

    use = parsed[:threshold]
    xs = [p["index"] for p in use]
    recovered = bytearray(payload_len)
    for bi in range(payload_len):
        ys = [p["share_bytes"][bi] for p in use]
        recovered[bi] = _lagrange_at_zero(xs, ys)

    checksum = bytes(recovered[:4])
    secret = bytes(recovered[4:])
    if hashlib.sha256(secret).digest()[:4] != checksum:
        raise ValueError("Recovered secret checksum failed — one or more shards are corrupted")
    return secret


def split_vault_recovery(
    mnemonic: str,
    master_key: str,
    threshold: int = 3,
    total: int = 5,
    *,
    seed_bytes: Optional[bytes] = None,
) -> list[dict[str, Any]]:
    """
    Pack vault recovery secret (mnemonic and/or Solana Ed25519 seed + drive master_key),
    split into K-of-N Shamir shards, and generate 100% offline SVG QR codes for each shard.
    """
    bundle: dict[str, Any] = {"v": 1, "k": master_key}
    clean_mn = (mnemonic or "").strip()
    if clean_mn:
        bundle["m"] = clean_mn
    if seed_bytes is not None:
        if len(seed_bytes) != 32:
            raise ValueError("seed_bytes must be exactly 32 bytes")
        bundle["s"] = base64.b64encode(seed_bytes).decode("ascii")
    if "m" not in bundle and "s" not in bundle:
        raise ValueError("Either mnemonic or seed_bytes is required")

    raw = zlib.compress(json.dumps(bundle, separators=(",", ":")).encode("utf-8"), level=9)
    shard_strings = split_secret(raw, threshold=threshold, total=total)

    out: list[dict[str, Any]] = []
    for idx, sh in enumerate(shard_strings, start=1):
        meta = parse_shard(sh)
        out.append({
            "index": idx,
            "threshold": threshold,
            "total": total,
            "group_id": meta["group_id"],
            "shard": sh,
            "qr_svg": qr_to_svg(sh, ecc="M"),
        })
    return out


def recover_vault_from_shards(shards: list[str]) -> dict[str, Any]:
    """Reconstruct vault recovery bundle ({mnemonic, seed_b64, master_key}) from >= K Shamir shards."""
    raw = combine_shards(shards)
    try:
        obj = json.loads(zlib.decompress(raw).decode("utf-8"))
    except Exception as exc:
        raise ValueError(f"Recovered vault bundle is malformed: {exc}") from exc
    if not isinstance(obj, dict) or "k" not in obj:
        raise ValueError("Recovered vault bundle missing required master key")
    return {
        "mnemonic": str(obj.get("m") or ""),
        "seed_b64": str(obj.get("s") or ""),
        "master_key": str(obj["k"]),
    }
