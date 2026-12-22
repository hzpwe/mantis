"""MANTIS StealthKEM bridge to the Rust pq-helper (Diversified ML-KEM-1024)."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import subprocess
import sys
import time
from typing import Any, Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from pq_signer import find_pq_binary
from qr_svg import qr_to_svg
from zip321 import Zip321Error, build_zip321_uri, parse_zip321_uri, validate_unified_address

ADDR_BYTES = 1584
CT_BYTES = 1584
ENVELOPE_MAGIC = b"MSK1"
DEFAULT_AD = hashlib.sha256(b"mantis-stealthkem-v0.4-label").digest()


class StealthKemError(RuntimeError):
    """Raised when pq-helper is missing or a StealthKEM call fails."""


def pq_helper_available() -> bool:
    path = find_pq_binary()
    return path is not None and path.is_file()


def _bin() -> str:
    path = find_pq_binary()
    if path is None or not path.is_file():
        raise StealthKemError(
            "pq-helper is not built yet. Run: cd pq-helper && cargo build --release"
        )
    return str(path)


def _run(args: list[str], stdin_text: Optional[str] = None, check: bool = True) -> dict[str, Any]:
    kwargs: dict[str, Any] = {"capture_output": True, "text": True, "check": False}
    if stdin_text is not None:
        kwargs["input"] = stdin_text
    if sys.platform == "win32":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.run([_bin(), *args], **kwargs)
    raw = (proc.stdout or "").strip()
    if not raw:
        err = (proc.stderr or "pq-helper returned no output").strip()
        raise StealthKemError(err[:240])
    try:
        info = json.loads(raw.splitlines()[-1])
    except json.JSONDecodeError as exc:
        raise StealthKemError("pq-helper returned invalid JSON") from exc
    if check and proc.returncode != 0 and not info.get("ok"):
        raise StealthKemError(str(info.get("error") or "StealthKEM call failed"))
    return info


def derive_viewing_key(drive_master_key: bytes, generation: int = 0) -> bytes:
    """Derive a 32-byte viewing key from the vault master key. Never log the result."""
    material = b"mantis-stealthkem-viewing-v1" + int(generation).to_bytes(4, "little") + drive_master_key
    return hashlib.sha256(material).digest()


def fingerprint(dk: bytes) -> str:
    return hashlib.sha256(b"mantis-stealthkem-fp" + dk).hexdigest()


def keygen() -> dict[str, Any]:
    return _run(["stealth-keygen"])


def mint_address(dk: bytes, diversifier: Optional[bytes] = None) -> dict[str, Any]:
    args = ["stealth-addr"]
    if diversifier is not None:
        if len(diversifier) != 16:
            raise StealthKemError("diversifier must be 16 bytes")
        args.append(diversifier.hex())
    info = _run(args, stdin_text=dk.hex())
    addr = bytes.fromhex(info["addr_hex"])
    if len(addr) != ADDR_BYTES:
        raise StealthKemError("pq-helper returned an address that is not 1,584 bytes")
    info["addr_bytes"] = ADDR_BYTES
    return info


def encapsulate(addr: bytes, mu: bytes, ad: bytes = DEFAULT_AD) -> dict[str, Any]:
    if len(addr) != ADDR_BYTES:
        raise StealthKemError("address must be 1,584 bytes")
    if len(mu) != 32 or len(ad) != 32:
        raise StealthKemError("seed and label must be 32 bytes")
    info = _run(["stealth-enc", addr.hex(), mu.hex(), ad.hex()])
    ct = bytes.fromhex(info["ct_hex"])
    if len(ct) != CT_BYTES:
        raise StealthKemError("pq-helper returned a ciphertext that is not 1,584 bytes")
    return info


def decapsulate(dk: bytes, ct: bytes, ad: bytes = DEFAULT_AD) -> dict[str, Any]:
    info = _run(["stealth-dec", ct.hex(), ad.hex()], stdin_text=dk.hex(), check=False)
    return info


def trial_scan(dk: bytes, packets: list[bytes], ad: bytes = DEFAULT_AD) -> dict[str, Any]:
    payload = {
        "dk_hex": dk.hex(),
        "ad_hex": ad.hex(),
        "packets": [p.hex() for p in packets],
    }
    return _run(["stealth-scan"], stdin_text=json.dumps(payload, separators=(",", ":")))


def fresh_seed() -> bytes:
    mu = bytearray(secrets.token_bytes(32))
    mu[30] &= 0x7F
    mu[31] = 0
    return bytes(mu)


def linkability_percent(addresses: list[bytes]) -> float:
    """Excess pairwise byte agreement over the 1/256 chance baseline, as a percent."""
    if len(addresses) < 2:
        return 0.0
    scores: list[float] = []
    for i in range(len(addresses)):
        for j in range(i + 1, len(addresses)):
            a, b = addresses[i], addresses[j]
            n = min(len(a), len(b), ADDR_BYTES)
            if n == 0:
                continue
            same = sum(1 for k in range(n) if a[k] == b[k])
            chance = n / 256.0
            excess = max(0.0, same - chance) / n
            scores.append(excess)
    if not scores:
        return 0.0
    return round(100.0 * (sum(scores) / len(scores)), 3)


def seal_envelope(addr: bytes, payload: bytes, ad: bytes = DEFAULT_AD) -> dict[str, Any]:
    mu = fresh_seed()
    enc = encapsulate(addr, mu, ad)
    key = bytes.fromhex(enc["k_hex"])
    nonce = secrets.token_bytes(12)
    sealed = AESGCM(key).encrypt(nonce, payload, ad)
    blob = ENVELOPE_MAGIC + bytes.fromhex(enc["ct_hex"]) + nonce + sealed
    return {
        "ct_hex": enc["ct_hex"],
        "envelope_hex": blob.hex(),
        "envelope_bytes": len(blob),
        "kem_bytes": CT_BYTES,
        "enc_ms": enc.get("enc_ms"),
    }


def open_envelope(dk: bytes, blob: bytes, ad: bytes = DEFAULT_AD) -> Optional[bytes]:
    if blob.startswith(ENVELOPE_MAGIC):
        ct = blob[4 : 4 + CT_BYTES]
        nonce = blob[4 + CT_BYTES : 4 + CT_BYTES + 12]
        sealed = blob[4 + CT_BYTES + 12 :]
    elif len(blob) >= CT_BYTES:
        ct = blob[:CT_BYTES]
        nonce = b""
        sealed = b""
    else:
        return None
    info = decapsulate(dk, ct, ad)
    if not info.get("matched"):
        return None
    if not sealed:
        return b""
    key = bytes.fromhex(info["k_hex"])
    try:
        return AESGCM(key).decrypt(nonce, sealed, ad)
    except Exception:
        return None


def short_ghost_id(addr_hex: str) -> str:
    return "skem1_" + addr_hex[:4]


def build_payment(
    address: str,
    amount: Optional[str] = None,
    memo: Optional[str] = None,
) -> dict[str, Any]:
    uri = build_zip321_uri(address, amount=amount, memo=memo)
    parsed = parse_zip321_uri(uri)
    svg = qr_to_svg(uri, border=2, ecc="M")
    return {"uri": uri, "parsed": parsed, "qr_svg": svg}


def helper_status() -> dict[str, Any]:
    path = find_pq_binary()
    ready = path is not None and path.is_file()
    return {
        "pq_helper_ready": ready,
        "pq_helper_path": str(path) if ready else "",
        "algorithm": "StealthKEM Diversified ML-KEM-1024",
        "addr_bytes": ADDR_BYTES,
        "ct_bytes": CT_BYTES,
        "version": "0.4.0",
    }
