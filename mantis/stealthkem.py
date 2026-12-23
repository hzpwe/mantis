"""MANTIS StealthKEM bridge to the Rust pq-helper (Diversified ML-KEM-1024)."""

from __future__ import annotations

import base64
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
from zip321 import build_zip321_uri, parse_zip321_uri

ADDR_BYTES = 1584
CT_BYTES = 1584
ENVELOPE_MAGIC = b"MSK1"
DEFAULT_AD = hashlib.sha256(b"mantis-stealthkem-v0.4-label").digest()
MAX_ATTACH_BYTES = 25 * 1024 * 1024
SKEM_FORMAT = "mantis-skem-v1"
SKEM_ALGORITHM = "StealthKEM-ML-KEM-1024+AES-256-GCM"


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
    info["copy_address"] = encode_copy_address(addr)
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


def encode_copy_address(addr: bytes) -> str:
    """Encode a 1,584-byte StealthKEM ghost address as a copyable skem1_<base64url> string."""
    if len(addr) != ADDR_BYTES:
        raise StealthKemError("address must be 1,584 bytes")
    return "skem1_" + base64.urlsafe_b64encode(addr).decode("ascii").rstrip("=")


def decode_copy_address(text: str) -> bytes:
    """Parse a copyable skem1_<base64url> address or raw 3,168-char hex into 1,584 bytes."""
    cleaned = "".join((text or "").split())
    if not cleaned:
        raise StealthKemError("Recipient ghost address is empty")
    if cleaned.lower().startswith("skem1_"):
        payload = cleaned[6:]
        if not payload:
            raise StealthKemError("Recipient ghost address is malformed (empty payload)")
        pad = "=" * ((-len(payload)) % 4)
        try:
            raw = base64.urlsafe_b64decode(payload + pad)
        except Exception as exc:
            raise StealthKemError(
                "Recipient ghost address is malformed (invalid base64url)"
            ) from exc
        if len(raw) != ADDR_BYTES:
            raise StealthKemError(
                f"Recipient ghost address must decode to 1,584 bytes (got {len(raw)} bytes)"
            )
        return raw
    if len(cleaned) == ADDR_BYTES * 2 and all(ch in "0123456789abcdefABCDEF" for ch in cleaned):
        return bytes.fromhex(cleaned)
    raise StealthKemError(
        "Recipient ghost address is malformed (paste a full skem1_... address or 3,168-char hex)"
    )


def encode_payload(
    *,
    uri: str = "",
    amount: str = "",
    address: str = "",
    filename: str = "",
    file_bytes: Optional[bytes] = None,
    attachment_label: str = "",
) -> bytes:
    raw = file_bytes or b""
    if len(raw) > MAX_ATTACH_BYTES:
        raise StealthKemError("Attachment exceeds the 25 MB inline limit")
    payload = {
        "v": 1,
        "uri": uri or "",
        "amount": amount or "",
        "address": address or "",
        "filename": filename or "",
        "size": len(raw),
        "file_b64": base64.b64encode(raw).decode("ascii") if raw else "",
        "attachment": attachment_label or filename or "",
    }
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


def decode_payload(plain: bytes) -> dict[str, Any]:
    text = (plain or b"").decode("utf-8", errors="replace")
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        data = None
    if not isinstance(data, dict):
        return {
            "v": 0,
            "uri": text if text.startswith("zcash:") else "",
            "amount": "",
            "address": "",
            "filename": "",
            "size": 0,
            "file_bytes": b"",
            "attachment": text,
            "has_file": False,
        }
    file_bytes = b""
    b64 = str(data.get("file_b64") or "")
    if b64:
        try:
            file_bytes = base64.b64decode(b64, validate=True)
        except Exception as exc:
            raise StealthKemError("Envelope attachment is not valid base64") from exc
        if len(file_bytes) > MAX_ATTACH_BYTES:
            raise StealthKemError("Decrypted attachment exceeds the 25 MB inline limit")
    filename = str(data.get("filename") or "")
    size = int(data.get("size") or len(file_bytes) or 0)
    if file_bytes:
        size = len(file_bytes)
    return {
        "v": int(data.get("v") or 0),
        "uri": str(data.get("uri") or ""),
        "amount": str(data.get("amount") or ""),
        "address": str(data.get("address") or ""),
        "filename": filename,
        "size": size,
        "file_bytes": file_bytes,
        "attachment": str(data.get("attachment") or filename or ""),
        "has_file": bool(file_bytes),
    }


def pack_skem_bundle(sealed: dict[str, Any]) -> str:
    bundle = {
        "format": SKEM_FORMAT,
        "magic": "MSK1",
        "algorithm": SKEM_ALGORITHM,
        "kem_bytes": CT_BYTES,
        "envelope_hex": sealed["envelope_hex"],
        "ct_hex": sealed.get("ct_hex") or "",
        "envelope_bytes": sealed.get("envelope_bytes") or 0,
    }
    return json.dumps(bundle, indent=2) + "\n"


def unpack_skem_bytes(raw: bytes) -> bytes:
    if not raw:
        raise StealthKemError("Empty .skem envelope")
    blob = raw
    stripped = raw.lstrip()
    if stripped.startswith(b"{") or stripped.startswith(b"["):
        try:
            data = json.loads(stripped.decode("utf-8"))
        except Exception as exc:
            raise StealthKemError("The .skem file is not valid JSON") from exc
        if not isinstance(data, dict):
            raise StealthKemError("The .skem file is not a StealthKEM bundle")
        hex_blob = str(data.get("envelope_hex") or data.get("envelope") or "")
        if not hex_blob:
            raise StealthKemError("The .skem bundle is missing envelope_hex")
        try:
            blob = bytes.fromhex(hex_blob)
        except ValueError as exc:
            raise StealthKemError("The .skem envelope_hex is not valid hex") from exc
    elif not raw.startswith(ENVELOPE_MAGIC):
        text = raw.decode("ascii", errors="ignore").strip()
        if text and all(ch in "0123456789abcdefABCDEF" for ch in text) and len(text) % 2 == 0:
            blob = bytes.fromhex(text)
    if not blob.startswith(ENVELOPE_MAGIC):
        raise StealthKemError("Not a MANTIS .skem envelope")
    return blob


def unseal_envelope(dk: bytes, raw: bytes, ad: bytes = DEFAULT_AD) -> dict[str, Any]:
    blob = unpack_skem_bytes(raw)
    plain = open_envelope(dk, blob, ad)
    if plain is None:
        raise StealthKemError(
            "This envelope is not sealed to your viewing key, or the AEAD tag failed"
        )
    meta = decode_payload(plain)
    meta["verified"] = True
    meta["kem_bytes"] = CT_BYTES
    meta["envelope_bytes"] = len(blob)
    return meta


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
        "version": "0.4.4",
    }
