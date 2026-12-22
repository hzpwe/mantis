"""MANTIS Vault Authentication: BIP-39 12-word seed, SLIP-0010 Solana derivation, scrypt + AES-256-GCM vault."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import struct
from pathlib import Path
from typing import Any, Callable, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from bip39_english import WORDS as BIP39_WORDS
from solana_transport import Keypair, b58encode

WORD_INDEX: dict[str, int] = {w: i for i, w in enumerate(BIP39_WORDS)}
SCRYPT_N = 32768
SCRYPT_R = 8
SCRYPT_P = 1
VAULT_AAD = b"MANTIS-VAULT-V1"
VAULT_SLOT_BLOCK_SIZE = 4096  # Fixed padded plaintext block per slot so real & noise slots have identical byte length


def default_data_dir() -> Path:
    env_dir = os.environ.get("MANTIS_DATA_DIR")
    if env_dir:
        return Path(env_dir)
    return Path.home() / ".mantis"


def vault_file_path(data_dir: Optional[Path] = None) -> Path:
    base = Path(data_dir) if data_dir is not None else default_data_dir()
    return base / "vault.enc.json"


def find_legacy_keypair(network: str = "devnet", data_dir: Optional[Path] = None) -> Optional[Path]:
    base = Path(data_dir) if data_dir is not None else default_data_dir()
    here = Path(__file__).resolve().parent
    for cand in (base / f"{network}-keypair.json", here / f"{network}-keypair.json"):
        if cand.is_file():
            return cand
    return None


def generate_mnemonic_12() -> list[str]:
    """Generate a standard BIP-39 12-word English mnemonic (128-bit entropy + 4-bit SHA-256 checksum)."""
    entropy = os.urandom(16)
    checksum_byte = hashlib.sha256(entropy).digest()[0]
    bits = int.from_bytes(entropy, "big") << 4 | (checksum_byte >> 4)
    words: list[str] = []
    for i in range(11, -1, -1):
        idx = (bits >> (i * 11)) & 0x7FF
        words.append(BIP39_WORDS[idx])
    return words


def validate_mnemonic_12(mnemonic: str | list[str]) -> list[str]:
    """Normalize and validate a 12-word BIP-39 English mnemonic including SHA-256 checksum."""
    if isinstance(mnemonic, str):
        words = [w.strip().lower() for w in mnemonic.replace(",", " ").replace("\n", " ").split() if w.strip()]
    else:
        words = [str(w).strip().lower() for w in mnemonic if str(w).strip()]

    if len(words) != 12:
        raise ValueError(f"Exactly 12 words are required (got {len(words)})")

    bits = 0
    for i, w in enumerate(words):
        idx = WORD_INDEX.get(w)
        if idx is None:
            raise ValueError(f"Unknown word #{i + 1}: '{w}'")
        bits = (bits << 11) | idx

    entropy = (bits >> 4).to_bytes(16, "big")
    checksum = bits & 0x0F
    expected = hashlib.sha256(entropy).digest()[0] >> 4
    if checksum != expected:
        raise ValueError("12-word checksum does not match — check word order and spelling")
    return words


def mnemonic_to_keypair(mnemonic: str | list[str]) -> Keypair:
    """Derive deterministic Solana Ed25519 Keypair via BIP-39 PBKDF2-SHA512 + SLIP-0010 m/44'/501'/0'/0'."""
    words = validate_mnemonic_12(mnemonic)
    phrase = " ".join(words).encode("utf-8")
    bip39_seed = hashlib.pbkdf2_hmac("sha512", phrase, b"mnemonic", 2048, dklen=64)

    I = hmac.new(b"ed25519 seed", bip39_seed, hashlib.sha512).digest()
    k, c = I[:32], I[32:]
    for index in (44, 501, 0, 0):
        data = b"\x00" + k + struct.pack(">I", index | 0x80000000)
        I = hmac.new(c, data, hashlib.sha512).digest()
        k, c = I[:32], I[32:]

    return keypair_from_seed32(k)


def keypair_from_seed32(seed32: bytes) -> Keypair:
    if len(seed32) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    pk = Ed25519PrivateKey.from_private_bytes(seed32)
    pub = pk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return Keypair(pk, seed32, pub, b58encode(pub))


def derive_drive_master_key(seed_bytes: bytes) -> str:
    """Deterministically derive the AES-256-GCM drive master key from the 32-byte Solana Ed25519 seed."""
    if len(seed_bytes) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    return hmac.new(b"MANTIS-DRIVE-MASTER-KEY-V1", seed_bytes, hashlib.sha256).hexdigest()


def derive_falcon_seed32(seed_bytes: bytes) -> bytes:
    """Deterministically derive a 32-byte seed for Falcon-512 keygen from the 32-byte Solana Ed25519 seed."""
    if len(seed_bytes) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    return hmac.new(b"MANTIS-FALCON512-SEED-V1", seed_bytes, hashlib.sha256).digest()


def _derive_vault_key(password: str, salt: bytes, n: int = SCRYPT_N, r: int = SCRYPT_R, p: int = SCRYPT_P) -> bytes:
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        dklen=32,
        maxmem=64 * 1024 * 1024,
    )


def _pack_fixed_slot_plaintext(inner_obj: dict[str, Any]) -> bytes:
    raw = json.dumps(inner_obj, separators=(",", ":")).encode("utf-8")
    if len(raw) > VAULT_SLOT_BLOCK_SIZE - 2:
        raise ValueError(f"Vault slot payload too large ({len(raw)} bytes)")
    pad_len = VAULT_SLOT_BLOCK_SIZE - 2 - len(raw)
    return struct.pack(">H", len(raw)) + raw + (os.urandom(pad_len) if pad_len > 0 else b"")


def _unpack_fixed_slot_plaintext(pt: bytes) -> dict[str, Any]:
    if len(pt) == VAULT_SLOT_BLOCK_SIZE:
        (raw_len,) = struct.unpack(">H", pt[:2])
        if 2 <= raw_len <= VAULT_SLOT_BLOCK_SIZE - 2:
            return json.loads(pt[2 : 2 + raw_len].decode("utf-8"))
    # Backward compatible with unpadded v1/v2 JSON plaintext
    return json.loads(pt.decode("utf-8"))


def _encrypt_slot(inner_obj: dict[str, Any], password: str) -> dict[str, Any]:
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = _derive_vault_key(password, salt)
    pt = _pack_fixed_slot_plaintext(inner_obj)
    ct = AESGCM(key).encrypt(nonce, pt, VAULT_AAD)
    return {
        "kdf": "scrypt",
        "n": SCRYPT_N,
        "r": SCRYPT_R,
        "p": SCRYPT_P,
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
    }


def _make_noise_slot() -> dict[str, Any]:
    """Generate a cryptographically random slot completely indistinguishable from an encrypted real slot."""
    return {
        "kdf": "scrypt",
        "n": SCRYPT_N,
        "r": SCRYPT_R,
        "p": SCRYPT_P,
        "salt_b64": base64.b64encode(os.urandom(16)).decode("ascii"),
        "nonce_b64": base64.b64encode(os.urandom(12)).decode("ascii"),
        "ciphertext_b64": base64.b64encode(os.urandom(VAULT_SLOT_BLOCK_SIZE + 16)).decode("ascii"),
    }


def _write_vault_doc(vault_path: Path, doc: dict[str, Any]) -> dict[str, Any]:
    vault_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = vault_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    tmp.replace(vault_path)
    try:
        os.chmod(vault_path, 0o600)
    except OSError:
        pass
    return doc


def save_encrypted_vault(
    kp: Keypair,
    password: str,
    vault_path: Path,
    network: str = "devnet",
    drive_master_key: Optional[str] = None,
    mnemonic: Optional[str] = None,
    pq_key_blob_b64: Optional[str] = None,
) -> dict[str, Any]:
    """Save a v3 2-slot indistinguishable vault container (slot 0 = primary, slot 1 = random noise)."""
    if len(password) < 6:
        raise ValueError("Master password must be at least 6 characters")
    effective_mk = str(drive_master_key) if drive_master_key else derive_drive_master_key(kp.seed)
    inner_obj: dict[str, Any] = {
        "v": 3,
        "role": "primary",
        "has_slot2": False,
        "seed_b64": base64.b64encode(kp.seed).decode("ascii"),
        "drive_master_key": effective_mk,
    }
    if mnemonic:
        inner_obj["mnemonic"] = str(mnemonic).strip()
    if pq_key_blob_b64:
        inner_obj["pq_key_blob_b64"] = str(pq_key_blob_b64)

    slots = [_encrypt_slot(inner_obj, password), _make_noise_slot()]
    # Randomly order the 2 indistinguishable slots on initial creation too
    if os.urandom(1)[0] & 1:
        slots.reverse()

    doc = {
        "v": 3,
        "network": network,
        "slots": slots,
    }
    return _write_vault_doc(vault_path, doc)


def read_vault_metadata(vault_path: Path) -> Optional[dict[str, Any]]:
    if not vault_path.is_file():
        return None
    try:
        doc = json.loads(vault_path.read_text("utf-8"))
        return {"pubkey": doc.get("pubkey", ""), "network": doc.get("network", "devnet")}
    except Exception:
        return None


def _try_decrypt_slot_dict(slot_doc: dict[str, Any], password: str) -> Optional[dict[str, Any]]:
    try:
        salt = base64.b64decode(slot_doc["salt_b64"])
        nonce = base64.b64decode(slot_doc["nonce_b64"])
        ct = base64.b64decode(slot_doc["ciphertext_b64"])
        key = _derive_vault_key(
            password,
            salt,
            n=int(slot_doc.get("n", SCRYPT_N)),
            r=int(slot_doc.get("r", SCRYPT_R)),
            p=int(slot_doc.get("p", SCRYPT_P)),
        )
        pt = AESGCM(key).decrypt(nonce, ct, VAULT_AAD)
        return _unpack_fixed_slot_plaintext(pt)
    except (InvalidTag, KeyError, ValueError):
        return None


def decrypt_vault_bundle(vault_path: Path, password: str) -> dict[str, Any]:
    """Decrypt v1/v2 single-slot or v3 2-slot vault.enc.json; returns keypair, drive_master_key, mnemonic, pq_key_blob_b64, is_duress, duress_configured."""
    if not vault_path.is_file():
        raise FileNotFoundError("Vault file not found")
    doc = json.loads(vault_path.read_text("utf-8"))

    inner: Optional[dict[str, Any]] = None
    slot_index: int = 0
    if int(doc.get("v", 1)) >= 3 and isinstance(doc.get("slots"), list):
        # Constant-work: always evaluate ALL slots (never break early after slot 0)
        # to eliminate 1x vs 2x scrypt timing side-channel.
        for idx, slot_doc in enumerate(doc["slots"]):
            cand = _try_decrypt_slot_dict(slot_doc, password)
            if cand is not None and inner is None:
                inner = cand
                slot_index = idx
    else:
        inner = _try_decrypt_slot_dict(doc, password)

    if inner is None:
        raise ValueError("Incorrect master password")

    seed32 = base64.b64decode(inner["seed_b64"])
    kp = keypair_from_seed32(seed32)
    stored_mk = inner.get("drive_master_key")
    if stored_mk:
        drive_mk = str(stored_mk)
    elif int(inner.get("v", 1)) >= 2:
        drive_mk = derive_drive_master_key(kp.seed)
    else:
        drive_mk = password

    is_duress = str(inner.get("role", "primary")) == "decoy"
    # Strict plausible deniability: decoy session ALWAYS reports duress_configured=False!
    duress_configured = (not is_duress) and bool(inner.get("has_slot2", False))
    return {
        "keypair": kp,
        "drive_master_key": drive_mk,
        "mnemonic": inner.get("mnemonic"),
        "pq_key_blob_b64": inner.get("pq_key_blob_b64"),
        "is_duress": is_duress,
        "duress_configured": duress_configured,
        "slot_index": slot_index,
        "vault_version": int(doc.get("v", 1)),
        "network": doc.get("network", "devnet"),
    }


def decrypt_vault(vault_path: Path, password: str) -> Keypair:
    """Decrypt vault.enc.json using master password; raises ValueError on wrong password."""
    return decrypt_vault_bundle(vault_path, password)["keypair"]


def setup_duress_vault(
    vault_path: Path,
    current_password: str,
    duress_password: str,
    decoy_pq_key_blob_b64: Optional[str] = None,
    pq_deriver: Optional[Callable[[Keypair], Optional[str]]] = None,
) -> dict[str, Any]:
    """Create or replace an indistinguishable decoy vault in slot 2 using a distinct duress password."""
    if len(duress_password) < 6:
        raise ValueError("Duress password must be at least 6 characters")
    if current_password == duress_password:
        raise ValueError("Duress password must be different from your main vault password")

    primary = decrypt_vault_bundle(vault_path, current_password)
    if primary["is_duress"]:
        raise ValueError("Incorrect master password")

    decoy_mnemonic = generate_mnemonic_12()
    decoy_kp = mnemonic_to_keypair(decoy_mnemonic)
    decoy_mk = derive_drive_master_key(decoy_kp.seed)

    primary_inner: dict[str, Any] = {
        "v": 3,
        "role": "primary",
        "has_slot2": True,
        "seed_b64": base64.b64encode(primary["keypair"].seed).decode("ascii"),
        "drive_master_key": primary["drive_master_key"],
    }
    if primary.get("mnemonic"):
        primary_inner["mnemonic"] = primary["mnemonic"]
    if primary.get("pq_key_blob_b64"):
        primary_inner["pq_key_blob_b64"] = primary["pq_key_blob_b64"]

    decoy_inner: dict[str, Any] = {
        "v": 3,
        "role": "decoy",
        "has_slot2": False,
        "seed_b64": base64.b64encode(decoy_kp.seed).decode("ascii"),
        "drive_master_key": decoy_mk,
        "mnemonic": " ".join(decoy_mnemonic) if isinstance(decoy_mnemonic, (list, tuple)) else str(decoy_mnemonic).strip(),
    }
    if decoy_pq_key_blob_b64 is None and pq_deriver is not None:
        try:
            decoy_pq_key_blob_b64 = pq_deriver(decoy_kp)
        except Exception:
            decoy_pq_key_blob_b64 = None
    if decoy_pq_key_blob_b64:
        decoy_inner["pq_key_blob_b64"] = decoy_pq_key_blob_b64

    slots = [_encrypt_slot(primary_inner, current_password), _encrypt_slot(decoy_inner, duress_password)]
    # Randomly order the 2 indistinguishable slots so forensics cannot guess which slot is primary!
    if os.urandom(1)[0] & 1:
        slots.reverse()

    doc = {
        "v": 3,
        "network": primary.get("network", "devnet"),
        "slots": slots,
    }
    _write_vault_doc(vault_path, doc)
    return {
        "ok": True,
        "duress_configured": True,
        "decoy_pubkey": decoy_kp.pubkey_b58,
        "decoy_pubkey_short": f"{decoy_kp.pubkey_b58[:6]}..{decoy_kp.pubkey_b58[-5:]}",
    }


def remove_duress_vault(vault_path: Path, current_password: str) -> dict[str, Any]:
    """Overwrite the decoy slot with fresh indistinguishable random noise."""
    primary = decrypt_vault_bundle(vault_path, current_password)
    if primary["is_duress"]:
        raise ValueError("Incorrect master password")

    primary_inner: dict[str, Any] = {
        "v": 3,
        "role": "primary",
        "has_slot2": False,
        "seed_b64": base64.b64encode(primary["keypair"].seed).decode("ascii"),
        "drive_master_key": primary["drive_master_key"],
    }
    if primary.get("mnemonic"):
        primary_inner["mnemonic"] = primary["mnemonic"]
    if primary.get("pq_key_blob_b64"):
        primary_inner["pq_key_blob_b64"] = primary["pq_key_blob_b64"]

    slots = [_encrypt_slot(primary_inner, current_password), _make_noise_slot()]
    if os.urandom(1)[0] & 1:
        slots.reverse()

    doc = {
        "v": 3,
        "network": primary.get("network", "devnet"),
        "slots": slots,
    }
    _write_vault_doc(vault_path, doc)
    return {"ok": True, "duress_configured": False}


def decrypt_vault_full(vault_path: Path, password: str) -> tuple[Keypair, str, str]:
    """Decrypt vault.enc.json and return (Keypair, drive_master_key, mnemonic_opt)."""
    b = decrypt_vault_bundle(vault_path, password)
    return b["keypair"], b["drive_master_key"], b["mnemonic"]
