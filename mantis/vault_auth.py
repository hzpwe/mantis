"""MANTIS Vault Authentication: BIP-39 12-word seed, SLIP-0010 Solana derivation, scrypt + AES-256-GCM vault."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import struct
from pathlib import Path
from typing import Any, Optional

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


def save_encrypted_vault(
    kp: Keypair,
    password: str,
    vault_path: Path,
    network: str = "devnet",
    drive_master_key: Optional[str] = None,
    mnemonic: Optional[str] = None,
) -> dict[str, Any]:
    """Encrypt Solana Ed25519 seed (and optional drive_master_key/mnemonic) with scrypt + AES-256-GCM."""
    if len(password) < 6:
        raise ValueError("Master password must be at least 6 characters")
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = _derive_vault_key(password, salt)
    inner_obj: dict[str, Any] = {"v": 1, "seed_b64": base64.b64encode(kp.seed).decode("ascii")}
    if drive_master_key:
        inner_obj["drive_master_key"] = str(drive_master_key)
    if mnemonic:
        inner_obj["mnemonic"] = str(mnemonic).strip()
    payload = json.dumps(inner_obj).encode("utf-8")
    ct = AESGCM(key).encrypt(nonce, payload, VAULT_AAD)

    doc = {
        "v": 1,
        "kdf": "scrypt",
        "n": SCRYPT_N,
        "r": SCRYPT_R,
        "p": SCRYPT_P,
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
        "pubkey": kp.pubkey_b58,
        "network": network,
    }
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


def read_vault_metadata(vault_path: Path) -> Optional[dict[str, Any]]:
    if not vault_path.is_file():
        return None
    try:
        doc = json.loads(vault_path.read_text("utf-8"))
        return {"pubkey": doc.get("pubkey", ""), "network": doc.get("network", "devnet")}
    except Exception:
        return None


def decrypt_vault(vault_path: Path, password: str) -> Keypair:
    """Decrypt vault.enc.json using master password; raises ValueError on wrong password."""
    if not vault_path.is_file():
        raise FileNotFoundError("Vault file not found")
    doc = json.loads(vault_path.read_text("utf-8"))
    salt = base64.b64decode(doc["salt_b64"])
    nonce = base64.b64decode(doc["nonce_b64"])
    ct = base64.b64decode(doc["ciphertext_b64"])
    key = _derive_vault_key(
        password,
        salt,
        n=int(doc.get("n", SCRYPT_N)),
        r=int(doc.get("r", SCRYPT_R)),
        p=int(doc.get("p", SCRYPT_P)),
    )
    try:
        pt = AESGCM(key).decrypt(nonce, ct, VAULT_AAD)
    except InvalidTag:
        raise ValueError("Incorrect master password")
    inner = json.loads(pt.decode("utf-8"))
    seed32 = base64.b64decode(inner["seed_b64"])
    return keypair_from_seed32(seed32)


def decrypt_vault_full(vault_path: Path, password: str) -> tuple[Keypair, str, str]:
    """Decrypt vault.enc.json and return (Keypair, drive_master_key, mnemonic_opt)."""
    if not vault_path.is_file():
        raise FileNotFoundError("Vault file not found")
    doc = json.loads(vault_path.read_text("utf-8"))
    salt = base64.b64decode(doc["salt_b64"])
    nonce = base64.b64decode(doc["nonce_b64"])
    ct = base64.b64decode(doc["ciphertext_b64"])
    key = _derive_vault_key(
        password,
        salt,
        n=int(doc.get("n", SCRYPT_N)),
        r=int(doc.get("r", SCRYPT_R)),
        p=int(doc.get("p", SCRYPT_P)),
    )
    try:
        pt = AESGCM(key).decrypt(nonce, ct, VAULT_AAD)
    except InvalidTag:
        raise ValueError("Incorrect master password")
    inner = json.loads(pt.decode("utf-8"))
    seed32 = base64.b64decode(inner["seed_b64"])
    kp = keypair_from_seed32(seed32)
    drive_master_key = str(inner.get("drive_master_key") or password)
    mnemonic = str(inner.get("mnemonic") or "")
    return kp, drive_master_key, mnemonic
