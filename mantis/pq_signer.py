"""MANTIS-DISK Post-Quantum Signer backed by hzpwe/solana-pq-wire (FN-DSA-512 / Falcon-512)."""

from __future__ import annotations

import hashlib
import json
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

PROTO_DIR = Path(__file__).resolve().parent
PQ_BIN = PROTO_DIR / "bin" / "mantis-pq"
DEFAULT_PQ_KEY = PROTO_DIR / "pq-falcon512.key"


@dataclass
class PqSignResult:
    algorithm: str
    manifest_sha256: bytes
    wire_sig: bytes
    raw_sig_bytes: int
    wire_sig_bytes: int
    interned_frame_bytes: int
    sign_ms: float


@dataclass
class PqVerifyResult:
    valid: bool
    verify_ms: float
    wire_sig_bytes: int


class PqSigner:
    def __init__(self, key_path: Path = DEFAULT_PQ_KEY, bin_path: Path = PQ_BIN):
        self.key_path = Path(key_path)
        self.bin_path = Path(bin_path)
        if not self.bin_path.exists():
            raise FileNotFoundError(f"mantis-pq binary not found at {self.bin_path}")
        if not self.key_path.exists():
            self.keygen()

    def keygen(self) -> dict[str, Any]:
        out = subprocess.check_output(
            [str(self.bin_path), "keygen", str(self.key_path)],
            text=True,
        )
        return json.loads(out.strip())

    @staticmethod
    def canonical_manifest_hash(manifest: dict[str, Any]) -> bytes:
        raw = json.dumps(manifest, separators=(",", ":"), sort_keys=True).encode("utf-8")
        return hashlib.sha256(raw).digest()

    def sign_manifest(self, manifest: dict[str, Any]) -> PqSignResult:
        digest = self.canonical_manifest_hash(manifest)
        out = subprocess.check_output(
            [str(self.bin_path), "sign", str(self.key_path), digest.hex()],
            text=True,
        )
        info = json.loads(out.strip())
        wire_sig = bytes.fromhex(info["wire_sig_hex"])
        return PqSignResult(
            algorithm=info["algorithm"],
            manifest_sha256=digest,
            wire_sig=wire_sig,
            raw_sig_bytes=int(info["raw_sig_bytes"]),
            wire_sig_bytes=int(info["wire_sig_bytes"]),
            interned_frame_bytes=int(info["interned_frame_bytes"]),
            sign_ms=float(info["sign_ms"]),
        )

    def verify_manifest(self, manifest: dict[str, Any], wire_sig: bytes) -> PqVerifyResult:
        digest = self.canonical_manifest_hash(manifest)
        return self.verify_digest(digest, wire_sig)

    def verify_digest(self, digest: bytes, wire_sig: bytes) -> PqVerifyResult:
        out = subprocess.check_output(
            [str(self.bin_path), "verify", str(self.key_path), digest.hex(), wire_sig.hex()],
            text=True,
        )
        info = json.loads(out.strip())
        return PqVerifyResult(
            valid=bool(info["valid"]),
            verify_ms=float(info["verify_ms"]),
            wire_sig_bytes=int(info["wire_sig_bytes"]),
        )
