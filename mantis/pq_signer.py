"""MANTIS-DISK Post-Quantum Signer backed by solana-pq-wire (FN-DSA-512 / Falcon-512)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

PROTO_DIR = Path(__file__).resolve().parent
DEFAULT_PQ_KEY = PROTO_DIR / "pq-falcon512.key"


def find_pq_binary(platform: Optional[str] = None) -> Optional[Path]:
    """Locate mantis-pq.exe (Windows) or mantis-pq (Linux/macOS), including PyInstaller _MEIPASS."""
    plat = platform or sys.platform
    exe_name = "mantis-pq.exe" if plat == "win32" else "mantis-pq"
    candidates: list[Path] = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        mp = Path(meipass)
        candidates.extend([mp / "bin" / exe_name, mp / exe_name])
    candidates.extend(
        [
            PROTO_DIR / "bin" / exe_name,
            PROTO_DIR.parent / "bin" / exe_name,
            PROTO_DIR / exe_name,
            PROTO_DIR.parent / "pq-helper" / "target" / "release" / exe_name,
        ]
    )
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


PQ_BIN = find_pq_binary() or (PROTO_DIR / "bin" / ("mantis-pq.exe" if sys.platform == "win32" else "mantis-pq"))


def _run_pq(cmd: list[str]) -> str:
    kwargs: dict[str, Any] = {
        "capture_output": True,
        "text": True,
        "check": True,
    }
    if sys.platform == "win32":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    res = subprocess.run(cmd, **kwargs)
    return res.stdout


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
    def __init__(self, key_path: Path = DEFAULT_PQ_KEY, bin_path: Optional[Path] = None):
        self.key_path = Path(key_path)
        resolved = Path(bin_path) if bin_path is not None else (find_pq_binary() or PQ_BIN)
        self.bin_path = resolved
        if not self.bin_path.is_file():
            raise FileNotFoundError(
                f"Не найден модуль постквантовой подписи Falcon-512 ({self.bin_path.name}); "
                f"проверен путь: {self.bin_path}"
            )
        if not self.key_path.exists():
            self.keygen()

    def keygen(self) -> dict[str, Any]:
        self.key_path.parent.mkdir(parents=True, exist_ok=True)
        out = _run_pq([str(self.bin_path), "keygen", str(self.key_path)])
        return json.loads(out.strip())

    @staticmethod
    def canonical_manifest_hash(manifest: dict[str, Any]) -> bytes:
        raw = json.dumps(manifest, separators=(",", ":"), sort_keys=True).encode("utf-8")
        return hashlib.sha256(raw).digest()

    def sign_manifest(self, manifest: dict[str, Any]) -> PqSignResult:
        digest = self.canonical_manifest_hash(manifest)
        out = _run_pq([str(self.bin_path), "sign", str(self.key_path), digest.hex()])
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
        out = _run_pq([str(self.bin_path), "verify", str(self.key_path), digest.hex(), wire_sig.hex()])
        info = json.loads(out.strip())
        return PqVerifyResult(
            valid=bool(info["valid"]),
            verify_ms=float(info["verify_ms"]),
            wire_sig_bytes=int(info["wire_sig_bytes"]),
        )
