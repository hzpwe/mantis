"""MANTIS-DISK Post-Quantum Signer backed by solana-pq-wire (FN-DSA-512 / Falcon-512)."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

PROTO_DIR = Path(__file__).resolve().parent
DEFAULT_PQ_KEY = PROTO_DIR / "pq-falcon512.key"


def _machine_arch() -> str:
    import platform

    m = platform.machine().lower()
    if m in ("x86_64", "amd64", "x64"):
        return "x86_64"
    if m in ("arm64", "aarch64"):
        return "arm64"
    return m or "unknown"


def bundled_pq_dir_name(platform: Optional[str] = None) -> Optional[str]:
    """Folder under mantis/bin/ holding the prebuilt helper shipped for this OS/CPU, if any."""
    plat = platform or sys.platform
    arch = _machine_arch()
    if plat == "win32" and arch == "x86_64":
        return "windows-x86_64"
    if plat.startswith("linux") and arch == "x86_64":
        return "linux-x86_64"
    return None


def _looks_native(path: Path, plat: str) -> bool:
    """Reject a helper built for another OS (e.g. a Linux ELF picked up on macOS)."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(4)
    except OSError:
        return False
    if plat == "win32":
        return head[:2] == b"MZ"
    if plat == "darwin":
        return head in (
            b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xce",
            b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca", b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca",
        )
    if plat.startswith("linux"):
        return head == b"\x7fELF"
    return True


def _make_executable(path: Path) -> None:
    if sys.platform == "win32":
        return
    try:
        if not os.access(path, os.X_OK):
            path.chmod(path.stat().st_mode | 0o755)
    except OSError:
        pass


def find_pq_binary(platform: Optional[str] = None) -> Optional[Path]:
    """Locate mantis-pq.exe (Windows) or mantis-pq (Linux/macOS), including PyInstaller _MEIPASS
    and the prebuilt helpers bundled inside the pip/pipx package (mantis/bin/<os>-<arch>/)."""
    plat = platform or sys.platform
    exe_name = "mantis-pq.exe" if plat == "win32" else "mantis-pq"
    candidates: list[Path] = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        mp = Path(meipass)
        candidates.extend([mp / "bin" / exe_name, mp / exe_name])
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        candidates.extend(
            [
                exe_dir / "_internal" / "bin" / exe_name,
                exe_dir / "bin" / exe_name,
                exe_dir / exe_name,
            ]
        )
    candidates.extend(
        [
            PROTO_DIR / "bin" / exe_name,
            PROTO_DIR.parent / "bin" / exe_name,
            PROTO_DIR / exe_name,
            PROTO_DIR.parent / "pq-helper" / "target" / "release" / exe_name,
        ]
    )
    bundled = bundled_pq_dir_name(plat)
    if bundled:
        candidates.append(PROTO_DIR / "bin" / bundled / exe_name)
    for cand in candidates:
        if cand.is_file() and _looks_native(cand, plat):
            _make_executable(cand)
            return cand
    return None


def pq_binary_missing_message() -> str:
    """Plain explanation shown when the native helper is not available on this machine."""
    plat = sys.platform
    if plat == "darwin":
        return (
            "The native pq-helper (mantis-pq) is not included for macOS in the pip/pipx install, "
            "so Zcash / StealthKEM and post-quantum signing are unavailable here. "
            "Use the MANTIS desktop app for macOS, or build the helper from a git clone: "
            "cd pq-helper && cargo build --release"
        )
    if bundled_pq_dir_name(plat) is None:
        return (
            f"The native pq-helper (mantis-pq) is not bundled for this system ({plat}/{_machine_arch()}). "
            "Use the MANTIS desktop app, or build the helper from a git clone: "
            "cd pq-helper && cargo build --release"
        )
    return "pq-helper is not built yet. Run: cd pq-helper && cargo build --release"


PQ_BIN = find_pq_binary() or (PROTO_DIR / "bin" / ("mantis-pq.exe" if sys.platform == "win32" else "mantis-pq"))


def _run_pq(cmd: list[str], stdin_data: Optional[str] = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    kwargs: dict[str, Any] = {
        "capture_output": True,
        "text": True,
        "check": check,
    }
    if stdin_data is not None:
        kwargs["input"] = stdin_data
    if sys.platform == "win32":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return subprocess.run(cmd, **kwargs)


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
    """Falcon-512 signer supporting zero-disk in-memory key blobs (preferred) and legacy key files."""

    def __init__(
        self,
        key_path: Optional[Path] = None,
        bin_path: Optional[Path] = None,
        key_blob: Optional[bytes] = None,
    ):
        resolved = Path(bin_path) if bin_path is not None else (find_pq_binary() or PQ_BIN)
        self.bin_path = resolved
        if not self.bin_path.is_file():
            raise FileNotFoundError(
                f"Falcon-512 post-quantum signer binary not found ({self.bin_path.name}). "
                + pq_binary_missing_message()
            )
        self._key_blob: Optional[bytearray] = bytearray(key_blob) if key_blob is not None else None
        self.key_path: Optional[Path] = None
        if self._key_blob is None:
            self.key_path = Path(key_path) if key_path is not None else DEFAULT_PQ_KEY
            if not self.key_path.exists():
                self.keygen()

    @classmethod
    def keygen_from_seed(cls, seed32: bytes, bin_path: Optional[Path] = None) -> tuple[bytes, dict[str, Any]]:
        """Deterministically derive a Falcon-512 key blob from a 32-byte seed via stdin (no disk file)."""
        if len(seed32) != 32:
            raise ValueError("Falcon-512 seed must be exactly 32 bytes")
        resolved = Path(bin_path) if bin_path is not None else (find_pq_binary() or PQ_BIN)
        if not resolved.is_file():
            raise FileNotFoundError(
                f"Falcon-512 post-quantum signer binary not found ({resolved.name}). "
                + pq_binary_missing_message()
            )
        res = _run_pq([str(resolved), "keygen-deterministic"], stdin_data=seed32.hex())
        info = json.loads(res.stdout.strip())
        blob = bytes.fromhex(info["key_blob_hex"])
        return blob, info

    @classmethod
    def from_seed(cls, seed32: bytes, bin_path: Optional[Path] = None) -> tuple["PqSigner", bytes]:
        """Construct an in-memory PqSigner deterministically from a 32-byte seed without writing to disk."""
        blob, _info = cls.keygen_from_seed(seed32, bin_path=bin_path)
        return cls(key_blob=blob, bin_path=bin_path), blob

    def wipe(self) -> None:
        """Zero out the in-memory Falcon-512 secret key buffer."""
        if self._key_blob is not None:
            for i in range(len(self._key_blob)):
                self._key_blob[i] = 0
            self._key_blob = bytearray()

    def keygen(self) -> dict[str, Any]:
        assert self.key_path is not None
        self.key_path.parent.mkdir(parents=True, exist_ok=True)
        out = _run_pq([str(self.bin_path), "keygen", str(self.key_path)]).stdout
        return json.loads(out.strip())

    @staticmethod
    def canonical_manifest_hash(manifest: dict[str, Any]) -> bytes:
        raw = json.dumps(manifest, separators=(",", ":"), sort_keys=True).encode("utf-8")
        return hashlib.sha256(raw).digest()

    def sign_manifest(self, manifest: dict[str, Any]) -> PqSignResult:
        digest = self.canonical_manifest_hash(manifest)
        if self._key_blob is not None:
            if not self._key_blob:
                raise PermissionError("Falcon-512 key was wiped from RAM")
            out = _run_pq(
                [str(self.bin_path), "sign-stdin", digest.hex()],
                stdin_data=bytes(self._key_blob).hex(),
            ).stdout
        else:
            assert self.key_path is not None
            out = _run_pq([str(self.bin_path), "sign", str(self.key_path), digest.hex()]).stdout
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
        if self._key_blob is not None:
            if not self._key_blob:
                return PqVerifyResult(valid=False, verify_ms=0.0, wire_sig_bytes=len(wire_sig))
            res = _run_pq(
                [str(self.bin_path), "verify-stdin", digest.hex(), wire_sig.hex()],
                stdin_data=bytes(self._key_blob).hex(),
                check=False,
            )
        else:
            assert self.key_path is not None
            res = _run_pq(
                [str(self.bin_path), "verify", str(self.key_path), digest.hex(), wire_sig.hex()],
                check=False,
            )
        if not res.stdout.strip():
            return PqVerifyResult(valid=False, verify_ms=0.0, wire_sig_bytes=len(wire_sig))
        info = json.loads(res.stdout.strip())
        return PqVerifyResult(
            valid=bool(info["valid"]),
            verify_ms=float(info["verify_ms"]),
            wire_sig_bytes=int(info["wire_sig_bytes"]),
        )
