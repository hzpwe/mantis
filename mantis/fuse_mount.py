"""MANTIS-DISK Live FUSE3 Filesystem Adapter (with strict EROFS Time-Travel Read-Only enforcement)."""

from __future__ import annotations

import errno
import os
import stat
import time
from typing import Any

if not os.environ.get("FUSE_LIBRARY_PATH"):
    for candidate in (
        "/usr/lib/x86_64-linux-gnu/libfuse3.so.3",
        "/usr/lib/aarch64-linux-gnu/libfuse3.so.3",
        "/lib/x86_64-linux-gnu/libfuse3.so.3",
    ):
        if os.path.exists(candidate):
            os.environ["FUSE_LIBRARY_PATH"] = candidate
            break

import mfusepy

from mantis_drive import MantisDrive


class MantisFuseFS(mfusepy.Operations):
    use_ns = True

    def __init__(self, drive: MantisDrive):
        self.drive = drive
        self._buffers: dict[str, bytearray] = {}
        self._dirty: set[str] = set()
        self._fd_counter = 10
        self._uid = os.getuid()
        self._gid = os.getgid()

    def _name(self, path: str) -> str:
        return path.lstrip("/")

    def _check_writable(self) -> None:
        if self.drive.read_only:
            raise mfusepy.FuseOSError(errno.EROFS)

    def getattr(self, path: str, fh: Any = None) -> dict[str, Any]:
        now_ns = time.time_ns()
        dir_perm = 0o555 if self.drive.read_only else 0o755
        file_perm = 0o444 if self.drive.read_only else 0o644
        if path == "/":
            return {
                "st_mode": stat.S_IFDIR | dir_perm,
                "st_nlink": 2,
                "st_uid": self._uid,
                "st_gid": self._gid,
                "st_atime": now_ns,
                "st_mtime": now_ns,
                "st_ctime": now_ns,
            }
        name = self._name(path)
        if "/" in name:
            raise mfusepy.FuseOSError(errno.ENOENT)
        if name in self._buffers:
            size = len(self._buffers[name])
            mtime_ns = now_ns
        else:
            active = self.drive.list_files()
            if name not in active:
                raise mfusepy.FuseOSError(errno.ENOENT)
            meta = active[name]
            size = int(meta["size"])
            mtime_ns = int(meta.get("mtime", time.time())) * 1_000_000_000

        return {
            "st_mode": stat.S_IFREG | file_perm,
            "st_nlink": 1,
            "st_size": size,
            "st_uid": self._uid,
            "st_gid": self._gid,
            "st_atime": mtime_ns,
            "st_mtime": mtime_ns,
            "st_ctime": mtime_ns,
        }

    def readdir(self, path: str, fh: Any) -> list[str]:
        if path != "/":
            raise mfusepy.FuseOSError(errno.ENOENT)
        names = set(self.drive.list_files().keys()) | set(self._buffers.keys())
        return [".", ".."] + sorted(names)

    def create(self, path: str, mode: int, fi: Any = None) -> int:
        self._check_writable()
        name = self._name(path)
        if "/" in name:
            raise mfusepy.FuseOSError(errno.EACCES)
        self._buffers[name] = bytearray()
        self._dirty.add(name)
        self._fd_counter += 1
        return self._fd_counter

    def open(self, path: str, flags: int) -> int:
        write_flags = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
        if flags & write_flags:
            self._check_writable()
        name = self._name(path)
        if name not in self._buffers:
            active = self.drive.list_files()
            if name not in active:
                raise mfusepy.FuseOSError(errno.ENOENT)
            data, _m = self.drive.read_file(name)
            self._buffers[name] = bytearray(data)
        self._fd_counter += 1
        return self._fd_counter

    def read(self, path: str, size: int, offset: int, fh: Any) -> bytes:
        name = self._name(path)
        if name not in self._buffers:
            data, _m = self.drive.read_file(name)
            self._buffers[name] = bytearray(data)
        buf = self._buffers[name]
        return bytes(buf[offset : offset + size])

    def write(self, path: str, data: bytes, offset: int, fh: Any) -> int:
        self._check_writable()
        name = self._name(path)
        buf = self._buffers.setdefault(name, bytearray())
        end = offset + len(data)
        if end > len(buf):
            buf.extend(b"\x00" * (end - len(buf)))
        buf[offset:end] = data
        self._dirty.add(name)
        return len(data)

    def truncate(self, path: str, length: int, fh: Any = None) -> int:
        self._check_writable()
        name = self._name(path)
        buf = self._buffers.setdefault(name, bytearray())
        if length < len(buf):
            del buf[length:]
        elif length > len(buf):
            buf.extend(b"\x00" * (length - len(buf)))
        self._dirty.add(name)
        return 0

    def utimens(self, path: str, times: Any = None) -> int:
        return 0

    def flush(self, path: str, fh: Any) -> int:
        return 0

    def release(self, path: str, fh: Any) -> int:
        name = self._name(path)
        if name in self._dirty:
            self._check_writable()
            data = bytes(self._buffers.get(name, b""))
            self.drive.write_file(name, data)
            self._dirty.discard(name)
            self._buffers.pop(name, None)
        else:
            self._buffers.pop(name, None)
        return 0

    def unlink(self, path: str) -> int:
        self._check_writable()
        name = self._name(path)
        self._buffers.pop(name, None)
        self._dirty.discard(name)
        if name in self.drive.list_files():
            self.drive.delete_file(name)
        return 0

    def statfs(self, path: str) -> dict[str, int]:
        return {
            "f_bsize": 4096,
            "f_frsize": 4096,
            "f_blocks": 1024 * 1024,
            "f_bfree": 1024 * 1024,
            "f_bavail": 1024 * 1024,
            "f_files": 65536,
            "f_ffree": 65536,
            "f_namemax": 255,
        }


def mount_drive(drive: MantisDrive, mountpoint: str, foreground: bool = True) -> None:
    os.makedirs(mountpoint, exist_ok=True)
    drive.sync_from_chain()
    mfusepy.FUSE(
        MantisFuseFS(drive),
        mountpoint,
        foreground=foreground,
        nothreads=True,
        fsname="mantis-disk",
    )
