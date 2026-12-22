"""Tests for MANTIS Zero-Disk RAM File Viewer (Upgrade 2: POST /api/preview)."""

from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import MagicMock

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
MANTIS_DIR = REPO_ROOT / "mantis"
if str(MANTIS_DIR) not in sys.path:
    sys.path.insert(0, str(MANTIS_DIR))

import mantis_panel_server as mps


def _post_preview(port: int, payload: dict, token: str | None) -> tuple[int, dict[str, str], bytes]:
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["X-Mantis-Token"] = token
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/preview",
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


def test_ram_preview_auth_headers_xss_neutralization_zero_disk_and_size_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    files_map: dict[str, bytes] = {
        "secret.txt": b"Zero disk trace secret note!",
        "evil.html": b"<script>alert('xss')</script>",
        "vector.svg": b"<svg onload=alert(1)></svg>",
        "photo.png": b"\x89PNG\r\n\x1a\nFAKEPNGDATA",
        "huge.bin": b"x" * 16,
    }
    meta_map = {k: {"size": len(v), "mtime": 1700000000} for k, v in files_map.items()}
    meta_map["huge.bin"]["size"] = mps.RAM_PREVIEW_MAX_BYTES + 1024

    fake_drive = MagicMock()
    fake_drive.crypto.wiped = False
    fake_drive.list_files.return_value = meta_map

    def _read_at_slot(fname: str, slot=None):
        clean = fname.lstrip("/")
        if clean not in files_map:
            raise FileNotFoundError(clean)
        return files_map[clean], MagicMock()

    fake_drive.read_file_at_slot.side_effect = _read_at_slot

    data_dir = tmp_path / "data"
    data_dir.mkdir()
    dl_dir = tmp_path / "downloads"
    dl_dir.mkdir()

    panel = mps.MantisPanelServer(
        port=0,
        data_dir=data_dir,
        api_token="ram-preview-token-123",
    )
    panel.drive = fake_drive
    panel._unlocked = True
    panel.start()
    try:
        port = panel.port

        # 1. Missing token -> 403
        code, _hdrs, _body = _post_preview(port, {"filename": "secret.txt"}, token=None)
        assert code == 401

        # 2. Valid text preview -> 200, exact bytes, no-store, X-Mantis-Zero-Disk: true, ZERO files created on disk
        code, hdrs, body = _post_preview(port, {"filename": "secret.txt"}, token="ram-preview-token-123")
        assert code == 200
        assert body == files_map["secret.txt"]
        assert "no-store" in hdrs.get("cache-control", "")
        assert hdrs.get("x-content-type-options") == "nosniff"
        assert hdrs.get("x-mantis-zero-disk") == "true"
        assert hdrs.get("content-type", "").startswith("text/plain")
        assert list(data_dir.iterdir()) == [] and list(dl_dir.iterdir()) == []

        # 3. HTML & SVG MUST be neutralized to text/plain; charset=utf-8 (XSS impossible!)
        for dangerous in ("evil.html", "vector.svg"):
            code, hdrs, body = _post_preview(port, {"filename": dangerous}, token="ram-preview-token-123")
            assert code == 200
            assert body == files_map[dangerous]
            assert hdrs.get("content-type") == "text/plain; charset=utf-8"

        # 4. PNG preserves image/png
        code, hdrs, body = _post_preview(port, {"filename": "photo.png"}, token="ram-preview-token-123")
        assert code == 200
        assert body == files_map["photo.png"]
        assert hdrs.get("content-type") == "image/png"

        # 5. Files > 25 MB return clean 413 JSON suggesting Download
        code, _hdrs, body = _post_preview(port, {"filename": "huge.bin"}, token="ram-preview-token-123")
        assert code == 413
        j = json.loads(body.decode("utf-8"))
        assert j["ok"] is False
        assert j["too_large"] is True

        # Still ZERO files ever created in downloads_dir!
        assert list(data_dir.iterdir()) == [] and list(dl_dir.iterdir()) == []
    finally:
        panel.stop()
