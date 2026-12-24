"""Tests for zero-.exe direct-from-GitHub packaging, CLI entry point, and launcher scripts."""

from __future__ import annotations

import os
import subprocess
import sys
import time
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_pyproject_toml_valid_and_has_mantis_entrypoint():
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    proj = data["project"]
    assert proj["name"] == "mantis-drive"
    assert proj["version"] == "0.4.7"
    assert proj["scripts"]["mantis"] == "mantis.cli:main"
    pkg_data = data["tool"]["setuptools"]["package-data"]
    assert "panel.html" in pkg_data["mantis"]
    assert "*.png" in pkg_data["mantis.assets"]
    assert "*.woff2" in pkg_data["mantis.assets.fonts"]


def test_cli_parser_and_version():
    import mantis
    from mantis.cli import build_parser

    assert mantis.__version__ == "0.4.7"
    p = build_parser()
    args = p.parse_args(["--no-browser", "--port", "18765", "--network", "devnet"])
    assert args.no_browser is True
    assert args.port == 18765
    assert args.network == "devnet"


def test_source_launchers_exist_and_readme_highlights_source_install():
    win = (ROOT / "run-windows.bat").read_text(encoding="utf-8")
    sh_path = ROOT / "run.sh"
    sh = sh_path.read_text(encoding="utf-8")
    assert "mantis.exe" in win and "pip install" in win
    assert "exec .venv/bin/mantis" in sh
    assert os.access(sh_path, os.X_OK)
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "pipx install git+https://github.com/hzpwe/mantis.git && mantis" in readme
    assert "run-windows.bat" in readme and "./run.sh" in readme


def test_native_helper_folder_covers_macos(monkeypatch):
    import pq_signer

    for machine, folder in (("arm64", "macos-arm64"), ("x86_64", "macos-x86_64")):
        monkeypatch.setattr(pq_signer, "_machine_arch", lambda m=machine: m)
        assert pq_signer.bundled_pq_dir_name("darwin") == folder
        helper = Path(pq_signer.__file__).resolve().parent / "bin" / folder / "mantis-pq"
        if helper.is_file():
            assert pq_signer._looks_native(helper, "darwin")


@pytest.mark.skipif(os.name != "posix", reason="macOS / Linux only")
def test_backend_locks_and_exits_when_the_window_process_dies():
    """Crash or force quit of the app window must not leave an unlocked vault running in the background."""
    code = (
        "import sys; sys.path.insert(0, sys.argv[1]);"
        "from mantis_desktop import _watch_parent;"
        "import types; log = [];"
        "p = types.SimpleNamespace(lock_vault=lambda: print('locked', flush=True),"
        " privacy=types.SimpleNamespace(shutdown=lambda: None), stop=lambda: None);"
        "_watch_parent(p, int(sys.argv[2]), 0.05)"
    )
    parent = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    child = subprocess.Popen([sys.executable, "-c", code, str(ROOT / "mantis"), str(parent.pid)], stdout=subprocess.PIPE, text=True)
    try:
        time.sleep(1.0)
        assert child.poll() is None
        parent.kill()
        parent.wait()
        out, _ = child.communicate(timeout=10)
        assert child.returncode == 0 and "locked" in out
    finally:
        parent.kill()
        child.kill()


def test_panel_server_starts_without_host_name_lookup(tmp_path, monkeypatch):
    """A name lookup at start makes macOS ask for access to the local network."""
    import socket

    from mantis_panel_server import MantisPanelServer

    def no_lookup(*_a, **_k):
        raise AssertionError("host name lookup")

    monkeypatch.setattr(socket, "getfqdn", no_lookup)
    monkeypatch.setattr(socket, "gethostbyaddr", no_lookup)
    panel = MantisPanelServer(drive=None, host="127.0.0.1", port=0, data_dir=tmp_path)
    try:
        assert panel.start().startswith("http://127.0.0.1:")
    finally:
        panel.stop()
