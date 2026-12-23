"""Tests for zero-.exe direct-from-GitHub packaging, CLI entry point, and launcher scripts."""

from __future__ import annotations

import os
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_pyproject_toml_valid_and_has_mantis_entrypoint():
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    proj = data["project"]
    assert proj["name"] == "mantis-drive"
    assert proj["version"] == "0.4.2"
    assert proj["scripts"]["mantis"] == "mantis.cli:main"
    pkg_data = data["tool"]["setuptools"]["package-data"]
    assert "panel.html" in pkg_data["mantis"]
    assert "*.png" in pkg_data["mantis.assets"]
    assert "*.woff2" in pkg_data["mantis.assets.fonts"]


def test_cli_parser_and_version():
    import mantis
    from mantis.cli import build_parser

    assert mantis.__version__ == "0.4.2"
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
