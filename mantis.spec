# -*- mode: python ; coding: utf-8 -*-

import sys
from PyInstaller.utils.hooks import collect_submodules

block_cipher = None
IS_WIN = sys.platform == "win32"
PQ_NAME = "mantis-pq.exe" if IS_WIN else "mantis-pq"

hiddenimports = [
    "bip39_english",
    "crypto_engine",
    "mantis_drive",
    "mantis_panel_server",
    "mantis_tun",
    "pq_signer",
    "pricing",
    "solana_transport",
    "vault_auth",
    "hybrid_storage",
    "encrypted_sharing",
    "shamir_recovery",
    "qr_svg",
    "blind_index",
    "socks",
    "urllib3.contrib.socks",
    "tor_manager",
    "privacy",
    "burner_wallet",
    "stealth_chain",
    "stealthkem",
    "zip321",
    "padding",
    "metadata_scrubber",
    "sqlite3",
    "certifi",
]
if IS_WIN:
    hiddenimports += [
        "pystray._win32",
        "PIL._tkinter_finder",
        "webview.platforms.edgechromium",
        "webview.platforms.winforms",
    ]
elif sys.platform == "darwin":
    hiddenimports += [
        "pystray._darwin",
        "webview.platforms.cocoa",
    ]
else:
    hiddenimports += [
        "pystray._appindicator",
        "pystray._gtk",
        "webview.platforms.gtk",
    ]
hiddenimports += collect_submodules("cryptography")

a = Analysis(
    ["mantis/mantis_desktop.py"],
    pathex=["mantis"],
    binaries=[
        (f"mantis/bin/{PQ_NAME}", "bin"),
    ],
    datas=[
        ("mantis/panel.html", "."),
        ("assets/mantis-mascot.png", "assets"),
        ("assets/mantis-bg-amber.png", "assets"),
        ("assets/mantis.ico", "assets"),
        ("assets/jsQR.min.js", "assets"),
        ("assets/fonts/*.woff2", "assets/fonts"),
        ("assets/fonts/OFL-FONTS-LICENSE.txt", "assets/fonts"),
    ],
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["mfusepy", "tkinter", "unittest", "pytest"],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name="MANTIS",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    # On macOS a windowed build shows a second icon in the Dock next to the real app
    console=sys.platform == "darwin",
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon="assets/mantis.ico" if IS_WIN else "assets/mantis-mascot.png",
)
