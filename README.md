<p align="center"><img src="docs/banner.png" width="100%" alt="MANTIS — Post-Quantum Encrypted Virtual Drive on Solana"></p>

<p align="center"><b>An encrypted personal drive backed by Solana and Arweave. No servers. No accounts. Only your key opens it.</b></p>

<p align="center"><b>⚠ No official token.</b> MANTIS has no coin, no token and no airdrop. Anything claiming otherwise is a scam.</p>

---

## What it is

MANTIS encrypts your files on your own PC, then stores them on Solana (small files, directly on-chain) or on Arweave via Irys (larger files). Every change to your file list is signed with a **Falcon-512 post-quantum signature**. The drive shows up as a normal drive letter on Windows (`M:\`).

It runs on **Solana Devnet by default** (free test SOL, no real money).

## Interface

<p align="center"><img src="docs/disk-panel.png" width="90%" alt="MANTIS Files tab: encrypted objects, storage meter, crypto engine"></p>

<table>
<tr>
<td width="33%"><img src="docs/timetravel-panel.png" alt="Time Machine: on-chain snapshot history"><br><sub><b>Time Machine</b>: browse and restore earlier versions</sub></td>
<td width="33%"><img src="docs/recovery-qr.png" alt="3-of-5 Shamir QR recovery"><br><sub><b>3-of-5 QR Recovery</b>: shard kit, photo scan, dry-run verifier</sub></td>
<td width="33%"><img src="docs/share-panel.png" alt="Encrypted wallet-to-wallet share"><br><sub><b>Share</b>: encrypted wallet-to-wallet drops</sub></td>
</tr>
</table>

## Features

| Area | What you get |
|---|---|
| **UI** | Precision Studio Deck interface with 7 themes: **Olive** (default), Mono, Bone, Titan, Sand, Oxblood, ASCII. Outfit and JetBrains Mono fonts ship with the app, so the UI makes no web requests. |
| **Encryption** | AES-256-GCM on every file *before* it leaves your PC. Vault key is protected with `scrypt` + AES-256-GCM and backed by a BIP-39 12-word seed. |
| **Storage** | Hybrid routing: small objects go on-chain on Solana, large ones go to Arweave via Irys. Up to 25 MB on-chain only, 250 MB in hybrid mode. Live SOL/USD cost preview before each upload. |
| **Post-quantum integrity** | The SHA-256 file manifest is signed with **Falcon-512** by the Rust `pq-helper` (`fn-dsa` crate, [hzpwe/solana-pq-wire](https://github.com/hzpwe/solana-pq-wire)). |
| **Recovery** | 3-of-5 Shamir QR Recovery Kit: any 3 of 5 shards restore your vault. **Scan QR Image** reads a shard from a photo fully offline (bundled `jsQR`, no webcam, no internet). A dry-run verifier checks shards without touching your vault. |
| **Sharing** | Encrypted wallet-to-wallet file sharing (Ed25519 → X25519 key agreement). Only the recipient's key can open a share. |
| **History** | Time Machine: every write creates an on-chain snapshot you can browse and download from. |
| **Virtual drive** | Mounts as a drive letter through WinFsp (`mfusepy`). |
| **Resilience** | MANTIS-TUN multi-RPC failover, Devnet/Mainnet switch with an explicit confirmation for Mainnet, zero-trace lock and wipe. |
| **Native shell** | Tauri v2 desktop wrapper in `src-tauri/` (work in progress). |

## Platform support

**Windows 10/11 x64 is the supported platform right now.** The Python core runs on Linux and macOS for development and tests, but there are no packaged macOS or Linux builds yet. They are planned via CI.

## Build from source

No prebuilt release has been published yet. Build it yourself. Every line is in this repo.

**Requirements:** Windows, [Python 3.12](https://www.python.org/), [WinFsp](https://winfsp.dev/) for the drive letter.

```bat
git clone https://github.com/hzpwe/mantis.git
cd mantis
build-windows.bat
```

This installs the dependencies and builds `dist\MANTIS.exe` with PyInstaller.

Run from source without building:

```bat
pip install -r requirements-windows.txt
python mantis\mantis_desktop.py
```

**Native Tauri build (optional):** needs Rust (`cargo`) as well. Run:

```bat
build-tauri-windows.bat
```

**Falcon helper:** `mantis/bin/mantis-pq.exe` is built from `pq-helper/`:

```bat
cd pq-helper
cargo build --release
```

### CI

`docs/build-tauri-windows.yml` is a ready-to-use GitHub Actions workflow. It runs the tests, builds `pq-helper` from source, builds the backend and produces the Tauri NSIS/MSI installers with SHA-256 checksums. To enable it, copy it to `.github/workflows/`.

## Tests

```bash
pip install -r requirements.txt pytest
pytest -q
```

## First launch

1. Create a master password (at least 6 characters).
2. Write down your **12-word recovery phrase**. It is shown once.
3. Optional: generate the 3-of-5 QR Recovery Kit and store the shards in different places.
4. Copy your wallet address, get free Devnet SOL at [faucet.solana.com](https://faucet.solana.com), and click **Refresh**.

> **Mainnet:** switching to Mainnet spends real SOL and asks for explicit confirmation. Your encrypted key never leaves your PC (`~/.mantis/vault.enc.json`).

## Security

See [SECURITY.md](SECURITY.md) for the security model and how to report vulnerabilities.

## License

MIT (see [LICENSE](LICENSE)). Bundled fonts are licensed under SIL OFL 1.1 (`assets/fonts/OFL-FONTS-LICENSE.txt`). `jsQR` is licensed under Apache-2.0.

**No official token.**
