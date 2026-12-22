<p align="center"><img src="docs/banner.png" width="100%" alt="MANTIS — Post-Quantum Encrypted Virtual Drive on Solana"></p>

<p align="center"><b>An encrypted personal drive backed by Solana and Arweave. No servers. No accounts. Only your key opens it.</b></p>

<p align="center"><a href="https://mantis-drive.vercel.app"><b>Website: mantis-drive.vercel.app</b></a></p>

<p align="center"><b>Status: Experimental / Open-Source Beta</b> — internally audited and tested (90+ automated tests), not yet audited by a third-party security firm.</p>

<p align="center"><b>⚠ No official token.</b> MANTIS has no coin, no token and no airdrop. Anything claiming otherwise is a scam.</p>

---

## Download (Windows x64)

**[⬇ Latest release](https://github.com/hzpwe/mantis/releases/latest)**

| File | What it is |
|---|---|
| `MANTIS_0.3.0_x64-setup.exe` | Installer (recommended) |
| `MANTIS_0.3.0_x64_en-US.msi` | MSI package (for managed installs) |
| `SHA256SUMS.txt` | SHA-256 checksums |

Verify before running. The output must match `SHA256SUMS.txt`:

```bat
certutil -hashfile MANTIS_0.3.0_x64-setup.exe SHA256
```

The installers are built by GitHub Actions from this repo and are not code-signed yet. Windows SmartScreen may show *Unknown publisher*. After checking the hash, click **More info → Run anyway**.

---

## What it is

MANTIS encrypts your files on your own PC, then stores them on Solana (small files, directly on-chain) or on Arweave via Irys (larger files). Every change to your file list is signed with a **Falcon-512 post-quantum signature**. The desktop app is a self-contained encrypted file manager. Downloaded files are decrypted into `Downloads\MANTIS`, and **no WinFsp is required**.

It runs on **Solana Devnet by default** (free test SOL, no real money).

## Architecture

```mermaid
flowchart LR
    subgraph PC["Your PC (RAM-Only · Zero Disk Trace)"]
        A["Metadata Scrubber<br/>(EXIF/GPS/Office/PDF)"] --> B["File-Size Padding<br/>(64 KiB – 256 MiB)"]
        B --> C["AES-256-GCM<br/>+ Falcon-512 Manifest Sig"]
    end

    C --> D["Bundled Tor 16.0.4<br/>(3-Hop socks5h · Fail-Closed)"]
    D --> E["One-Time Burner Wallet<br/>(RAM-Only Keypair)"]
    E -->|"< 4 KB & HD Stealth Manifest"| F["Solana Blockchain<br/>(SPL Memo v2)"]
    E -->|"≥ 4 KB Encrypted Blob"| G["Arweave / Irys<br/>(Permanent Storage)"]
```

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
| **Drive letter (optional)** | Advanced users can mount the drive as `M:\` through WinFsp + `mfusepy` with the CLI: `python mantis/mantis_cli.py mount`. Not needed for the desktop app. |
| **Resilience** | MANTIS-TUN multi-RPC failover, Devnet/Mainnet switch with an explicit confirmation for Mainnet, zero-trace lock and wipe. |
| **Native app** | Tauri v2 native Windows desktop app (`src-tauri/`), shipped as `.exe` and `.msi` installers. |

## Privacy Shield (v0.3.0)

Open the shield icon next to the network switch. Everything runs locally; there is no MANTIS server.

| Feature | What it does |
|---|---|
| **Anonymous Mode (bundled Tor)** | One click starts the bundled official **Tor Expert Bundle** (Windows release builds, no separate install). Solana RPC, Arweave/Irys and price lookups go through `socks5h://`, so DNS is resolved inside Tor. Fail-closed: if Tor is not at 100%, requests are blocked instead of leaking. Uses an already running Tor / Tor Browser (9050/9150) if present. |
| **One-Time Upload Wallets** | Each upload uses a fresh RAM-only keypair that is zeroed right after use. Devnet funds it automatically. On Mainnet, a Solana Pay QR modal shows one address and one amount; that single deposit covers the upload and the manifest commit. |
| **HD Stealth Manifest Chain** | With one-time wallets on, each manifest update is committed from a new address derived from your 12-word seed. Restoring from the 12 words walks the chain and recovers everything, with no server. |
| **File-Size Padding** | Pads files to 64 KiB–256 MiB buckets so on-chain size reveals little. v0.2.0 files still open. |
| **Strip File Metadata** | On by default. Losslessly removes EXIF, GPS, XMP and comments from JPEG/PNG/WebP and blanks PDF author/creator/date fields in RAM before encryption. |
| **Zero-Disk RAM Viewer** | The **View** button decrypts images, text, PDF, audio and video in memory only. Nothing is written to `Downloads` or temp folders. |
| **Auto-Wipe on Exit** | Clears in-memory keys, pending one-time keys, the local tx cache and the Tor temp folder when the app closes. |
| **Duress Vault** | Set a second decoy password. `vault.enc.json` always holds two identical-size encrypted slots, so the file cannot reveal whether a decoy exists. The decoy password opens a separate, fully working drive. |

**Security hardening in v0.3.0:** the `drive_master_key` and the Falcon-512 key are derived from your 12-word seed (full recovery on any PC; the Falcon key is stored encrypted inside `vault.enc.json`), the local API requires a random 256-bit `X-Mantis-Token` plus strict `Host`/`Origin` checks, and Devnet has a one-click **Get Free SOL** button.

**Honest limits:** funding a Mainnet one-time wallet from a KYC exchange or your main wallet creates a public on-chain link; metadata inside compressed PDF streams is not rewritten; a compromised PC (malware, keylogger) defeats any local encryption. See [SECURITY.md](SECURITY.md).

## Platform support

**Windows 10/11 x64 is the supported platform right now.** The Python core runs on Linux and macOS for development and tests, but there are no packaged macOS or Linux builds yet. They are planned via CI.

## Build from source

Prefer to build it yourself? Every line is in this repo.

**Requirements:** Windows and [Python 3.11+](https://www.python.org/). [WinFsp](https://winfsp.dev/) is only needed for the optional CLI drive-letter mount.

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

**Native Tauri build (optional):** also needs Rust (`cargo`, from [rustup.rs](https://rustup.rs/)) and **Visual Studio C++ Build Tools** ("Desktop development with C++"). Run:

```bat
build-tauri-windows.bat
```

**Falcon helper:** `mantis/bin/mantis-pq.exe` is built from `pq-helper/`:

```bat
cd pq-helper
cargo build --release
copy /Y target\release\mantis-pq.exe ..\mantis\bin\mantis-pq.exe
```

### CI

[`.github/workflows/build-tauri-windows.yml`](.github/workflows/build-tauri-windows.yml) runs on GitHub Actions. It runs the tests, builds `pq-helper` from source, builds the backend, and downloads and SHA-256-verifies the official Tor Expert Bundle into `src-tauri/resources/tor/`, and produces the Tauri NSIS/MSI installers with SHA-256 checksums. Version tags (`v*`) attach the installers to a GitHub Release automatically.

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
