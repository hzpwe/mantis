<p align="center"><img src="docs/banner.png" width="100%" alt="MANTIS — Post-Quantum Encrypted Virtual Drive on Solana"></p>

<p align="center">
  <a href="https://github.com/hzpwe/mantis/releases/tag/v0.4.7"><img src="https://img.shields.io/badge/STATUS-EARLY_PUBLIC_BETA-D4A843?style=for-the-badge&labelColor=1B1F1B" alt="Status: Early Public Beta"></a>
  <a href="https://github.com/hzpwe/mantis/releases/tag/v0.4.7"><img src="https://img.shields.io/badge/RELEASE-v0.4.7-4A5D3F?style=for-the-badge&labelColor=1B1F1B" alt="Release v0.4.7"></a>
  <a href="https://github.com/hzpwe/mantis/actions"><img src="https://img.shields.io/badge/TESTS-152_PASSING-4A5D3F?style=for-the-badge&labelColor=1B1F1B" alt="152 Passing Tests"></a>
  <a href="https://github.com/hzpwe/mantis/issues"><img src="https://img.shields.io/badge/BUGS_%26_FEEDBACK-GITHUB_ISSUES-30363D?style=for-the-badge&labelColor=1B1F1B" alt="Report Bugs on GitHub Issues"></a>
  <a href="https://x.com/hzpwe_"><img src="https://img.shields.io/badge/X-@HZPWE__-30363D?style=for-the-badge&labelColor=1B1F1B" alt="X @hzpwe_"></a>
</p>

<p align="center"><b>An encrypted personal drive backed by Solana and Arweave. No servers. No accounts. Only your key opens it.</b></p>

<p align="center"><a href="https://mantis-drive.vercel.app"><b>Website: mantis-drive.vercel.app</b></a></p>

<p align="center"><b>Status: Early Public Beta (v0.4.7 — Working Preview)</b> — first public stage under active development. Core features work today (152 automated tests: 146 Python + 6 Rust), but expect rough edges and do not rely on it as your only backup for irreplaceable files yet. Not yet audited by a third-party security firm.</p>

<p align="center"><b>Found a bug, glitch, or have an idea?</b> Open a <a href="https://github.com/hzpwe/mantis/issues"><b>GitHub Issue</b></a> or message <a href="https://x.com/hzpwe_"><b>@hzpwe_ on X</b></a>.</p>

---

## Install & Run

### Option 1 — Run Directly from GitHub Source (Recommended · No `.exe` · 100% Auditable)

You do **not** need to trust or download an unsigned `.exe`. Run MANTIS straight from this repository on **Windows, macOS, or Linux** (requires Python 3.10+). The `pipx` and `pip` installs ship the native Zcash / StealthKEM helper for **Linux x86_64**, **Windows x86_64** and **macOS** (Apple silicon and Intel). On other CPUs, clone the repo and build the helper with `cd pq-helper && cargo build --release` to use Zcash / StealthKEM:

**One-liner with `pipx` (clean isolated install):**

```bash
pipx install git+https://github.com/hzpwe/mantis.git && mantis
```

**Or with `pip`:**

```bash
pip install git+https://github.com/hzpwe/mantis.git && mantis
```

**Or clone and launch with 1 click:**

```bash
git clone https://github.com/hzpwe/mantis.git
cd mantis
```

- **Windows:** double-click `run-windows.bat` (or run `run-windows.bat` in Terminal)
- **macOS / Linux:** run `./run.sh`

MANTIS starts locally on `127.0.0.1` (protected by a random 256-bit session token) and opens in your browser. Run `mantis --help` for options (`--port`, `--no-browser`, `--network`, `--data-dir`).

---

### Option 2 — Build Your Own Native Windows App from Source

Every line is in this repo. Requires Windows and [Python 3.12+](https://www.python.org/):

```bat
git clone https://github.com/hzpwe/mantis.git
cd mantis
build-windows.bat
```

For the native **Tauri v2** desktop app (requires Rust via [rustup.rs](https://rustup.rs/) + Visual Studio C++ Build Tools):

```bat
build-tauri-windows.bat
```

---

### Option 3 — Prebuilt Release Installers

**[⬇ Latest release](https://github.com/hzpwe/mantis/releases/latest)**

| File | What it is |
|---|---|
| `MANTIS_0.4.7_x64-setup.exe` | Windows NSIS installer (with bundled Tor Expert Bundle) |
| `MANTIS_0.4.7_x64_en-US.msi` | Windows MSI package (for managed installs) |
| `MANTIS_0.4.7_aarch64.dmg` | macOS app for Apple silicon (M1 and newer, macOS 11+, with bundled Tor) |
| `MANTIS_0.4.7_x64.dmg` | macOS app for Intel Macs (macOS 11+, with bundled Tor) |
| `MANTIS_0.4.7_amd64.deb` | Linux x64 package for Debian / Ubuntu (with bundled Tor) |
| `MANTIS_0.4.7_amd64.AppImage` | Linux x64 single file: `chmod +x`, then run (with bundled Tor) |
| `MANTIS_0.4.7_linux_x64.tar.gz` | Linux x64 portable bundle (MANTIS binary + `mantis-pq` + verified Tor Expert Bundle 16.0.4); extract and run `./launch-mantis.sh` |
| `SHA256SUMS.txt` | SHA-256 checksums |

Verify before running:

```bat
certutil -hashfile MANTIS_0.4.7_x64-setup.exe SHA256
```

### Windows SmartScreen & Smart App Control

Prebuilt installers are compiled directly by GitHub Actions from this open-source repository and are **not signed with a paid EV code-signing certificate**. In addition, MANTIS bundles the official Tor Expert Bundle (`tor.exe`). As a result:

- **Windows SmartScreen** may show *"Windows protected your PC"* on first launch. Click **More info → Run anyway** after verifying the file hash against `SHA256SUMS.txt`.
- **Antivirus false positives:** Because the Python backend is bundled as an unsigned PyInstaller binary alongside `tor.exe`, some antivirus tools may flag it. Add the MANTIS install folder to your antivirus exclusions after checking `SHA256SUMS.txt`, or run MANTIS from source (**Option 1** above).
- **Windows 11 Smart App Control:** If Windows 11 reports *"Smart App Control blocked an app that may be unsafe"*, Smart App Control blocks all unsigned open-source binaries with no per-app allowlist. You can either run MANTIS from source (**Option 1** above) or disable Smart App Control in **Windows Security → App & browser control → Smart App Control settings** (note: Microsoft only allows re-enabling Smart App Control by reinstalling Windows; regular Windows Defender stays active).

---

## What it is

MANTIS encrypts your files on your own PC, then stores them on Solana (small files, directly on-chain) or on Arweave via Irys (larger files). Every change to your file list is signed with a **Falcon-512 post-quantum signature**. Downloaded files are decrypted into `Downloads\MANTIS`, and **no WinFsp is required**.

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

<p align="center"><img src="docs/mantis-v043-tour.gif" width="100%" alt="MANTIS v0.4.3 product tour: encrypted Solana vault, Zcash × StealthKEM seal &amp; send, ghost address, ZCASH · SKEM inbox with 1-click UNSEAL, Anonymity Pack"></p>
<p align="center"><sub><b>MANTIS v0.4.3 tour</b> · Encrypted vault · Zcash × StealthKEM seal &amp; send via Solana · <code>skem1_</code> ghost address · <code>ZCASH · SKEM</code> inbox + 1-click UNSEAL · Anonymity Pack · OPEN .SKEM</sub></p>

## Features

| Area | What you get |
|---|---|
| **UI & Onboarding** | Clean 6-tab Studio Deck interface (`FILES`, `TIME MACHINE`, `SHARE`, `3-OF-5 QR`, `SECURITY`, `SETTINGS`) with 8 hardware themes (**Olive** default, Mono, Bone, Titan, Sand, Oxblood, ASCII, Zcash Gold), a first-run Welcome & OPSEC briefing, and a 7-step interactive Spotlight Tour. Outfit and JetBrains Mono fonts ship locally — zero external UI requests. |
| **Fast Sync** | Inline SPL-Memo decoding + JSON-RPC batching + primary-first two-phase sync loads your encrypted file list in ~1–2 seconds after unlock or `DEVNET ↔ MAINNET` switch. |
| **Encryption** | AES-256-GCM on every file *before* it leaves your PC. Vault key is protected with `scrypt` + AES-256-GCM and backed by a BIP-39 12-word seed. |
| **Storage** | Drive M:\ vault capacity is unlimited — store as many files as you want. Hybrid mode accepts up to **1 GB per file** with chunked streaming; pure on-chain mode and `.skem` envelopes stay capped at 25 MB per file. Live SOL/USD cost preview before each upload. |
| **Post-quantum integrity** | The SHA-256 file manifest is signed with **Falcon-512** by the Rust `pq-helper` (`fn-dsa` crate, [hzpwe/solana-pq-wire](https://github.com/hzpwe/solana-pq-wire)). |
| **Recovery** | 3-of-5 Shamir QR Recovery Kit: any 3 of 5 shards restore your vault. **Scan QR Image** reads a shard from a photo fully offline (bundled `jsQR`, no webcam, no internet). A dry-run verifier checks shards without touching your vault. |
| **Sharing** | Encrypted wallet-to-wallet file sharing (Ed25519 → X25519 key agreement). Only the recipient's key can open a share. |
| **History** | Time Machine: every write creates an on-chain snapshot you can browse and download from. |
| **Drive letter (optional)** | Advanced users can mount the drive as `M:\` through WinFsp + `mfusepy` with the CLI: `python mantis/mantis_cli.py mount`. |
| **Resilience** | MANTIS-TUN multi-RPC failover with parallel node probing, direct `[ DEVNET | MAINNET ]` switcher with Mainnet confirmation guard, zero-trace lock and wipe. |

## StealthKEM × Zcash

**StealthKEM** is a Diversified ML-KEM-1024 viewing-key scheme. It follows the public research note [`000012-pq-zcash`](https://github.com/anthropics/crypto-notes/tree/main/notes/000012-pq-zcash) from Anthropic's crypto-notes; MANTIS is an independent project and is not affiliated with Anthropic or Zcash. One 32-byte viewing key mints unlimited unlinkable **1,584-byte** addresses. A sender can attach a real file (up to 25 MB), optionally add a Zcash **ZIP-321** payment URI (`zcash:<u1 or t1 address>?amount=...`), and seal both inside a post-quantum `.skem` envelope. The recipient unseals the `.skem` file locally, verifies the ML-KEM-1024 decapsulation and AES-256-GCM tag, and saves the original attachment.

Open **ZCASH · STEALTH** on the deck for the centered Zcash × StealthKEM panel, or **SHIELD v0.4** / **Privacy Shield → Configure** for the Privacy Shield settings. The `pipx` / `pip` install includes the native helper for Linux x86_64, Windows x86_64 and macOS; on other systems build it with `cd pq-helper && cargo build --release`. Viewing keys stay in RAM and are never written to logs.

The panel has three tabs: `SEND FILE` (attach a file, optional collapsed ZEC ZIP-321 QR toggle), `OPEN .SKEM` (unseal) and `MY ADDRESS` (your `skem1_...` address with copy). All technical controls sit under `⚙ ADVANCED`. One click on `SEAL & SAVE .SKEM FILE` saves the envelope straight to `Downloads` and offers `COPY FILE (CTRL+V IN TELEGRAM)`, `OPEN IN FOLDER` and **`SEND VIA SOLANA`**. Sent envelopes travel over the encrypted Share pipeline (SPL Memo) and land in the recipient's `SHARED / INCOMING` tab with a gold **`ZCASH · SKEM`** badge and a 1-click **`UNSEAL`**. Offline `.skem` files work without any network.

## Security Tab & Privacy Shield (since v0.3.0)

Open the **SECURITY** tab (or click the **TOR** pill / **Privacy Shield → Configure**). Everything runs locally; there is no MANTIS server.

| Feature | What it does |
|---|---|
| **Anonymous Mode (Tor)** | One click starts the official **Tor Expert Bundle 16.0.4** that ships inside every release app (Windows, macOS, Linux), or connects to a local Tor / Tor Browser (`9050`/`9150`). All Solana RPC, Arweave/Irys and price lookups go through `socks5h://` (remote DNS). Fail-closed: if Tor is not at 100%, requests are blocked instead of leaking. |
| **One-Time Upload Wallets** | Each upload uses a fresh RAM-only keypair that is zeroed right after use. Devnet funds it automatically. On Mainnet, a Solana Pay QR modal shows one address and one amount; that single deposit covers the upload and the manifest commit. |
| **HD Stealth Manifest Chain** | With one-time wallets on, each manifest update is committed from a new address derived from your 12-word seed. Restoring from the 12 words walks the chain and recovers everything, with no server. |
| **File-Size Padding** | Pads files to 64 KiB–256 MiB buckets so on-chain size reveals little. v0.2.0 files still open. |
| **Strip File Metadata** | On by default. Losslessly removes EXIF, GPS, XMP and comments from JPEG/PNG/WebP, strips Office (`DOCX/XLSX/PPTX`) metadata, and blanks PDF author/creator/date fields in RAM before encryption. |
| **Zero-Disk RAM Viewer** | The **eye** icon decrypts images, text, PDF, audio and video in memory only. Nothing is written to `Downloads` or temp folders. |
| **Auto-Wipe on Exit** | Clears in-memory keys, pending one-time keys, the RAM tx cache and the Tor temp folder when the app closes. |
| **Duress Vault** | Set a second decoy password. `vault.enc.json` always holds two identical-size encrypted slots, so the file cannot reveal whether a decoy exists. The decoy password opens a separate, fully working drive. |

**Security hardening (since v0.3.0):** the `drive_master_key` and the Falcon-512 key are derived from your 12-word seed (full recovery on any PC; the Falcon key is stored encrypted inside `vault.enc.json`), the local API requires a random 256-bit `X-Mantis-Token` plus strict `Host`/`Origin` checks, and Devnet has a one-click **Get Free SOL** button.

**Honest limits:** funding a Mainnet one-time wallet from a KYC exchange or your main wallet creates a public on-chain link; metadata inside compressed PDF streams is not rewritten; a compromised PC (malware, keylogger) defeats any local encryption. See [SECURITY.md](SECURITY.md).

## Platform support

- **From source (`pipx` / `pip` / `run-windows.bat` / `./run.sh`):** Windows, macOS, and Linux (Python 3.10+).
- **Prebuilt release downloads (v0.4.7):** Windows 10/11 x64 (`.exe` / `.msi`), macOS 11+ for Apple silicon and Intel (`.dmg`), and Linux x64 (`.deb`, `.AppImage`, portable `.tar.gz`), all built and self-tested by GitHub Actions. The macOS app is not signed by Apple: on first launch open **System Settings → Privacy & Security** and press **Open Anyway**.

## Falcon helper (optional)

`mantis/bin/mantis-pq.exe` is built from `pq-helper/`:

```bat
cd pq-helper
cargo build --release
copy /Y target\release\mantis-pq.exe ..\mantis\bin\mantis-pq.exe
```

### CI

Everything on the release page is built by GitHub Actions from this repo:

- [`build-tauri-windows.yml`](.github/workflows/build-tauri-windows.yml) and [`build-macos-linux.yml`](.github/workflows/build-macos-linux.yml) run the full pytest suite, build `pq-helper` and the backend from source, download and SHA-256-verify the official Tor Expert Bundle, build the installers, install them, open the app and test it. Version tags (`v*`) attach the files and `SHA256SUMS.txt` to the release.
- [`test-release.yml`](.github/workflows/test-release.yml) downloads the published files on Windows, macOS (Apple silicon and Intel) and Linux and uses every feature: upload, download, sharing, Time Machine, StealthKEM, one-time wallets, recovery from 12 words and from 3 of 5 shards, duress password and wipe. It runs against a local Solana runtime and an Arweave stand-in.

## Tests

```bash
pip install -e ".[dev]"
pytest -q
```

Every feature of a built app, on a local Solana runtime:

```bash
pip install solders cryptography pillow
python tests/e2e/full_run.py <path to mantis-backend>
```

## First launch

1. Create a master password (at least 6 characters).
2. Write down your **12-word recovery phrase**. It is shown once.
3. Optional: generate the **3-of-5 QR Recovery Kit** and store the shards in different places.
4. Click **Get Free SOL** (or use [faucet.solana.com](https://faucet.solana.com)) and click **↻** to refresh your Devnet balance.
5. Drop any file into **Ingest Bay** to encrypt and upload.

> **Mainnet:** switching to Mainnet spends real SOL and asks for explicit confirmation. Your encrypted key never leaves your PC (`~/.mantis/vault.enc.json`).

## Security

See [SECURITY.md](SECURITY.md) for the security model and how to report vulnerabilities.

## Support

MANTIS is free and open source. Optional donations on Solana:

`9uqzbRJkoWKb3TQBnxBhYuUwbg8EZSpSoWVRwyH8WsAM`

## License

MIT (see [LICENSE](LICENSE)). Bundled fonts are licensed under SIL OFL 1.1 (`assets/fonts/OFL-FONTS-LICENSE.txt`). `jsQR` is licensed under Apache-2.0 (`assets/jsQR-LICENSE.txt`).
