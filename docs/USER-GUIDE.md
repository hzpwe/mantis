# MANTIS User Guide

Welcome to **MANTIS** — your private, encrypted drive backed by Solana and Arweave. Everything is encrypted on your own computer before it ever leaves your device.

---

## What's new in v0.4.7

- **MANTIS for Mac:** a real app in a `.dmg`, for Apple silicon (M1 and newer) and for Intel Macs.
- **More ways to run it on Linux:** `.deb` and `.AppImage` next to the portable `.tar.gz`.
- **Zcash and StealthKEM after `pipx` on macOS:** the native helper is now included there too.
- **Safer closing:** if the app window crashes or is force-closed on macOS or Linux, the hidden part locks the vault and exits as well.
- **Built-in Tor on Linux** now starts in the installed app.

### Earlier in v0.4.6

- **Donation address at the bottom:** the optional Solana donation address now sits in a separate line under the status bar, with **Copy** and a GitHub icon that opens https://github.com/hzpwe.

### Earlier in v0.4.5

- **Zcash works after `pipx` / `pip` install:** the native `mantis-pq` helper needed for Zcash × StealthKEM is now bundled with the `pipx` and `pip` installs on **Linux x86_64** and **Windows x86_64**. On macOS, build the helper with `cd pq-helper && cargo build --release`.
- **ROTATE survives a restart:** after pressing **ROTATE**, MANTIS remembers the current key generation across restarts, and when opening a file it also tries earlier generations, so files sent before and after ROTATE both open. Only the generation number is stored, never keys.
- **Comparison removed:** the comparison section was removed from the README, user guide, app and website.
- Includes the **v0.4.4** per-network Custom RPC split.

### Earlier in v0.4.4

- **Per-network Custom RPC (Devnet & Mainnet):** Custom RPC endpoints are now stored separately for Devnet (`custom_rpc_devnet`) and Mainnet (`custom_rpc_mainnet`), with automatic migration from legacy settings so a Devnet RPC can never intercept Mainnet balance or upload requests.
- **Cross-network RPC guard:** Saving a Devnet URL while on Mainnet (or vice versa) is blocked immediately with a clear error message.
- **Dynamic Settings placeholder:** The Custom RPC input placeholder and status indicator automatically adapt to the active network.

### Earlier in v0.4.3

- **Two-machine Zcash × StealthKEM transfer:** Every minted 1,584-byte ghost address now has a **COPY** button (`skem1_...`), and the **Create & Seal Envelope** panel includes a **Recipient Ghost Address** field so Machine B can seal a `.skem` envelope directly to Machine A's ghost address. Your Root Viewing Key is derived deterministically from your vault key, so envelopes still unseal after restarting MANTIS.
- **Single Windows system tray icon:** Fixed the duplicate tray icon when running the native Tauri desktop app.
- **Windows SmartScreen & Smart App Control guide:** Added clear verification and troubleshooting steps below for unsigned open-source builds.

### Windows SmartScreen & Smart App Control

Because MANTIS is an open-source release compiled by GitHub Actions without a paid EV code-signing certificate (and bundles the official Tor Expert Bundle), Windows may warn on first launch:

- **Windows SmartScreen:** Verify the SHA-256 hash against `SHA256SUMS.txt`, then click **More info → Run anyway**.
- **Windows 11 Smart App Control:** Smart App Control blocks all unsigned open-source apps without an exception button. Either run MANTIS from source (`pip install git+https://github.com/hzpwe/mantis.git && mantis`), or turn off Smart App Control under **Windows Security → App & browser control → Smart App Control settings** (regular Windows Defender continues protecting your PC).

### Earlier in v0.4.1

- **First-launch Welcome & OPSEC Briefing:** never fund a Mainnet wallet from a KYC exchange or your personal wallet; a short Devnet vs. Mainnet guide explains the difference.
- **Devnet vs. Mainnet:** Devnet is a free test network (free test SOL, nothing has real value). Mainnet is the real network: real SOL fees, permanent public transactions, and Arweave storage that costs real money.
- **Unlimited vault:** store as many files as you want. Hybrid mode: up to **1 GB per file** (chunked streaming). On-chain inline and `.skem` envelopes: up to **25 MB per file**.
- **Zcash × StealthKEM:** official Zcash logo, a 3-step guide, real file picker, `.skem` seal / download / unseal, and Zashi / Zingo link copy.
- **Header icons:** Tor (onion), Zcash and Shield with hover glow.
- **8 themes**, including the new **Zcash Gold**.
- **Installers for Windows, macOS and Linux:** `.exe` / `.msi`, `.dmg`, `.AppImage` / `.deb`. The app is not signed by Apple, so the first time macOS blocks it: open **System Settings → Privacy & Security** and press **Open Anyway**. On Linux, run `chmod +x` on the AppImage first.

---

## 1. Windows SmartScreen Warning ("Windows protected your PC")

When you run `MANTIS_0.4.7_x64-setup.exe` for the first time, Windows may show a blue popup saying **"Windows protected your PC"**.

**Why this happens:** MANTIS is free, open-source software and is not yet signed with a paid Microsoft EV code-signing certificate. Windows shows this warning by default for every new unsigned installer until it builds reputation.

**How to install safely:**
1. First, verify the installer's SHA-256 checksum using the steps in Section 2 below so you know the file has not been tampered with.
2. Double-click `MANTIS_0.4.7_x64-setup.exe`.
3. On the blue **"Windows protected your PC"** window, click **"More info"** (the underlined link under the warning text).
4. A new button appears at the bottom — click **"Run anyway"** to launch the MANTIS installer.

---

## 2. How to Verify Your Download (SHA-256 Checksum)

Every official release on GitHub includes a `SHA256SUMS.txt` file containing the exact cryptographic fingerprint of each installer. Checking this takes 10 seconds and proves your download is authentic.

Download `SHA256SUMS.txt` from the [GitHub Release page](https://github.com/hzpwe/mantis/releases), then run the command for your system:

**Windows (PowerShell):**
```powershell
Get-FileHash "$env:USERPROFILE\Downloads\MANTIS_0.4.7_x64-setup.exe" -Algorithm SHA256
```

**macOS (Terminal):**
```bash
shasum -a 256 ~/Downloads/MANTIS_0.4.7_x64-setup.exe
```

**Linux (Terminal):**
```bash
sha256sum ~/Downloads/MANTIS_0.4.7_x64-setup.exe
```

Compare the 64-character hex string printed by your computer with the matching line in `SHA256SUMS.txt`. They must match character for character (uppercase and lowercase letters are equivalent). If they do not match, delete the file and download it again from the official release.

---

## 3. "I Forgot My Master Password, But I Have 3 Shamir QR Codes"

Your **master password** only locks your local vault file on this PC. Your actual drive keys are protected by your **12-word recovery phrase** and your **3-of-5 Shamir QR backup**. As long as you have **any 3 of your 5 printed QR codes**, you can get back into your drive and set a new password:

1. Open **MANTIS**. On the unlock screen, click the **`3-OF-5 SHARDS`** tab at the top of the vault card.
2. Load **3 different QR shards** using either method:
   - **Upload photos / screenshots:** click the **Scan QR Images** button (or drag and drop photos of your 3 printed QR cards into the box). MANTIS decodes them 100% offline.
   - **Type / paste text:** paste the `MANTIS-SHARD-V1 ...` text lines printed below each QR code, one per line.
3. Enter a **new master password** (at least 6 characters) and confirm it.
4. Click **Recover Vault**. MANTIS mathematically reconstructs your wallet and encryption key from the 3 shards, saves a fresh local vault encrypted with your new password, and unlocks your drive.
5. Wait a few seconds while MANTIS automatically **re-syncs your encrypted file index** from Solana and Arweave. All your files will reappear in your Files table.

> **Tip:** You only need 3 of the 5 QR cards to recover. If 1 or 2 cards are lost, burned, or torn across a corner, the remaining 3 cards still restore your entire drive.

---

## 4. StealthKEM × Zcash Payment Envelopes (v0.4)

After you unlock the vault, click **ZCASH · STEALTH** on the top bar. MANTIS loads a viewing key in RAM (never shown in full, never logged) and can mint unlimited unlinkable 1,584-byte StealthKEM addresses from that one key. Follow the three steps: attach an optional file, paste an optional Zcash `u1` or `t1` address, then seal and download a `.skem` envelope. The QR code is generated locally from the `zcash:` URI. **Run Trial Scan** asks the native Rust `pq-helper` to try every inbox packet and reports real scan latency. **OPEN IN ZASHI / ZINGO** copies the ZIP-321 payment link so you can scan the QR with Zashi or paste it into Zingo. Use **UNSEAL .SKEM ENVELOPE** to decrypt a received `.skem` file and save the original attachment. Click **SHIELD v0.4** to review the anonymity pack and its privacy settings.

## 5. Devnet vs Mainnet & Why Uploads Cost ~0.001 SOL

**DEVNET (Free Sandbox)** uses free test SOL from the faucet — ideal for trying MANTIS at zero cost. Solana devnet data is temporary and can be wiped on network resets. Click **"Get Free SOL"** inside MANTIS to test uploading, sharing, and restoring files without spending real money.

**MAINNET (Permanent Storage)** is real permanent encrypted storage on Solana + Arweave using real SOL. Never fund a Mainnet wallet from a KYC exchange or a personal wallet linked to your identity. Uploading a file costs a tiny network fee (typically around **0.001 SOL**) paid directly to Solana and Arweave — MANTIS itself takes zero fees.

Drive M:\ vault capacity is **unlimited**: you can store as many files as you want. In Hybrid mode each individual file can be up to **1 GB**, encrypted in 256 KiB chunks so large files do not need extra full copies in RAM. Pure on-chain mode and `.skem` envelopes stay capped at **25 MB per file**.

Start on Devnet until you feel comfortable, then switch the top toggle to Mainnet whenever you are ready to store real files.

## Support

MANTIS is free and open source. Optional donations on Solana:

`9uqzbRJkoWKb3TQBnxBhYuUwbg8EZSpSoWVRwyH8WsAM`
