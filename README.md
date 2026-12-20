<p align="center"><img src="docs/banner.png" width="100%" alt="MANTIS — Post-Quantum Encrypted Virtual Drive on Solana"></p>

<p align="center"><b>Encrypted personal virtual drive backed by Solana transactions. No servers. No cloud. Access only with your key.</b></p>

---

## Interface

<p align="center"><img src="docs/disk-panel.png" width="90%" alt="MANTIS Files & Upload Panel"></p>

<details>
<summary><b>Time Machine — On-Chain Snapshot History</b></summary>
<br>
<p align="center"><img src="docs/timetravel-panel.png" width="90%" alt="MANTIS Time Machine Snapshots"></p>
</details>

---

## Install & Run

### Option 1 (Recommended): Build or run from open source via Git
Every line of code is open — inspect it and build your own binary locally.

```bat
git clone https://github.com/hzpwe/mantis.git
cd mantis
build-windows.bat
```

`build-windows.bat` installs the Windows dependencies (requires Python 3.12 from python.org) and builds your own standalone `dist\MANTIS.exe`.
You can also run directly from source without building an `.exe`:

```bat
pip install -r requirements-windows.txt
python mantis\mantis_desktop.py
```

### Option 2 (No Python required): Pre-built `MANTIS.exe` from GitHub Releases
Download `MANTIS.exe` and `MANTIS.exe.sha256` from **[Releases](https://github.com/hzpwe/mantis/releases)**.
The executable is built **automatically by GitHub Actions** directly from this repository (the build log is public in the Actions tab).

Verify the checksum before running:

```bat
certutil -hashfile MANTIS.exe SHA256
```

The output must match `MANTIS.exe.sha256`. Because the binary is not EV code-signed yet, Windows SmartScreen may show *"Unknown publisher"* — click **More info → Run anyway** after verifying the SHA-256 hash.

### First Launch
1. Create a master password (at least 6 characters).
2. Write down your **12-word recovery phrase** — it is shown **once** and lets you restore your drive on any computer.
3. Copy your wallet address from the status bar, request free test SOL at [faucet.solana.com](https://faucet.solana.com), and click **Refresh**.
4. Downloaded files are automatically decrypted and saved to `Downloads\MANTIS` with a one-click **Open Folder** button.

> **Network:** MANTIS defaults to **Solana Devnet** (free test network, zero real money spent). You can switch to **Mainnet** at any time from the status bar or Settings — switching to Mainnet requires explicit confirmation because real SOL is spent on-chain. Your encrypted key stays strictly on your PC in `~/.mantis/vault.enc.json`.

---

## Key Features
- **Local AES-256-GCM encryption + BIP-39 12-word seed** (`m/44'/501'/0'/0'`) stored locally in `~/.mantis/vault.enc.json` (`scrypt` + `AES-256-GCM`).
- **Post-quantum Falcon-512 manifest signing** (`mantis-pq.exe` bundled inside `MANTIS.exe`) via [hzpwe/solana-pq-wire](https://github.com/hzpwe/solana-pq-wire).
- **Pre-upload price guard** — live SOL/USD cost estimate before sending, warning above 5 MB, hard cap at 25 MB.
- **Time Machine** — scrub through past on-chain snapshots and download earlier or deleted versions of your files.
- **Devnet / Mainnet switcher** — free Devnet by default, explicit confirmation modal for Mainnet, saved across restarts.
- **Interactive Spotlight Guided Tour** — automatic 7-step walkthrough on first unlock, always available from **Help → Restart Guided Tour**.
- **MANTIS-TUN** — automatic multi-RPC failover with local encrypted tx cache and instant unlock.
- **Zero-trace lock & wipe** — clears keys and cached file data from RAM on lock or wipe.

---

Pure open-source Solana infrastructure. Defaults to **Solana Devnet**. **No official token.** MIT License.
