# MANTIS Legal Notice (Privacy Policy, Terms of Service & Export Control)

*Last updated: December 22, 2026*  
*Applies to MANTIS v0.4.7: the desktop application (Windows, macOS, Linux), CLI, source repository (`hzpwe/mantis`), and website (`mantis-drive.vercel.app`).*

---

## 1. Privacy Policy

**Zero Telemetry. Zero Accounts. Local-Only Execution.**

- **No data collection:** MANTIS does not collect, store, sell, or transmit analytics, crash reports, usage telemetry, IP logs, email addresses, or personal identifiers. There are no user accounts and no MANTIS backend servers.
- **Local cryptography:** All file encryption (AES-256-GCM), post-quantum signing (Falcon-512), metadata scrubbing, Shamir 3-of-5 QR generation, and QR photo decoding happen 100% locally on your own device.
- **Decentralized networks you choose to use:** When you upload or sync files, your computer connects directly to public or user-configured **Solana RPC nodes** and **Arweave / Irys gateways** (or through **Tor** when you enable Anonymous Mode). Those third-party network operators may see standard network metadata (such as your IP address if Tor is off, and public on-chain transaction timestamps/sizes). Your file contents and filenames remain encrypted end-to-end before leaving your device.
- **Website:** The static informational website (`mantis-drive.vercel.app`) does not use tracking cookies, advertising pixels, or third-party analytics. Hosting infrastructure (Vercel) may process standard transient HTTP connection logs to serve web pages.

---

## 2. Terms of Service

- **Open-Source License:** MANTIS is released under the **MIT License**. You are free to inspect, run, modify, and redistribute the software in accordance with the `LICENSE` file in the repository.
- **Provided "As Is" (Experimental Software):** MANTIS is experimental open-source software and has **not yet undergone an independent third-party security audit**. It is provided **"AS IS"**, without warranty of any kind, express or implied, including warranties of merchantability, fitness for a particular purpose, or non-infringement.
- **No Recovery by Developers:** Because MANTIS is non-custodial and has no central servers, the developers **cannot** reset your password, recover your 12-word seed phrase, reconstruct lost Shamir QR shards, reverse blockchain transactions, or refund SOL spent on network fees. **You are solely responsible** for backing up your 12-word recovery phrase, safeguarding your 3-of-5 QR shards, and managing any SOL funds in your wallet.
- **Limitation of Liability:** In no event shall the authors or copyright holders be liable for any claim, damages, data loss, or financial loss arising from or in connection with the use of MANTIS.
- **Lawful Use:** You agree to use MANTIS only in compliance with all applicable laws and regulations in your jurisdiction.

---

## 3. Export Control & Cryptography Notice (ECCN 5D002)

MANTIS is publicly available, open-source software that implements strong cryptographic algorithms (including **AES-256-GCM**, **Ed25519**, **X25519**, and post-quantum **Falcon-512**).

- Under U.S. Export Administration Regulations (EAR), cryptographic software may fall under **ECCN 5D002**; publicly available open-source encryption source code and corresponding object code are generally eligible for the **TSU (Technology and Software — Unrestricted)** exception under 15 CFR § 742.15(b) / § 740.13(e), subject to applicable export control rules.
- Laws governing the import, export, possession, and use of strong encryption software vary by country. **You are solely responsible** for checking and complying with the encryption and export-control laws of your country before downloading, using, or redistributing MANTIS.
