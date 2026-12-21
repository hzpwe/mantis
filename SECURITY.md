# MANTIS Security Model

This page explains in plain language what protects your files in MANTIS.

## The layers

| Layer | What it does |
|---|---|
| **Solana key (Ed25519)** | Your wallet key. It signs the blockchain transactions that store your data and pays the fees. It is derived from your BIP-39 12-word seed. |
| **AES-256-GCM** | Locks the *contents* of every file on your PC before anything is uploaded. The chain and Arweave only ever see encrypted bytes. |
| **Vault (`scrypt` + AES-256-GCM)** | Your keys are stored in `~/.mantis/vault.enc.json`, encrypted with a key derived from your master password via `scrypt`. The 12-word seed can rebuild everything. |
| **Falcon-512** | A post-quantum signature over the SHA-256 manifest (your file list). It proves the list was not altered or swapped, even against attackers with future quantum computers. It is produced by the Rust `pq-helper` (`fn-dsa` crate). |
| **Shamir 3-of-5 QR shards** | Your recovery secret is split into 5 QR shards. Any 3 restore the vault, and 2 or fewer reveal nothing. Shards are never logged or written to disk unless you save the kit yourself. |
| **X25519 sharing** | Wallet-to-wallet sharing uses an X25519 key agreement, so only the recipient's private key can open a share. |

## What MANTIS does not do

- **No telemetry, no accounts, no MANTIS servers.** The app only talks to the Solana RPC endpoints you use, to Irys/Arweave for hybrid storage, and to a price source for the cost preview.
- **The UI is fully offline.** Fonts and `jsQR` (QR photo scanning) are bundled. The interface makes no external web requests.
- **No token.** MANTIS has no official token.

## Things you must protect

- Your **12-word seed** and your **master password**. Anyone with the seed has full access. Losing both (and your QR shards) means the data is gone. Nobody can recover it for you.
- Your **QR shards**. Keep them in separate places.

## Network

MANTIS defaults to **Solana Devnet** (test network, no real money). Mainnet spends real SOL and needs explicit confirmation. Data written on-chain or to Arweave is **permanent and public in encrypted form**. Keep that in mind when choosing what to upload.

## Status

MANTIS is an independent open-source project and has **not had a third-party security audit**. Use it on Devnet, and only put data on Mainnet that you accept the risk for.

## Reporting a vulnerability

Please report privately via **GitHub Security Advisories**: [hzpwe/mantis → Security → Report a vulnerability](https://github.com/hzpwe/mantis/security/advisories/new).
For non-sensitive bugs, open a [GitHub Issue](https://github.com/hzpwe/mantis/issues). Please do not post exploit details in public issues.
