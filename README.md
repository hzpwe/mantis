<p align="center"><img src="assets/mantis-mascot.png" width="120" alt="MANTIS"></p>

<h1 align="center">MANTIS-DISK</h1>
<p align="center"><b>Encrypted virtual drive backed by Solana transactions. No servers. No cloud. Access only with your key.</b></p>

<p align="center"><img src="docs/disk-panel.png" width="49%"> <img src="docs/timetravel-panel.png" width="49%"></p>

## What it is
Files are compressed, encrypted with AES-256-GCM on your machine, cut into ~690-byte sectors and written as SPL Memo transactions on Solana. The drive mounts as a normal folder (FUSE). Wipe your computer, enter your master key anywhere, and the drive comes back from the chain.

## Quick start (free Solana Devnet)
```bash
python3 -m venv venv && . venv/bin/activate && pip install -r requirements.txt
(cd pq-helper && cargo build --release) && mkdir -p mantis/bin && cp pq-helper/target/release/mantis-pq mantis/bin/
python mantis/mantis_cli.py info    # creates a throwaway devnet keypair; fund it at faucet.solana.com
```
Then `python mantis/mantis_cli.py put file.txt`, `ls`, `get`, `rm` or `mount` (needs `/dev/fuse`, Linux/WSL).

## Network notice (honest)
- **Default: Solana Devnet** — free test tokens, nothing real at stake.
- **Mainnet is one flag:** `--network mainnet` or `MANTIS_NETWORK=mainnet`. No code changes. Real SOL is spent — use with care.

## Features
- **MANTIS-TUN** — multi-RPC failover with live latency probing. Swappable RPCs: Helius, Triton, QuickNode, public, or self-hosted (`MANTIS_RPC_URLS=url1,url2`).
- **Price before upload** — exact sectors, transactions and SOL/USD (live CoinGecko price). Warning above **5 MB**, hard safety cap at **25 MB**.
- **Time-Travel** — open any past on-chain snapshot (slot) read-only.
- **Post-quantum** — every manifest signed with **Falcon-512**, encoded via [hzpwe/solana-pq-wire](https://github.com/hzpwe/solana-pq-wire); tampering is rejected.
- **Zero-trace wipe** — key and cache overwritten with zeros in RAM, drive unmounted.
- **Cheap / Fast mode** — 5,000 or 35,000 lamports per transaction.

## Limits & cost (measured on devnet)
| File | Transactions | Cheap mode | Fast mode |
|---|---|---|---|
| 1 KB | 3 | 0.000015 SOL | 0.000105 SOL |
| 1 MB | ~1,520 | ~0.0076 SOL | ~0.053 SOL |
| 25 MB (cap) | ~38,000 | ~0.19 SOL | ~1.33 SOL |

Built for keys, documents, code and other critical files from 0 KB to 25 MB — not movies.

## Tests
`PYTHONPATH=mantis python tests/verify_e2e.py` (and `verify_step3/4/4b.py`) run live checks against Solana devnet.

---
Pure open-source infrastructure. **No official token.** MIT license.
