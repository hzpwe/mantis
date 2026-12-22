# Security Policy — MANTIS v0.4.1

> **Status: Experimental / Open-Source Beta.** Internally audited and tested (110+ automated tests). **Not yet audited by a third-party security firm.** Do not store anything whose loss or exposure would be catastrophic.

## Reporting a vulnerability

Please report privately via GitHub Private Vulnerability Reporting:
https://github.com/hzpwe/mantis/security/advisories/new

Do not open public issues for security bugs. Never send seed phrases, passwords or private keys in a report.

## Threat model

| Protects against | How |
|---|---|
| Arweave/Irys/Solana observers reading your files | AES-256-GCM per file, keys derived from the 12-word seed; only ciphertext leaves the PC |
| Network observers / RPC providers learning your IP | Anonymous Mode routes all traffic through Tor (`socks5h`, remote DNS). **Fail-closed**: requests are blocked until Tor reports 100% |
| Linking uploads to your main wallet | RAM-only one-time upload wallets, zeroed after use |
| Linking manifest updates over time | Stealth chain: each epoch uses a new address derived with HMAC-SHA256 from the seed (gap limit 3 on restore) |
| Size fingerprinting | Padding to fixed buckets (64 KiB–256 MiB) |
| Leaking EXIF/GPS/author metadata | Lossless in-RAM scrubber (JPEG/PNG/WebP, Office DOCX/XLSX/PPTX, PDF info fields) before encryption |
| Plaintext left on disk after viewing | Zero-Disk RAM Viewer (`no-store`, HTML/SVG/JS served as text/plain) |
| Coercion to reveal the password | Duress Vault: `vault.enc.json` always has 2 equal-size slots (4096-byte padded plaintext each, random order, noise slot when unused). The decoy password opens a working decoy drive; the duress flag lives only in RAM and the decoy session reports no duress configured |
| Other local websites/processes calling the local API | Random 256-bit `X-Mantis-Token`, strict `Host`/`Origin` checks, 127.0.0.1 only |
| Post-quantum forgery of manifests | Falcon-512 signatures (key derived from seed, stored encrypted) |

## Does NOT protect against

- Malware, keyloggers or a compromised OS on your PC.
- Funding a Mainnet one-time wallet from a KYC exchange or your main wallet — that link is public on-chain.
- Global adversaries performing traffic correlation against Tor.
- Metadata inside compressed PDF streams or formats other than those listed.
- Forensic analysis proving that MANTIS is installed.
- Loss of the 12-word seed — nobody, including the authors, can recover your files.

## Notes

- Recovery seed/shards are never logged or written by the app.
- No official token exists. Anyone selling a "MANTIS token" is a scam.
