<p align="center"><img src="assets/mantis-mascot.png" width="120" alt="MANTIS"></p>

<h1 align="center">MANTIS</h1>
<p align="center"><b>Личный зашифрованный диск на базе транзакций Solana. Без серверов. Без облака. Доступ только по твоему ключу.</b></p>
<p align="center"><i>Encrypted local virtual drive backed by Solana transactions. No servers. No cloud. Access only with your key.</i></p>

<p align="center"><img src="docs/disk-panel.png" width="85%"></p>

---

## Быстрый старт на Windows (без Python и чёрной консоли)

1. **Скачай `MANTIS.exe`** — один готовый файл, ничего устанавливать не нужно.
2. **Запусти двойным кликом.** Откроется графитовое окно MANTIS.
3. **Придумай мастер-пароль** (минимум 6 символов) → программа создаст твой личный локальный кошелёк Solana и один раз покажет **12 слов для восстановления**.
4. **Запиши 12 слов** в безопасное место, поставь галочку подтверждения и нажми **«Открыть диск»**.
5. **Пополни тестовый баланс** (бесплатно): нажми **«Копировать»** рядом с адресом кошелька, получи тестовые SOL на [faucet.solana.com](https://faucet.solana.com), затем нажми **«Обновить»**.
6. **Готово!** Загружай файлы (до 25 МБ), скачивай, удаляй, откатывай диск назад через «Машину времени» и переключай темы (`Графит`, `Светлая`, `Изумруд`).

> **Важно про сеть:** сейчас MANTIS работает в **Solana Devnet** (тестовая сеть с бесплатными монетами — реальные деньги не тратятся). Локальный ключ хранится только на твоём ПК в зашифрованном файле `~/.mantis/vault.enc.json`.

---

## Quick Start (English)

1. **Download `MANTIS.exe`** (single standalone Windows x64 executable — no Python, no console window).
2. **Double-click to launch**, set a master password, and **write down your 12-word BIP-39 recovery phrase** (shown once; never saved to disk).
3. Copy your Solana Devnet wallet address with **Копировать**, grab free test SOL at [faucet.solana.com](https://faucet.solana.com), click **Обновить**, and start storing encrypted files.

### Run from source (developers / Linux)
```bash
python3 -m venv venv && . venv/bin/activate && pip install -r requirements.txt
(cd pq-helper && cargo build --release) && mkdir -p mantis/bin && cp pq-helper/target/release/mantis-pq mantis/bin/
python mantis/mantis_desktop.py
```

## Features
- **Local encryption (AES-256-GCM) + BIP-39 12-word seed** (`m/44'/501'/0'/0'`) + encrypted `~/.mantis/vault.enc.json` (`scrypt` + `AES-256-GCM`).
- **Post-quantum Falcon-512 signatures** (`mantis-pq.exe` bundled inside `MANTIS.exe`) via [hzpwe/solana-pq-wire](https://github.com/hzpwe/solana-pq-wire).
- **Pre-upload price guard** — live SOL/USD cost before sending, warning at 5 MB, hard cap at 25 MB.
- **Time-Travel** — browse and download files from any past on-chain snapshot.
- **MANTIS-TUN** — automatic multi-RPC failover with paginated history sync (large >135 KB files survive restarts).
- **Zero-trace lock & wipe** — clears key and cache from RAM on lock/wipe.

---
Pure open-source infrastructure. Currently running on **Solana Devnet** (test network). **No official token.** MIT license.
