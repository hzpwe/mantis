<p align="center"><img src="assets/mantis-mascot.png" width="120" alt="MANTIS"></p>

<h1 align="center">MANTIS</h1>
<p align="center"><b>Личный зашифрованный диск на базе транзакций Solana. Без серверов. Без облака. Доступ только по твоему ключу.</b></p>
<p align="center"><i>Encrypted local virtual drive backed by Solana transactions. No servers. No cloud. Access only with your key.</i></p>

<p align="center"><img src="docs/disk-panel.png" width="85%"></p>

---

## Как установить

### Способ 1 — основной: из открытого кода через Git (100% прозрачность)
Весь код открыт — можно прочитать каждую строчку и собрать программу самому.
```bat
git clone https://github.com/hzpwe/mantis.git
cd mantis
build-windows.bat
```
`build-windows.bat` сам поставит нужное (нужен Python 3.12 с python.org) и соберёт твой собственный `dist\MANTIS.exe`. Можно и без сборки: `pip install -r requirements-windows.txt`, потом `python mantis\mantis_desktop.py`.

### Способ 2 — без Python: готовый `MANTIS.exe` из GitHub Releases
Скачай `MANTIS.exe` и `MANTIS.exe.sha256` в разделе **[Releases](https://github.com/hzpwe/mantis/releases)**. Файл собирается **автоматически сервером GitHub из этого же кода** (лог сборки открыт во вкладке Actions), вручную его никто не трогает.
Проверь, что файл не подменён:
```bat
certutil -hashfile MANTIS.exe SHA256
```
Число должно совпасть с содержимым `MANTIS.exe.sha256`. Подписи издателя пока нет, поэтому Windows может показать «Неизвестный издатель» → «Подробнее» → «Выполнить в любом случае».

### Первый запуск
1. Придумай мастер-пароль (минимум 6 символов).
2. Запиши 12 слов для восстановления — они показываются только один раз.
3. Нажми «Копировать» у адреса кошелька, получи бесплатные тестовые SOL на [faucet.solana.com](https://faucet.solana.com), нажми «Обновить».

> **Сеть:** сейчас MANTIS работает в **Solana Devnet** — тестовая сеть, реальные деньги не тратятся. Ключ хранится только на твоём ПК в зашифрованном `~/.mantis/vault.enc.json`.

---

## Install (English)
- **Option 1 (recommended, fully transparent):** `git clone https://github.com/hzpwe/mantis.git`, then run `build-windows.bat` to build your own `MANTIS.exe`, or run `python mantis/mantis_desktop.py` from source.
- **Option 2 (no Python):** download `MANTIS.exe` + `MANTIS.exe.sha256` from [Releases](https://github.com/hzpwe/mantis/releases). It is built automatically by GitHub Actions from this exact code. Verify with `certutil -hashfile MANTIS.exe SHA256`.
- First run: set a master password, write down the 12 words (shown once), fund the devnet address at faucet.solana.com.

## Features
- **Local encryption (AES-256-GCM) + BIP-39 12-word seed** (`m/44'/501'/0'/0'`) + encrypted `~/.mantis/vault.enc.json` (`scrypt` + `AES-256-GCM`).
- **Post-quantum Falcon-512 signatures** (`mantis-pq.exe` bundled inside `MANTIS.exe`) via [hzpwe/solana-pq-wire](https://github.com/hzpwe/solana-pq-wire).
- **Pre-upload price guard** — live SOL/USD cost before sending, warning at 5 MB, hard cap at 25 MB.
- **Time-Travel** — browse and download files from any past on-chain snapshot.
- **MANTIS-TUN** — automatic multi-RPC failover with paginated history sync (large >135 KB files survive restarts).
- **Zero-trace lock & wipe** — clears key and cache from RAM on lock/wipe.

---
Pure open-source infrastructure. Currently running on **Solana Devnet** (test network). **No official token.** MIT license.
