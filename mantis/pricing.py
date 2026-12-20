"""MANTIS-DISK Live Pre-Upload Cost Estimator (SOL + Live CoinGecko USD) & 3-Tier Size Guard."""

from __future__ import annotations

import math
import os
import time
import zlib
from typing import Any, Optional

import requests

LAMPORTS_PER_SOL = 1_000_000_000
CHEAP_FEE_LAMPORTS = 5_000
FAST_FEE_LAMPORTS = 35_000

WARN_THRESHOLD_BYTES = 5 * 1024 * 1024    # 5 MB
HARD_LIMIT_BYTES = 25 * 1024 * 1024       # 25 MB

_PRICE_CACHE: dict[str, Any] = {"usd": None, "fetched_at": 0.0, "source": "coingecko"}


def fetch_sol_usd_price(ttl_s: float = 120.0) -> tuple[float, float, str]:
    """Fetch live SOL/USD price from CoinGecko (with 120s cache). Never logs API key."""
    now = time.time()
    if _PRICE_CACHE["usd"] is not None and (now - _PRICE_CACHE["fetched_at"]) < ttl_s:
        return float(_PRICE_CACHE["usd"]), float(_PRICE_CACHE["fetched_at"]), str(_PRICE_CACHE["source"])

    url = "https://api.coingecko.com/api/v3/simple/price?ids=solana&vs_currencies=usd"
    api_key = os.environ.get("COINGECKO_API_KEY", "").strip()
    headers = {"x-cg-demo-api-key": api_key} if api_key else {}

    try:
        r = requests.get(url, headers=headers, timeout=8.0)
        r.raise_for_status()
        usd = float(r.json()["solana"]["usd"])
        _PRICE_CACHE["usd"] = usd
        _PRICE_CACHE["fetched_at"] = now
        _PRICE_CACHE["source"] = "coingecko-live"
        return usd, now, "coingecko-live"
    except Exception:
        if api_key:
            try:
                r = requests.get(url, timeout=8.0)
                r.raise_for_status()
                usd = float(r.json()["solana"]["usd"])
                _PRICE_CACHE["usd"] = usd
                _PRICE_CACHE["fetched_at"] = now
                _PRICE_CACHE["source"] = "coingecko-public"
                return usd, now, "coingecko-public"
            except Exception:
                pass
        if _PRICE_CACHE["usd"] is not None:
            return float(_PRICE_CACHE["usd"]), float(_PRICE_CACHE["fetched_at"]), "coingecko-cached"
        return 60.5, now, "fallback"


def compress_payload(data: bytes) -> tuple[bytes, str]:
    """Real zlib compression when it reduces size; returns (payload_bytes, mode)."""
    if not data:
        return b"", "none"
    comp = zlib.compress(data, level=6)
    if len(comp) < len(data):
        return comp, "zlib"
    return data, "none"


def estimate_upload(
    filename: str,
    raw_bytes_or_size: bytes | bytearray | int,
    sector_size: int = 690,
    fast_mode: bool = False,
    pq_enabled: bool = True,
    sol_usd_price: Optional[float] = None,
) -> dict[str, Any]:
    """Compute exact pre-upload sector/tx/SOL/USD estimate and 3-tier size guard status."""
    if isinstance(raw_bytes_or_size, (bytes, bytearray)):
        raw_bytes = len(raw_bytes_or_size)
        payload, cmp_mode = compress_payload(bytes(raw_bytes_or_size))
        compressed_bytes = len(payload)
    else:
        raw_bytes = int(raw_bytes_or_size)
        compressed_bytes = raw_bytes
        cmp_mode = "none"

    if sol_usd_price is None:
        usd_price, fetched_at, price_source = fetch_sol_usd_price()
    else:
        usd_price, fetched_at, price_source = float(sol_usd_price), time.time(), "override"

    sectors = max(1, math.ceil(compressed_bytes / sector_size)) if compressed_bytes > 0 else 1
    manifest_txs = 1
    pq_txs = 1 if pq_enabled else 0
    total_txs = sectors + manifest_txs + pq_txs

    fee_per_tx = FAST_FEE_LAMPORTS if fast_mode else CHEAP_FEE_LAMPORTS
    total_lamports = total_txs * fee_per_tx
    total_sol = total_lamports / LAMPORTS_PER_SOL
    total_usd = total_sol * usd_price
    usd_2 = f"{total_usd:.2f}"
    usd_4 = f"{total_usd:.4f}"

    if raw_bytes > HARD_LIMIT_BYTES:
        tier = "over_limit"
        requires_confirmation = True
        blocked = True
        message = (
            f"Размер файла ({raw_bytes / (1024*1024):.1f} МБ) превышает лимит 25 МБ. "
            f"Загрузка заблокирована по умолчанию (~{total_sol:.4f} SOL / ~$" + usd_2 + "), "
            f"чтобы случайно не сжечь баланс."
        )
    elif raw_bytes > WARN_THRESHOLD_BYTES:
        tier = "warning"
        requires_confirmation = True
        blocked = False
        message = (
            f"Тяжёлый файл ({raw_bytes / (1024*1024):.1f} МБ > 5 МБ): "
            f"{total_txs:,} транзакций ≈ {total_sol:.4f} SOL (~$" + usd_2 + "). "
            f"Требуется явное подтверждение."
        )
    else:
        tier = "standard"
        requires_confirmation = False
        blocked = False
        message = (
            f"Готово к загрузке: {sectors} сек. ({total_txs} транз.) = "
            f"{total_sol:.6f} SOL (~$" + usd_4 + ")."
        )

    return {
        "filename": filename.lstrip("/"),
        "raw_bytes": raw_bytes,
        "compressed_bytes": compressed_bytes,
        "compression": cmp_mode,
        "sector_size": sector_size,
        "sectors": sectors,
        "manifest_txs": manifest_txs,
        "pq_txs": pq_txs,
        "total_txs": total_txs,
        "fee_mode": "fast" if fast_mode else "cheap",
        "fee_per_tx_lamports": fee_per_tx,
        "total_lamports": total_lamports,
        "total_sol": round(total_sol, 9),
        "sol_usd_price": round(usd_price, 4),
        "price_source": price_source,
        "price_fetched_at": int(fetched_at),
        "total_usd": round(total_usd, 6),
        "tier": tier,
        "requires_confirmation": requires_confirmation,
        "blocked": blocked,
        "warn_threshold_mb": WARN_THRESHOLD_BYTES // (1024 * 1024),
        "hard_limit_mb": HARD_LIMIT_BYTES // (1024 * 1024),
        "message": message,
    }
