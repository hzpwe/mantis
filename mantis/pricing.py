"""MANTIS-DISK Live Pre-Upload Cost Estimator (SOL + Live CoinGecko USD + Hybrid Arweave/Irys) & Size Guard."""

from __future__ import annotations

import math
import os
import time
import zlib
from typing import Any, Optional

import requests

from privacy import get_active_privacy

LAMPORTS_PER_SOL = 1_000_000_000
CHEAP_FEE_LAMPORTS = 5_000
FAST_FEE_LAMPORTS = 35_000

WARN_THRESHOLD_BYTES = 5 * 1024 * 1024          # 5 MB (inline)
HARD_LIMIT_BYTES = 25 * 1024 * 1024             # 25 MB (inline)
HYBRID_WARN_THRESHOLD_BYTES = 50 * 1024 * 1024  # 50 MB (hybrid)
HYBRID_HARD_LIMIT_BYTES = 250 * 1024 * 1024     # 250 MB (hybrid)
HYBRID_DEFAULT_THRESHOLD_BYTES = 4 * 1024      # 32 KiB auto-hybrid cutoff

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
        sess = get_active_privacy().create_session(strict_probe=True)
        r = sess.get(url, headers=headers, timeout=8.0)
        r.raise_for_status()
        usd = float(r.json()["solana"]["usd"])
        _PRICE_CACHE["usd"] = usd
        _PRICE_CACHE["fetched_at"] = now
        _PRICE_CACHE["source"] = "coingecko-live"
        return usd, now, "coingecko-live"
    except Exception:
        if api_key:
            try:
                sess2 = get_active_privacy().create_session(strict_probe=True)
                r = sess2.get(url, timeout=8.0)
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


def resolve_storage_strategy(
    raw_bytes: int,
    storage_mode: str = "auto",
    hybrid_threshold_bytes: int = HYBRID_DEFAULT_THRESHOLD_BYTES,
) -> str:
    """Resolve effective storage strategy ('hybrid' or 'inline') for a given file size."""
    mode = (storage_mode or "auto").strip().lower()
    if mode == "hybrid":
        return "hybrid"
    if mode == "inline":
        return "inline"
    return "hybrid" if int(raw_bytes) > int(hybrid_threshold_bytes) else "inline"


def estimate_upload(
    filename: str,
    raw_bytes_or_size: bytes | bytearray | int,
    sector_size: int = 680,
    fast_mode: bool = False,
    pq_enabled: bool = True,
    sol_usd_price: Optional[float] = None,
    storage_mode: str = "auto",
    hybrid_threshold_bytes: int = HYBRID_DEFAULT_THRESHOLD_BYTES,
    irys_price_lamports: Optional[int] = None,
) -> dict[str, Any]:
    """Compute exact pre-upload sector/tx/SOL/USD estimate (inline or hybrid Arweave/Irys) and size guard status."""
    if isinstance(raw_bytes_or_size, (bytes, bytearray)):
        raw_bytes = len(raw_bytes_or_size)
        raw_data: Optional[bytes] = bytes(raw_bytes_or_size)
    else:
        raw_bytes = int(raw_bytes_or_size)
        raw_data = None

    effective_storage = resolve_storage_strategy(raw_bytes, storage_mode, hybrid_threshold_bytes)

    if sol_usd_price is None:
        usd_price, fetched_at, price_source = fetch_sol_usd_price()
    else:
        usd_price, fetched_at, price_source = float(sol_usd_price), time.time(), "override"

    fee_per_tx = FAST_FEE_LAMPORTS if fast_mode else CHEAP_FEE_LAMPORTS
    manifest_txs = 1
    pq_txs = 1 if pq_enabled else 0

    if effective_storage == "hybrid":
        compressed_bytes = raw_bytes
        cmp_mode = "none"
        sectors = 0
        total_txs = manifest_txs + pq_txs
        solana_lamports = total_txs * fee_per_tx
        # Encrypted MNTH container overhead: 21B header + 32B per 256 KiB chunk
        est_container_bytes = raw_bytes + 21 + max(1, math.ceil(max(1, raw_bytes) / (256 * 1024))) * 32
        if irys_price_lamports is not None:
            arweave_lamports = max(0, int(irys_price_lamports))
        elif est_container_bytes < 100 * 1024:
            arweave_lamports = 0
        else:
            # Conservative fallback estimate (~420,000 lamports per MiB)
            arweave_lamports = max(35_000, int((est_container_bytes / (1024 * 1024)) * 425_000))

        total_lamports = solana_lamports + arweave_lamports
        total_sol = total_lamports / LAMPORTS_PER_SOL
        total_usd = total_sol * usd_price
        usd_2 = f"{total_usd:.2f}"
        usd_4 = f"{total_usd:.4f}"

        if raw_bytes > HYBRID_HARD_LIMIT_BYTES:
            tier = "over_limit"
            requires_confirmation = True
            blocked = True
            message = (
                f"File size ({raw_bytes / (1024*1024):.1f} MB) exceeds the 250 MB Hybrid Storage cap. "
                f"Estimated cost: ~{total_sol:.5f} SOL (~$" + usd_2 + ")."
            )
        elif raw_bytes > HYBRID_WARN_THRESHOLD_BYTES:
            tier = "warning"
            requires_confirmation = True
            blocked = False
            message = (
                f"Large Hybrid upload ({raw_bytes / (1024*1024):.1f} MB) to Arweave/Irys + {total_txs} Solana tx: "
                f"≈ {total_sol:.5f} SOL (~$" + usd_2 + "). Explicit confirmation required."
            )
        else:
            tier = "standard"
            requires_confirmation = False
            blocked = False
            ar_label = "free (<100 KiB)" if arweave_lamports == 0 else f"{arweave_lamports / LAMPORTS_PER_SOL:.6f} SOL"
            message = (
                f"Hybrid Arweave/Irys ({ar_label}) + {total_txs} Solana manifest tx = "
                f"{total_sol:.6f} SOL (~$" + usd_4 + ")."
            )

        return {
            "filename": filename.lstrip("/"),
            "storage": "hybrid",
            "storage_mode": storage_mode,
            "backend": "irys-arweave",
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
            "solana_lamports": solana_lamports,
            "arweave_lamports": arweave_lamports,
            "arweave_sol": round(arweave_lamports / LAMPORTS_PER_SOL, 9),
            "total_lamports": total_lamports,
            "total_sol": round(total_sol, 9),
            "sol_usd_price": round(usd_price, 4),
            "price_source": price_source,
            "price_fetched_at": int(fetched_at),
            "total_usd": round(total_usd, 6),
            "tier": tier,
            "requires_confirmation": requires_confirmation,
            "blocked": blocked,
            "warn_threshold_mb": HYBRID_WARN_THRESHOLD_BYTES // (1024 * 1024),
            "hard_limit_mb": HYBRID_HARD_LIMIT_BYTES // (1024 * 1024),
            "message": message,
        }

    # Inline pure on-chain Solana Memo v2 estimate
    if raw_data is not None:
        payload, cmp_mode = compress_payload(raw_data)
        compressed_bytes = len(payload)
    else:
        compressed_bytes = raw_bytes
        cmp_mode = "none"

    sectors = max(1, math.ceil(compressed_bytes / sector_size)) if compressed_bytes > 0 else 1
    total_txs = sectors + manifest_txs + pq_txs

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
            f"File size ({raw_bytes / (1024*1024):.1f} MB) exceeds the 25 MB on-chain limit. "
            f"Upload is blocked by default (~{total_sol:.4f} SOL / ~$" + usd_2 + ") "
            f"to protect your wallet balance."
        )
    elif raw_bytes > WARN_THRESHOLD_BYTES:
        tier = "warning"
        requires_confirmation = True
        blocked = False
        message = (
            f"Large file ({raw_bytes / (1024*1024):.1f} MB > 5 MB): "
            f"{total_txs:,} transactions ≈ {total_sol:.4f} SOL (~$" + usd_2 + "). "
            f"Explicit confirmation required."
        )
    else:
        tier = "standard"
        requires_confirmation = False
        blocked = False
        message = (
            f"On-Chain Solana: {sectors} sectors ({total_txs} txs) = "
            f"{total_sol:.6f} SOL (~$" + usd_4 + ")."
        )

    return {
        "filename": filename.lstrip("/"),
        "storage": "inline",
        "storage_mode": storage_mode,
        "backend": "solana-memo",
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
        "solana_lamports": total_lamports,
        "arweave_lamports": 0,
        "arweave_sol": 0.0,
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
