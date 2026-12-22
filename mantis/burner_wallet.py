"""MANTIS One-Time Burner Upload Wallets (Phase 3): RAM-only ephemeral Solana keypairs."""

from __future__ import annotations

import os
import secrets
import threading
import time
from typing import Any, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from solana_transport import LAMPORTS_PER_SOL, Keypair, SolanaDevnetTransport, b58encode


class BurnerWallet:
    """Ephemeral RAM-only Solana Ed25519 keypair whose secret seed is zeroed immediately after use."""

    def __init__(self) -> None:
        self._seed_buf = bytearray(os.urandom(32))
        pk = Ed25519PrivateKey.from_private_bytes(bytes(self._seed_buf))
        pub = pk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.pubkey_b58: str = b58encode(pub)
        self.keypair: Optional[Keypair] = Keypair(pk, bytes(self._seed_buf), pub, self.pubkey_b58)
        self.wiped: bool = False
        self.created_at: float = time.time()

    def require_keypair(self) -> Keypair:
        if self.wiped or self.keypair is None:
            raise PermissionError("Burner wallet key has already been wiped from RAM")
        return self.keypair

    def wipe(self) -> bool:
        """Overwrite ephemeral secret seed bytes in RAM with zeros and drop keypair reference."""
        for i in range(len(self._seed_buf)):
            self._seed_buf[i] = 0
        self.keypair = None
        self.wiped = True
        return all(b == 0 for b in self._seed_buf)

    @property
    def short_pubkey(self) -> str:
        return f"{self.pubkey_b58[:6]}..{self.pubkey_b58[-5:]}"


class PendingBurnerStore:
    """In-RAM store for Mainnet burner addresses awaiting external funding before upload (never written to disk)."""

    def __init__(self, ttl_s: float = 1800.0) -> None:
        self._lock = threading.Lock()
        self._ttl_s = ttl_s
        self._items: dict[str, BurnerWallet] = {}
        self._req_lamports: dict[str, int] = {}

    def create(self, required_lamports: int = 5_000_000) -> tuple[str, BurnerWallet]:
        self._prune_expired()
        bw = BurnerWallet()
        burner_id = secrets.token_urlsafe(12)
        with self._lock:
            self._items[burner_id] = bw
            self._req_lamports[burner_id] = int(required_lamports)
        return burner_id, bw

    def peek(self, burner_id: str) -> Optional[BurnerWallet]:
        self._prune_expired()
        with self._lock:
            return self._items.get(burner_id)

    def peek_required_lamports(self, burner_id: str) -> int:
        with self._lock:
            return int(self._req_lamports.get(burner_id, 5_000_000))

    def pop(self, burner_id: str) -> Optional[BurnerWallet]:
        with self._lock:
            self._req_lamports.pop(burner_id, None)
            return self._items.pop(burner_id, None)

    def wipe_all(self) -> int:
        with self._lock:
            items = list(self._items.values())
            self._items.clear()
            self._req_lamports.clear()
        for bw in items:
            bw.wipe()
        return len(items)

    def _prune_expired(self) -> None:
        now = time.time()
        expired: list[BurnerWallet] = []
        with self._lock:
            for k in list(self._items.keys()):
                if now - self._items[k].created_at > self._ttl_s:
                    self._req_lamports.pop(k, None)
                    expired.append(self._items.pop(k))
        for bw in expired:
            bw.wipe()


def prepare_burner_transport(
    base_transport: Any,
    burner: BurnerWallet,
    network: str,
    required_lamports: int = 5_000_000,
    allow_main_wallet_funding: bool = False,
) -> Any:
    """Create a transport bound to the burner keypair and ensure it has gas.

    - Devnet: automatically requests free Devnet airdrop directly to the burner address.
    - Mainnet: NEVER silently transfers SOL from the main wallet (which would link addresses on-chain!).
      Checks if the burner already has enough externally funded SOL; only transfers from main wallet if
      allow_main_wallet_funding=True was explicitly confirmed by the user.
    """
    kp = burner.require_keypair()
    burner_transport = SolanaDevnetTransport(kp, tun=base_transport.tun)

    if network == "devnet":
        bal = 0
        try:
            bal = burner_transport.get_balance()
        except Exception:
            bal = 0
        if bal < required_lamports:
            try:
                burner_transport.request_airdrop(max(1_000_000_000, required_lamports * 2))
            except Exception as exc:
                raise RuntimeError(
                    f"Devnet faucet rate-limited while funding one-time burner wallet {burner.short_pubkey}: {exc}. "
                    "Retry in a minute or disable One-Time Upload Wallets."
                ) from exc
        return burner_transport

    # Mainnet path: check balance first (external funding from exchange/fresh wallet)
    bal = burner_transport.get_balance()
    if bal >= required_lamports:
        return burner_transport

    if not allow_main_wallet_funding:
        need_sol = required_lamports / LAMPORTS_PER_SOL
        raise PermissionError(
            f"Mainnet burner wallet {burner.pubkey_b58} needs at least {need_sol:.6f} SOL. "
            "Fund it from an external source (exchange/fresh wallet) to preserve unlinkability, "
            "or explicitly confirm funding from your main wallet (which links main -> burner on-chain)."
        )

    # Explicit user-confirmed main -> burner funding
    top_up = max(required_lamports - bal + 10_000, 1_000_000)
    base_transport.transfer_sol(burner.pubkey_b58, top_up)
    return burner_transport
