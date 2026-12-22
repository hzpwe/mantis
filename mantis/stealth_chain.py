"""MANTIS HD Stealth Manifest Chain: deterministic unlinkable epoch addresses derived from 12-word seed."""

from __future__ import annotations

import hashlib
import hmac
import struct
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from solana_transport import LAMPORTS_PER_SOL, Keypair, SolanaDevnetTransport, b58encode

STEALTH_DOMAIN = b"mantis-stealth-manifest-v1"
DEFAULT_GAP_LIMIT = 3


def derive_stealth_seed(master_seed32: bytes, epoch: int) -> bytearray:
    """Derive a 32-byte Ed25519 seed for stealth manifest epoch i via domain-separated HMAC-SHA256."""
    if len(master_seed32) != 32:
        raise ValueError("Master seed must be exactly 32 bytes")
    if epoch < 0 or epoch > 0xFFFFFFFF:
        raise ValueError("Stealth epoch must be a 32-bit unsigned integer")
    msg = master_seed32 + struct.pack(">I", epoch)
    return bytearray(hmac.new(STEALTH_DOMAIN, msg, hashlib.sha256).digest())


def derive_stealth_keypair(master_seed32: bytes, epoch: int) -> Keypair:
    """Deterministically derive Solana Ed25519 Keypair k_epoch from the vault's 32-byte master seed."""
    seed_buf = derive_stealth_seed(master_seed32, epoch)
    try:
        seed_bytes = bytes(seed_buf)
        pk = Ed25519PrivateKey.from_private_bytes(seed_bytes)
        pub = pk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return Keypair(pk, seed_bytes, pub, b58encode(pub))
    finally:
        for i in range(len(seed_buf)):
            seed_buf[i] = 0


class StealthManifestChain:
    """RAM-only HD stealth address chain for unlinkable manifest commits recoverable from 12 words."""

    def __init__(self, master_seed32: bytes):
        if len(master_seed32) != 32:
            raise ValueError("Master seed must be exactly 32 bytes")
        self._seed_buf = bytearray(master_seed32)
        self.highest_used_epoch: int = -1
        self.wiped: bool = False

    def next_epoch(self) -> int:
        return self.highest_used_epoch + 1

    def note_used_epoch(self, epoch: int) -> None:
        if epoch > self.highest_used_epoch:
            self.highest_used_epoch = int(epoch)

    def derive_keypair(self, epoch: int) -> Keypair:
        if self.wiped or not self._seed_buf:
            raise PermissionError("Stealth manifest chain seed was wiped from RAM")
        return derive_stealth_keypair(bytes(self._seed_buf), epoch)

    def wipe(self) -> bool:
        for i in range(len(self._seed_buf)):
            self._seed_buf[i] = 0
        self.wiped = True
        return all(b == 0 for b in self._seed_buf)


def prepare_stealth_transport(
    base_transport: Any,
    stealth_kp: Keypair,
    network: str,
    required_lamports: int = 1_000_000,
    allow_main_wallet_funding: bool = False,
    funder_transport: Any = None,
) -> Any:
    """Create a transport bound to stealth epoch keypair k_i and ensure it has gas without leaking main link."""
    stealth_tr = SolanaDevnetTransport(stealth_kp, tun=base_transport.tun)

    if network == "devnet":
        bal = 0
        try:
            bal = stealth_tr.get_balance()
        except Exception:
            bal = 0
        if bal < required_lamports:
            try:
                stealth_tr.request_airdrop(max(1_000_000_000, required_lamports * 2))
            except Exception as exc:
                short_pk = f"{stealth_kp.pubkey_b58[:6]}..{stealth_kp.pubkey_b58[-5:]}"
                raise RuntimeError(
                    f"Devnet faucet rate-limited while funding stealth manifest address {short_pk}: {exc}. "
                    "Retry in a minute or disable One-Time Upload Wallets."
                ) from exc
        return stealth_tr

    # Mainnet: check balance first; NEVER silently transfer SOL from main wallet!
    bal = stealth_tr.get_balance()
    if bal >= required_lamports:
        return stealth_tr

    # If an externally funded one-time burner wallet is supplied, let IT fund the stealth epoch gas
    # so the user only makes ONE single deposit and the main vault wallet is never linked on-chain!
    if funder_transport is not None and funder_transport is not base_transport:
        top_up = max(required_lamports - bal + 10_000, 1_000_000)
        funder_transport.transfer_sol(stealth_kp.pubkey_b58, top_up)
        return stealth_tr

    if not allow_main_wallet_funding:
        need_sol = required_lamports / LAMPORTS_PER_SOL
        raise PermissionError(
            f"Mainnet stealth manifest address {stealth_kp.pubkey_b58} needs at least {need_sol:.6f} SOL. "
            "Fund it from an external source to preserve unlinkability, or explicitly confirm main-wallet funding."
        )

    top_up = max(required_lamports - bal + 10_000, 1_000_000)
    base_transport.transfer_sol(stealth_kp.pubkey_b58, top_up)
    return stealth_tr
