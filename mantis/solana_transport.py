"""Minimal Solana Devnet RPC & SPL Memo v2 transport powered by MANTIS-TUN failover + cheap/fast fee modes."""

from __future__ import annotations

import base64
import json
import re
import os
import struct
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from mantis_tun import MantisTun, RpcNode

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BASE58_MAP = {c: i for i, c in enumerate(BASE58_ALPHABET)}

MEMO_PROGRAM_ID = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr"
COMPUTE_BUDGET_PROGRAM_ID = "ComputeBudget111111111111111111111111111111"
SYSTEM_PROGRAM_ID = "11111111111111111111111111111111"
LAMPORTS_PER_SOL = 1_000_000_000


def b58encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = []
    while n > 0:
        n, r = divmod(n, 58)
        out.append(BASE58_ALPHABET[r])
    for b in data:
        if b == 0:
            out.append(BASE58_ALPHABET[0])
        else:
            break
    return "".join(reversed(out))


def b58decode(s: str) -> bytes:
    n = 0
    for c in s:
        n = n * 58 + BASE58_MAP[c]
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n > 0 else b""
    pad = 0
    for c in s:
        if c == BASE58_ALPHABET[0]:
            pad += 1
        else:
            break
    return (b"\x00" * pad) + raw


def encode_shortvec(val: int) -> bytes:
    out = bytearray()
    while True:
        elem = val & 0x7F
        val >>= 7
        if val == 0:
            out.append(elem)
            break
        out.append(elem | 0x80)
    return bytes(out)


@dataclass
class Keypair:
    private_key: Ed25519PrivateKey
    seed: bytes
    pubkey_bytes: bytes
    pubkey_b58: str

    @classmethod
    def generate(cls) -> "Keypair":
        pk = Ed25519PrivateKey.generate()
        seed = pk.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        pub = pk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return cls(pk, seed, pub, b58encode(pub))

    @classmethod
    def load_or_create(cls, path: Path) -> "Keypair":
        if path.exists():
            arr = json.loads(path.read_text("utf-8"))
            raw = bytes(arr)
            seed = raw[:32]
            pk = Ed25519PrivateKey.from_private_bytes(seed)
            pub = pk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            return cls(pk, seed, pub, b58encode(pub))
        kp = cls.generate()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(list(kp.seed + kp.pubkey_bytes)), "utf-8")
        os.chmod(path, 0o600)
        return kp

    def sign(self, message: bytes) -> bytes:
        return self.private_key.sign(message)


def build_memo_transaction(
    kp: Keypair,
    blockhash_b58: str,
    memo_text: str,
    cu_limit: int = 600_000,
    priority_micro_lamports: int = 0,
) -> bytes:
    """Build and sign a legacy Solana tx with SetComputeUnitLimit + optional SetComputeUnitPrice + SPL Memo v2."""
    memo_bytes = memo_text.encode("utf-8")
    memo_prog_bytes = b58decode(MEMO_PROGRAM_ID)
    cb_prog_bytes = b58decode(COMPUTE_BUDGET_PROGRAM_ID)
    blockhash_bytes = b58decode(blockhash_b58)

    # Header: 1 required signature, 0 readonly signed, 2 readonly unsigned (Memo + ComputeBudget)
    header = bytes([1, 0, 2])
    account_keys = encode_shortvec(3) + kp.pubkey_bytes + memo_prog_bytes + cb_prog_bytes

    ixs: list[bytes] = []

    # Ix 0: ComputeBudget::SetComputeUnitLimit(cu_limit) -> tag 0x02 + u32 LE
    cb_limit_data = struct.pack("<BI", 2, cu_limit)
    ixs.append(bytes([2]) + encode_shortvec(0) + encode_shortvec(len(cb_limit_data)) + cb_limit_data)

    # Optional Ix 1: ComputeBudget::SetComputeUnitPrice(micro_lamports) -> tag 0x03 + u64 LE
    if priority_micro_lamports > 0:
        cb_price_data = struct.pack("<BQ", 3, priority_micro_lamports)
        ixs.append(bytes([2]) + encode_shortvec(0) + encode_shortvec(len(cb_price_data)) + cb_price_data)

    # Last Ix: SPL Memo v2 -> program_id_index=1, accounts=[0] (signer), data=memo_bytes
    ixs.append(
        bytes([1])
        + encode_shortvec(1)
        + bytes([0])
        + encode_shortvec(len(memo_bytes))
        + memo_bytes
    )

    instructions = encode_shortvec(len(ixs)) + b"".join(ixs)
    message = header + account_keys + blockhash_bytes + instructions
    sig = kp.sign(message)
    tx = encode_shortvec(1) + sig + message
    if len(tx) > 1232:
        raise ValueError(f"Transaction size {len(tx)} exceeds Solana 1232-byte limit")
    return tx




def build_share_memo_transaction(
    kp: Keypair,
    recipient_pubkey_bytes: bytes,
    blockhash_b58: str,
    memo_text: str,
    cu_limit: int = 600_000,
    priority_micro_lamports: int = 0,
) -> bytes:
    """
    Build and sign a legacy Solana SPL Memo v2 tx that includes recipient_pubkey_bytes
    as a non-signer read-only account so getSignaturesForAddress(recipient) discovers the share drop.
    """
    if len(recipient_pubkey_bytes) != 32:
        raise ValueError("recipient_pubkey_bytes must be exactly 32 bytes")
    memo_bytes = memo_text.encode("utf-8")
    memo_prog_bytes = b58decode(MEMO_PROGRAM_ID)
    cb_prog_bytes = b58decode(COMPUTE_BUDGET_PROGRAM_ID)
    blockhash_bytes = b58decode(blockhash_b58)

    if recipient_pubkey_bytes == kp.pubkey_bytes:
        return build_memo_transaction(kp, blockhash_b58, memo_text, cu_limit=cu_limit, priority_micro_lamports=priority_micro_lamports)

    # Account keys: [0]=sender(signer,w), [1]=recipient(ro), [2]=MemoProg(ro), [3]=ComputeBudget(ro)
    header = bytes([1, 0, 3])
    account_keys = encode_shortvec(4) + kp.pubkey_bytes + recipient_pubkey_bytes + memo_prog_bytes + cb_prog_bytes

    ixs: list[bytes] = []
    cb_limit_data = struct.pack("<BI", 2, cu_limit)
    ixs.append(bytes([3]) + encode_shortvec(0) + encode_shortvec(len(cb_limit_data)) + cb_limit_data)
    if priority_micro_lamports > 0:
        cb_price_data = struct.pack("<BQ", 3, priority_micro_lamports)
        ixs.append(bytes([3]) + encode_shortvec(0) + encode_shortvec(len(cb_price_data)) + cb_price_data)

    # SPL Memo v2: program_id_index=2, signer account=[0]
    ixs.append(
        bytes([2])
        + encode_shortvec(1)
        + bytes([0])
        + encode_shortvec(len(memo_bytes))
        + memo_bytes
    )

    instructions = encode_shortvec(len(ixs)) + b"".join(ixs)
    message = header + account_keys + blockhash_bytes + instructions
    sig = kp.sign(message)
    tx = encode_shortvec(1) + sig + message
    if len(tx) > 1232:
        raise ValueError(f"Share transaction size {len(tx)} exceeds Solana 1232-byte limit")
    return tx


def build_transfer_transaction(
    kp: Keypair,
    to_pubkey_b58: str,
    lamports: int,
    blockhash_b58: str,
) -> bytes:
    """Build and sign a legacy Solana SystemProgram::Transfer transaction."""
    if lamports <= 0:
        raise ValueError("Transfer lamports must be positive")
    to_bytes = b58decode(to_pubkey_b58)
    sys_prog_bytes = b58decode(SYSTEM_PROGRAM_ID)
    blockhash_bytes = b58decode(blockhash_b58)

    # Header: 1 required sig, 0 readonly signed, 1 readonly unsigned (SystemProgram)
    header = bytes([1, 0, 1])
    account_keys = encode_shortvec(3) + kp.pubkey_bytes + to_bytes + sys_prog_bytes
    # SystemProgram::Transfer = u32 LE index 2 + u64 LE lamports
    ix_data = struct.pack("<IQ", 2, int(lamports))
    ix = bytes([2]) + encode_shortvec(2) + bytes([0, 1]) + encode_shortvec(len(ix_data)) + ix_data
    message = header + account_keys + blockhash_bytes + encode_shortvec(1) + ix
    sig = kp.sign(message)
    return encode_shortvec(1) + sig + message



_INLINE_MEMO_RE = re.compile(r"^\[(\d+)\] (.*)$", re.DOTALL)


def extract_inline_memo(sig_info: dict[str, Any]) -> tuple[bool, Optional[str]]:
    """Extract SPL Memo text directly from a getSignaturesForAddress entry.

    Returns (resolved, memo_text):
      - (True, payload) when Solana RPC returned the complete untruncated memo inline
      - (True, None)    when Solana RPC explicitly returned memo=None / "" (no SPL Memo in tx)
      - (False, None)   when the entry omits 'memo' (e.g. minimal mocks) or memo appears truncated
    """
    if "memo" not in sig_info:
        return False, None
    raw = sig_info.get("memo")
    if raw is None or raw == "":
        return True, None
    if not isinstance(raw, str):
        return False, None
    m = _INLINE_MEMO_RE.match(raw)
    if not m:
        return False, None
    declared_bytes = int(m.group(1))
    payload = m.group(2)
    if len(payload.encode("utf-8")) == declared_bytes:
        return True, payload
    return False, None


class SolanaDevnetTransport:
    """Solana devnet transport backed by MANTIS-TUN multi-RPC failover."""

    def __init__(
        self,
        keypair: Keypair,
        rpc_url: Optional[str] = None,
        tun: Optional[MantisTun] = None,
        fee_mode: str = "cheap",
        timeout: float = 15.0,
    ):
        self.keypair = keypair
        if tun is not None:
            self.tun = tun
        elif rpc_url:
            self.tun = MantisTun(nodes=[RpcNode(name="Custom RPC", url=rpc_url)], fee_mode=fee_mode, timeout=timeout)
        else:
            self.tun = MantisTun(fee_mode=fee_mode, timeout=timeout)

    @property
    def rpc_label(self) -> str:
        return self.tun.active_node.name

    def _rpc(self, method: str, params: list[Any]) -> Any:
        return self.tun.rpc_call(method, params)

    def get_balance(self) -> int:
        res = self._rpc("getBalance", [self.keypair.pubkey_b58, {"commitment": "confirmed"}])
        return int(res["value"])

    def request_airdrop(self, lamports: int = 1_000_000_000) -> str:
        """Request free Devnet test SOL via Solana requestAirdrop RPC."""
        sig = self._rpc("requestAirdrop", [self.keypair.pubkey_b58, int(lamports)])
        self.confirm_signatures([sig], timeout_s=25.0, raise_on_timeout=False)
        return str(sig)

    def get_slot(self) -> int:
        return int(self._rpc("getSlot", [{"commitment": "confirmed"}]))

    def get_latest_blockhash(self) -> str:
        res = self._rpc("getLatestBlockhash", [{"commitment": "confirmed"}])
        return res["value"]["blockhash"]

    def send_share_memo(self, recipient_pubkey_bytes: bytes, memo_text: str) -> tuple[str, int]:
        """Send an on-chain SPL Memo v2 share drop referencing recipient_pubkey_bytes."""
        bh = self.get_latest_blockhash()
        prio = 50_000 if self.tun.fee_mode == "fast" else 0
        tx_bytes = build_share_memo_transaction(
            self.keypair,
            recipient_pubkey_bytes,
            bh,
            memo_text,
            priority_micro_lamports=prio,
        )
        tx_b64 = base64.b64encode(tx_bytes).decode("ascii")
        sig = self._rpc(
            "sendTransaction",
            [tx_b64, {"encoding": "base64", "preflightCommitment": "confirmed", "maxRetries": 3}],
        )
        self.confirm_signatures([sig], timeout_s=45.0, raise_on_timeout=True)
        return sig, len(tx_bytes)

    def transfer_sol(self, to_pubkey_b58: str, lamports: int) -> str:
        """Send a SystemProgram::Transfer transaction and wait for confirmation."""
        bh = self.get_latest_blockhash()
        tx_bytes = build_transfer_transaction(self.keypair, to_pubkey_b58, lamports, bh)
        tx_b64 = base64.b64encode(tx_bytes).decode("ascii")
        sig = self._rpc(
            "sendTransaction",
            [tx_b64, {"encoding": "base64", "preflightCommitment": "confirmed", "maxRetries": 3}],
        )
        self.confirm_signatures([sig], timeout_s=45.0, raise_on_timeout=True)
        return sig

    def send_memo(self, memo_text: str, blockhash: Optional[str] = None) -> tuple[str, int]:
        bh = blockhash or self.get_latest_blockhash()
        tx_bytes = build_memo_transaction(
            self.keypair,
            bh,
            memo_text,
            priority_micro_lamports=self.tun.priority_micro_lamports,
        )
        tx_b64 = base64.b64encode(tx_bytes).decode("ascii")
        sig = self._rpc(
            "sendTransaction",
            [tx_b64, {"encoding": "base64", "preflightCommitment": "confirmed", "maxRetries": 3}],
        )
        return sig, len(tx_bytes)

    def _send_single_memo_with_retry(
        self,
        memo_text: str,
        blockhash: str,
        max_attempts: int = 4,
    ) -> tuple[str, int]:
        bh = blockhash
        last_exc: Optional[Exception] = None
        for attempt in range(max_attempts):
            try:
                return self.send_memo(memo_text, blockhash=bh)
            except Exception as exc:
                last_exc = exc
                msg = str(exc).lower()
                if "blockhash" in msg or attempt >= 1:
                    try:
                        bh = self.get_latest_blockhash()
                    except Exception:
                        pass
                if attempt < max_attempts - 1:
                    time.sleep(min(0.4 * (2 ** attempt), 3.0))
        raise RuntimeError(f"Failed to send memo after {max_attempts} attempts: {last_exc}")

    def send_memos_parallel(
        self,
        memos: list[str],
        max_workers: int = 6,
        batch_size: int = 36,
        blockhash_ttl_s: float = 15.0,
        progress_cb=None,
    ) -> list[tuple[str, int]]:
        if not memos:
            return []
        results: list[Optional[tuple[str, int]]] = [None] * len(memos)
        tun = getattr(self, "tun", None)
        paced = tun is not None and not getattr(tun, "has_dedicated_rpc", True)
        pace_s = 0.0
        if paced:
            max_workers = min(max_workers, 3)
            batch_size = min(batch_size, 18)
            pace_s = 0.75
        bh = self.get_latest_blockhash()
        bh_fetched_at = time.monotonic()

        for batch_start in range(0, len(memos), batch_size):
            rl_before = getattr(tun, "rate_limit_hits", 0) if tun is not None else 0
            if paced and batch_start > 0:
                time.sleep(pace_s)
            batch_indices = list(range(batch_start, min(batch_start + batch_size, len(memos))))
            pending_indices = list(batch_indices)

            for resend_round in range(3):
                if (time.monotonic() - bh_fetched_at) >= blockhash_ttl_s or resend_round > 0:
                    bh = self.get_latest_blockhash()
                    bh_fetched_at = time.monotonic()

                batch_sigs: dict[int, str] = {}
                with ThreadPoolExecutor(max_workers=min(max_workers, max(1, len(pending_indices)))) as pool:
                    futs = {
                        pool.submit(self._send_single_memo_with_retry, memos[idx], bh): idx
                        for idx in pending_indices
                    }
                    for fut in as_completed(futs):
                        idx = futs[fut]
                        sig, tx_sz = fut.result()
                        results[idx] = (sig, tx_sz)
                        batch_sigs[idx] = sig
                        if progress_cb is not None:
                            try:
                                progress_cb("sending", sum(1 for r in results if r is not None), len(memos))
                            except Exception:
                                pass

                unconfirmed = self.confirm_signatures(
                    list(batch_sigs.values()),
                    timeout_s=35.0 if resend_round < 2 else 60.0,
                    raise_on_timeout=(resend_round == 2),
                )
                if progress_cb is not None:
                    try:
                        progress_cb("confirming", batch_start + len(batch_indices) - len(unconfirmed or []), len(memos))
                    except Exception:
                        pass
                if not unconfirmed:
                    break
                unconf_set = set(unconfirmed)
                pending_indices = [idx for idx, sig in batch_sigs.items() if sig in unconf_set]
            if paced and tun is not None:
                if getattr(tun, "rate_limit_hits", 0) > rl_before:
                    pace_s = min(pace_s * 2, 8.0)
                else:
                    pace_s = max(0.75, pace_s * 0.85)

        return [r for r in results if r is not None]

    def confirm_signatures(
        self,
        sigs: list[str],
        timeout_s: float = 60.0,
        raise_on_timeout: bool = True,
        chunk_size: int = 200,
    ) -> list[str]:
        """Confirm signatures in chunks <= 200 (Solana RPC hard-caps getSignatureStatuses at 256)."""
        pending = set(sigs)
        deadline = time.time() + timeout_s
        while pending and time.time() < deadline:
            pending_list = list(pending)
            for i in range(0, len(pending_list), chunk_size):
                batch = pending_list[i : i + chunk_size]
                res = self._rpc("getSignatureStatuses", [batch, {"searchTransactionHistory": True}])
                statuses = res["value"]
                for sig, st in zip(batch, statuses):
                    if st is None:
                        continue
                    if st.get("err") is not None:
                        raise RuntimeError(f"Transaction {sig} failed on-chain: {st['err']}")
                    if st.get("confirmationStatus") in ("confirmed", "finalized"):
                        pending.discard(sig)
            if pending:
                time.sleep(0.45)
        if pending and raise_on_timeout:
            raise TimeoutError(f"Timed out confirming {len(pending)} signatures: {list(pending)[:3]}")
        return list(pending)

    @staticmethod
    def _parse_tx_memo_and_fee(res: Optional[dict[str, Any]]) -> tuple[Optional[str], int, int]:
        if not isinstance(res, dict):
            return None, 0, 0
        slot = int(res.get("slot", 0))
        fee = int((res.get("meta") or {}).get("fee", 0))
        memo_text: Optional[str] = None
        msg = (res.get("transaction") or {}).get("message") or {}
        for ix in msg.get("instructions", []):
            if ix.get("program") == "spl-memo" or ix.get("programId") == MEMO_PROGRAM_ID:
                parsed = ix.get("parsed")
                if isinstance(parsed, str):
                    memo_text = parsed
                    break
        if memo_text is None:
            for line in (res.get("meta") or {}).get("logMessages") or []:
                if line.startswith("Program log: Memo (len "):
                    q1 = line.find('"')
                    q2 = line.rfind('"')
                    if q1 != -1 and q2 > q1:
                        memo_text = line[q1 + 1 : q2]
                        break
        return memo_text, fee, slot

    def get_transaction_memo_and_fee(self, sig: str) -> tuple[Optional[str], int, int]:
        res = None
        for attempt in range(3):
            res = self._rpc(
                "getTransaction",
                [sig, {"encoding": "jsonParsed", "commitment": "confirmed", "maxSupportedTransactionVersion": 0}],
            )
            if res is not None:
                break
            if attempt < 2:
                time.sleep(0.35 * (attempt + 1))
        return self._parse_tx_memo_and_fee(res)

    def fetch_memos_parallel(
        self,
        sigs: list[str],
        max_workers: int = 6,
        batch_size: int = 48,
        on_batch_cb=None,
    ) -> list[tuple[str, Optional[str], int, int]]:
        if not sigs:
            return []
        tun = getattr(self, "tun", None)
        paced = tun is not None and not getattr(tun, "has_dedicated_rpc", True)

        # Fast path: JSON-RPC batching (8-16 getTransaction calls per single HTTP POST)
        if tun is not None and hasattr(tun, "rpc_batch_call"):
            rpc_chunk = 8 if paced else 16
            pace_s = 0.25 if paced else 0.0
            results: list[tuple[str, Optional[str], int, int]] = []
            tx_opts = {"encoding": "jsonParsed", "commitment": "confirmed", "maxSupportedTransactionVersion": 0}
            for start in range(0, len(sigs), rpc_chunk):
                rl_before = getattr(tun, "rate_limit_hits", 0)
                if paced and start > 0:
                    time.sleep(pace_s)
                chunk = sigs[start : start + rpc_chunk]
                calls = [("getTransaction", [sig, tx_opts]) for sig in chunk]
                raw_batch = tun.rpc_batch_call(calls)
                batch_out: list[tuple[str, Optional[str], int, int]] = []
                for sig, raw in zip(chunk, raw_batch):
                    if raw is None:
                        memo, fee, slot = self.get_transaction_memo_and_fee(sig)
                    else:
                        memo, fee, slot = self._parse_tx_memo_and_fee(raw)
                    item = (sig, memo, fee, slot)
                    results.append(item)
                    batch_out.append(item)
                if on_batch_cb is not None and batch_out:
                    try:
                        on_batch_cb(batch_out)
                    except Exception:
                        pass
                if paced:
                    if getattr(tun, "rate_limit_hits", 0) > rl_before:
                        pace_s = min(max(pace_s, 0.4) * 2.0, 4.0)
                    else:
                        pace_s = max(0.25, pace_s * 0.85)
            return results

        pace_s = 0.0
        if paced:
            max_workers = min(max_workers, 3)
            batch_size = min(batch_size, 25)
            pace_s = 0.65
        results_opt: list[Optional[tuple[str, Optional[str], int, int]]] = [None] * len(sigs)
        for start in range(0, len(sigs), batch_size):
            rl_before = getattr(tun, "rate_limit_hits", 0) if tun is not None else 0
            if paced and start > 0:
                time.sleep(pace_s)
            end = min(start + batch_size, len(sigs))
            batch_out = []
            with ThreadPoolExecutor(max_workers=min(max_workers, max(1, end - start))) as pool:
                futs = {pool.submit(self.get_transaction_memo_and_fee, sigs[i]): i for i in range(start, end)}
                for fut in as_completed(futs):
                    idx = futs[fut]
                    memo, fee, slot = fut.result()
                    item = (sigs[idx], memo, fee, slot)
                    results_opt[idx] = item
                    batch_out.append(item)
            if on_batch_cb is not None and batch_out:
                try:
                    on_batch_cb(batch_out)
                except Exception:
                    pass
            if paced and tun is not None:
                if getattr(tun, "rate_limit_hits", 0) > rl_before:
                    pace_s = min(pace_s * 2.0, 6.0)
                else:
                    pace_s = max(0.65, pace_s * 0.85)
        return [r for r in results_opt if r is not None]

    def list_signatures_batch(
        self,
        addresses: list[str],
        limit_total: Optional[int] = None,
    ) -> dict[str, list[dict[str, Any]]]:
        """Fetch getSignaturesForAddress for multiple addresses in a single JSON-RPC batch."""
        if not addresses:
            return {}
        tun = getattr(self, "tun", None)
        page_limit = 1000 if limit_total is None else min(1000, limit_total)
        if tun is None or not hasattr(tun, "rpc_batch_call"):
            return {addr: self.list_all_signatures(limit_total=limit_total, address=addr) for addr in addresses}
        calls = [
            ("getSignaturesForAddress", [addr, {"limit": page_limit, "commitment": "confirmed"}])
            for addr in addresses
        ]
        raw_pages = tun.rpc_batch_call(calls)
        out: dict[str, list[dict[str, Any]]] = {}
        for addr, page in zip(addresses, raw_pages):
            rows = list(page) if isinstance(page, list) else []
            # If this address had a full page and needs pagination, fetch remaining pages
            if len(rows) >= page_limit and (limit_total is None or len(rows) < limit_total):
                rows = self.list_all_signatures(limit_total=limit_total, address=addr)
            out[addr] = rows
        return out

    def list_all_signatures(
        self,
        limit_total: Optional[int] = None,
        stop_before: Optional[set[str]] = None,
        address: Optional[str] = None,
    ) -> list[dict[str, Any]]:
        """Paginate getSignaturesForAddress with the before cursor until history ends or limit/stop_before is hit."""
        all_sigs: list[dict[str, Any]] = []
        before: Optional[str] = None
        while limit_total is None or len(all_sigs) < limit_total:
            page_limit = 1000 if limit_total is None else min(1000, limit_total - len(all_sigs))
            opts: dict[str, Any] = {"limit": page_limit, "commitment": "confirmed"}
            if before:
                opts["before"] = before
            target_addr = address or self.keypair.pubkey_b58
            batch = self._rpc("getSignaturesForAddress", [target_addr, opts])
            if not batch:
                break
            hit_known = False
            if stop_before:
                for item in batch:
                    if item.get("signature") in stop_before:
                        hit_known = True
                        break
                    all_sigs.append(item)
            else:
                all_sigs.extend(batch)
            if hit_known or len(batch) < page_limit:
                break
            before = batch[-1]["signature"]
        return all_sigs
