#!/usr/bin/env python3
"""MANTIS-DISK CLI: mount FUSE drive, put/get/ls/rm/wipe, and inspect raw on-chain txs."""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
from pathlib import Path

from crypto_engine import DEFAULT_SECTOR_SIZE
from mantis_drive import MantisDrive
from solana_transport import LAMPORTS_PER_SOL, Keypair, SolanaDevnetTransport

DEFAULT_KEYPAIR = Path(__file__).resolve().parent / "devnet-keypair.json"
DEFAULT_MOUNT = os.environ.get("MANTIS_MOUNT", os.path.expanduser("~/mantis-D"))


def make_drive(args: argparse.Namespace) -> MantisDrive:
    kp = Keypair.load_or_create(Path(args.keypair))
    rpc_url = args.rpc or os.environ.get("MANTIS_RPC_URL") or None
    tr = SolanaDevnetTransport(kp, rpc_url=rpc_url)
    return MantisDrive(tr, args.master_key, sector_size=args.sector_size)


def main() -> int:
    p = argparse.ArgumentParser(description="MANTIS-DISK Solana Virtual Drive Prototype")
    p.add_argument("--keypair", default=str(DEFAULT_KEYPAIR))
    p.add_argument("--master-key", default="mantis-devnet-prototype-key-2026")
    p.add_argument("--network", choices=["devnet", "mainnet"], default=None, help="Solana cluster (default devnet, or MANTIS_NETWORK)")
    p.add_argument("--rpc", default=None, help="Override RPC URL (e.g. http://127.0.0.1:8899)")
    p.add_argument("--sector-size", type=int, default=DEFAULT_SECTOR_SIZE)

    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("info")
    sub.add_parser("airdrop").add_argument("--sol", type=float, default=0.5)
    sub.add_parser("ls")
    put_p = sub.add_parser("put")
    put_p.add_argument("local_path")
    put_p.add_argument("--name", default=None)
    get_p = sub.add_parser("get")
    get_p.add_argument("remote_name")
    get_p.add_argument("out_path")
    rm_p = sub.add_parser("rm")
    rm_p.add_argument("remote_name")
    insp_p = sub.add_parser("inspect-tx")
    insp_p.add_argument("signature")
    mnt_p = sub.add_parser("mount")
    mnt_p.add_argument("--mountpoint", default=DEFAULT_MOUNT)

    args = p.parse_args()
    if args.network:
        os.environ["MANTIS_NETWORK"] = args.network
    drive = make_drive(args)

    if args.cmd == "info":
        bal = drive.transport.get_balance()
        print(f"Pubkey:  {drive.transport.keypair.pubkey_b58}")
        print(f"RPC:     {drive.transport.rpc_label}")
        print(f"Balance: {bal / LAMPORTS_PER_SOL:.6f} SOL ({bal} lamports)")
        return 0

    if args.cmd == "airdrop":
        sig = drive.transport.request_airdrop(args.sol)
        print(f"Airdrop OK: {sig} | Balance: {drive.transport.get_balance() / LAMPORTS_PER_SOL:.6f} SOL")
        return 0

    if args.cmd == "ls":
        drive.sync_from_chain()
        files = drive.list_files()
        if not files:
            print("(empty)")
        for name, meta in sorted(files.items()):
            print(f"{name:32s} {meta['size']:8d} B  sectors={len(meta['sectors'])}  sha256={meta['sha256'][:12]}...")
        return 0

    if args.cmd == "put":
        drive.sync_from_chain()
        src = Path(args.local_path)
        data = src.read_bytes()
        name = args.name or src.name
        m = drive.write_file(name, data)
        print(
            f"WROTE {name} ({m.file_bytes} B) in {m.elapsed_s:.2f}s | "
            f"txs={m.total_txs} ({m.sector_txs} sectors + 1 manifest) | "
            f"fee={m.total_fee_lamports} lamports ({m.fee_sol:.6f} SOL)"
        )
        for s in m.tx_signatures[:3]:
            print(f"  tx: {s}")
        return 0

    if args.cmd == "get":
        drive.sync_from_chain()
        data, m = drive.read_file(args.remote_name, bypass_cache=True)
        Path(args.out_path).write_bytes(data)
        print(
            f"READ {args.remote_name} ({len(data)} B) in {m.elapsed_s:.2f}s | "
            f"sectors={m.sector_txs} | sha256={hashlib.sha256(data).hexdigest()}"
        )
        return 0

    if args.cmd == "rm":
        drive.sync_from_chain()
        m = drive.delete_file(args.remote_name)
        print(
            f"DELETED {args.remote_name} in {m.elapsed_s:.2f}s | "
            f"tx={m.tx_signatures[0]} | fee={m.total_fee_lamports} lamports"
        )
        return 0

    if args.cmd == "inspect-tx":
        memo, fee, slot = drive.transport.get_transaction_memo_and_fee(args.signature)
        print(f"slot={slot} fee={fee} lamports memo_len={len(memo or '')}")
        print(f"raw_memo={memo}")
        return 0

    if args.cmd == "mount":
        from fuse_mount import mount_drive
        print(f"Mounting MANTIS-DISK at {args.mountpoint} (Ctrl+C to unmount)...")
        mount_drive(drive, args.mountpoint, foreground=True)
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
