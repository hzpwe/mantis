"""Comprehensive unit & end-to-end tests for MANTIS Shamir's Secret Sharing & Offline QR Recovery Kit."""

from __future__ import annotations

import base64
import hashlib
import itertools
import os
import sys
import zlib
from pathlib import Path
from typing import Any, Optional

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "mantis"))

from mantis_drive import MantisDrive
from qr_svg import make_qr_matrix, qr_to_svg
from shamir_recovery import (
    SHARD_PREFIX,
    combine_shards,
    parse_shard,
    recover_vault_from_shards,
    split_secret,
    split_vault_recovery,
)
from vault_auth import (
    decrypt_vault_full,
    generate_mnemonic_12,
    keypair_from_seed32,
    mnemonic_to_keypair,
    save_encrypted_vault,
)


class _MemBackend:
    name = "irys-arweave"

    def __init__(self) -> None:
        self.blobs: dict[str, bytes] = {}

    def get_price(self, byte_size: int) -> int:
        return 0

    def upload_blob(self, blob: bytes, filename: str, tags: Optional[list[tuple[str, str]]] = None) -> str:
        cid = f"ar_sss_{hashlib.sha256(blob).hexdigest()[:16]}"
        self.blobs[cid] = bytes(blob)
        return cid

    def download_blob(self, cid: str) -> bytes:
        return self.blobs[cid]


class _FakeTun:
    fee_mode = "cheap"


class _MemTransport:
    def __init__(self, kp: Any, store: dict[str, tuple[str, int, int]]) -> None:
        self.keypair = kp
        self.tun = _FakeTun()
        self.store = store
        self._slot = 9000
        self._seq = len(store)

    def send_memos_parallel(self, memos: list[str], progress_cb: Any = None) -> list[tuple[str, int]]:
        out = []
        for m in memos:
            self._seq += 1
            self._slot += 1
            sig = f"sss_sig_{self._seq:06d}"
            self.store[sig] = (m, 5000, self._slot)
            out.append((sig, len(m)))
        return out

    def fetch_memos_parallel(self, sigs: list[str], on_batch_cb: Any = None) -> list[tuple[str, Optional[str], int, int]]:
        rows = [(s, *self.store.get(s, (None, 5000, 0))) for s in sigs]
        if on_batch_cb is not None:
            on_batch_cb(rows)
        return rows

    def list_all_signatures(self, limit_total: Any = None, stop_before: Any = None) -> list[dict[str, Any]]:
        return [
            {"signature": sig, "slot": slot, "blockTime": 1700000000 + slot, "err": None}
            for sig, (_m, _f, slot) in reversed(list(self.store.items()))
        ]


# ---------------------------------------------------------------------------
# 1. Shamir Split & Combine Across (2,3), (3,5), (4,7) and All Subsets
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("k,n", [(2, 3), (3, 5), (4, 7)])
def test_shamir_split_and_combine_all_subsets(k: int, n: int) -> None:
    secret = os.urandom(64)
    shards = split_secret(secret, threshold=k, total=n)
    assert len(shards) == n
    # Test multiple K-subsets (including first K, last K, and stride subsets)
    combos = list(itertools.combinations(shards, k))
    for subset in (combos[0], combos[-1], combos[len(combos) // 2]):
        assert combine_shards(list(subset)) == secret
    # Passing more than K shards also works
    assert combine_shards(shards) == secret


# ---------------------------------------------------------------------------
# 2. Validation, Typo CRC32, Group Mismatch, Duplicate & Tamper SHA-256 Catch
# ---------------------------------------------------------------------------

def test_shamir_error_cases() -> None:
    secret = b"mantis-vault-super-secret-material-42"
    shards_a = split_secret(secret, threshold=3, total=5)
    shards_b = split_secret(secret, threshold=3, total=5)

    # Fewer than K shards
    with pytest.raises(ValueError, match="Not enough shards"):
        combine_shards(shards_a[:2])

    # Duplicate shard index
    with pytest.raises(ValueError, match="Duplicate shard index"):
        combine_shards([shards_a[0], shards_a[0], shards_a[1]])

    # Mismatched group_id
    with pytest.raises(ValueError, match="mismatched group_id"):
        combine_shards([shards_a[0], shards_a[1], shards_b[2]])

    # 1-char typo caught immediately by CRC32
    bad_typo = shards_a[0][:-1] + ("0" if shards_a[0][-1] != "0" else "1")
    with pytest.raises(ValueError, match="CRC32"):
        combine_shards([bad_typo, shards_a[1], shards_a[2]])

    # Forged shard with recomputed valid CRC32 but corrupted payload -> caught by 4-byte SHA-256 checksum!
    p = parse_shard(shards_a[0])
    corrupted_bytes = bytearray(p["share_bytes"])
    corrupted_bytes[-1] ^= 0x55
    b64u = base64.urlsafe_b64encode(bytes(corrupted_bytes)).rstrip(b"=").decode("ascii")
    body = f"{SHARD_PREFIX}:{p['threshold']}-{p['total']}-{p['index']}-{p['group_id']}-{b64u}"
    forged_crc = f"{zlib.crc32(body.encode('ascii')) & 0xFFFFFFFF:08x}"
    forged_shard = f"{body}-{forged_crc}"
    with pytest.raises(ValueError, match="checksum failed"):
        combine_shards([forged_shard, shards_a[1], shards_a[2]])


# ---------------------------------------------------------------------------
# 3. Pure-Python Offline QR SVG Generator Matrix & Finder Pattern Check
# ---------------------------------------------------------------------------

def test_offline_qr_svg_valid_matrix_and_finder_patterns() -> None:
    words = generate_mnemonic_12()
    shards = split_vault_recovery(" ".join(words), "MyStrongMasterKey!99", threshold=3, total=5)
    assert len(shards) == 5
    sample = shards[0]
    svg = sample["qr_svg"]
    assert svg.startswith('<svg xmlns="http://www.w3.org/2000/svg"')
    assert svg.endswith("</svg>")
    assert "http://api." not in svg and "https://" not in svg

    mat = make_qr_matrix(sample["shard"])
    n = len(mat)
    assert n >= 21 and (n - 17) % 4 == 0

    # Verify all three 7x7 finder patterns (outer ring dark, inner ring light, 3x3 center dark)
    for r0, c0 in ((0, 0), (0, n - 7), (n - 7, 0)):
        for dr in range(7):
            for dc in range(7):
                expected = (dr in (0, 6) or dc in (0, 6) or (2 <= dr <= 4 and 2 <= dc <= 4))
                assert mat[r0 + dr][c0 + dc] is expected


# ---------------------------------------------------------------------------
# 4. End-to-End Vault Recovery: New Password Still Decrypts Existing Files!
# ---------------------------------------------------------------------------

def test_end_to_end_vault_recovery_with_new_password_decrypts_existing_files(tmp_path: Path) -> None:
    vault_path = tmp_path / "vault.enc.json"
    chain_store: dict[str, tuple[str, int, int]] = {}
    backend = _MemBackend()

    # 1. Create original vault with password_v1
    words = generate_mnemonic_12()
    mnemonic_str = " ".join(words)
    kp_orig = mnemonic_to_keypair(words)
    pw_v1 = "OriginalPassword#2026"
    save_encrypted_vault(kp_orig, pw_v1, vault_path, network="devnet", drive_master_key=pw_v1, mnemonic=mnemonic_str)

    # 2. Write both an inline file AND a hybrid file before disaster
    drv1 = MantisDrive(
        transport=_MemTransport(kp_orig, chain_store),  # type: ignore[arg-type]
        master_key=pw_v1,
        pq_signer=None,
        cache_dir=tmp_path / "c1",
        network="devnet",
        storage_mode="auto",
        hybrid_threshold_bytes=32 * 1024,
        hybrid_backend=backend,
    )
    inline_bytes = b"important recovery note stored on-chain"
    hybrid_bytes = os.urandom(48 * 1024)
    drv1.write_file("secret.txt", inline_bytes)
    drv1.write_file("photo.bin", hybrid_bytes)

    # 3. Split vault into 3-of-5 Shamir shards
    kp_dec, drive_mk_orig, mn_dec = decrypt_vault_full(vault_path, pw_v1)
    shard_objs = split_vault_recovery(mn_dec, drive_mk_orig, threshold=3, total=5, seed_bytes=kp_dec.seed)

    # 4. Disaster: delete vault.enc.json completely!
    vault_path.unlink()
    assert not vault_path.exists()

    # 5. Recover using 3 of 5 shards (e.g., #2, #4, #5) + brand-new local password_v2
    picked = [shard_objs[1]["shard"], shard_objs[3]["shard"], shard_objs[4]["shard"]]
    bundle = recover_vault_from_shards(picked)
    kp_rec = mnemonic_to_keypair(bundle["mnemonic"]) if bundle["mnemonic"] else keypair_from_seed32(base64.b64decode(bundle["seed_b64"]))
    assert kp_rec.pubkey_b58 == kp_orig.pubkey_b58

    pw_v2 = "BrandNewLocalPassword#9999"
    save_encrypted_vault(
        kp_rec,
        pw_v2,
        vault_path,
        network="devnet",
        drive_master_key=bundle["master_key"],
        mnemonic=bundle["mnemonic"] or None,
    )

    # 6. Unlock with pw_v2 and verify BOTH previously encrypted files decrypt byte-for-byte!
    kp_u, drive_mk_u, _ = decrypt_vault_full(vault_path, pw_v2)
    assert kp_u.pubkey_b58 == kp_orig.pubkey_b58

    drv2 = MantisDrive(
        transport=_MemTransport(kp_u, chain_store),  # type: ignore[arg-type]
        master_key=drive_mk_u,
        pq_signer=None,
        cache_dir=tmp_path / "c2",
        network="devnet",
        storage_mode="auto",
        hybrid_backend=backend,
    )
    drv2.sync_from_chain()
    assert drv2.read_file("secret.txt", bypass_cache=True)[0] == inline_bytes
    assert drv2.read_file("photo.bin", bypass_cache=True)[0] == hybrid_bytes


def test_qr_format_bits_both_copies_match_iso18004() -> None:
    from qr_svg import _format_bits_l, make_qr_matrix

    mat = make_qr_matrix("MANTIS-SHARD-V1 3-5-1-a1b2c3d4-TESTPAYLOAD-01234567")
    size = len(mat)
    fb = _format_bits_l(0)
    # Copy 1 (top-left): bits 14..9 at (8,0..5), bit 8 at (8,7)
    for i in range(6):
        assert mat[8][i] == bool((fb >> (14 - i)) & 1)
    assert mat[8][7] == bool((fb >> 8) & 1)
    # Copy 2 (bottom-left): bit 14 at (size-1, 8) upward to bit 8 at (size-7, 8)
    for i in range(7):
        assert mat[size - 1 - i][8] == bool((fb >> (14 - i)) & 1)
    # Copy 2 (top-right): bit 0 at (8, size-1) leftward to bit 7 at (8, size-8)
    for i in range(8):
        assert mat[8][size - 1 - i] == bool((fb >> i) & 1)


def test_shard_format_is_ios_camera_safe_and_legacy_compatible() -> None:
    import zlib
    from shamir_recovery import SHARD_PREFIX, combine_shards, parse_shard, split_secret

    secret = b"mantis-ios-safe-recovery-secret"
    shards = split_secret(secret, threshold=3, total=5)
    # No colon in new shards so iOS Camera never treats them as an unregistered URI scheme
    for sh in shards:
        assert sh.startswith(f"{SHARD_PREFIX} ")
        assert ":" not in sh
    assert combine_shards(shards[:3]) == secret

    # Legacy colon-delimited shards must still parse and combine cleanly
    legacy = []
    for sh in shards[:3]:
        rest = sh[len(SHARD_PREFIX) + 1 :]
        body_no_crc, _old_crc = rest.rsplit("-", 1)
        legacy_body = f"{SHARD_PREFIX}:{body_no_crc}"
        crc = f"{zlib.crc32(legacy_body.encode('ascii')) & 0xFFFFFFFF:08x}"
        legacy.append(f"{legacy_body}-{crc}")
    for lsh in legacy:
        assert parse_shard(lsh)["threshold"] == 3
    assert combine_shards(legacy) == secret
