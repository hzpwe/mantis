"""MANTIS v0.4 StealthKEM × Zcash: round-trip, unlinkability, ZIP-321, trial-scan isolation."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
MANTIS_DIR = ROOT / "mantis"
if str(MANTIS_DIR) not in sys.path:
    sys.path.insert(0, str(MANTIS_DIR))

from pq_signer import find_pq_binary
from stealthkem import (
    ADDR_BYTES,
    StealthKemError,
    decapsulate,
    derive_viewing_key,
    encode_payload,
    encapsulate,
    fresh_seed,
    keygen,
    linkability_percent,
    mint_address,
    open_envelope,
    pack_skem_bundle,
    seal_envelope,
    trial_scan,
    unseal_envelope,
)
from zip321 import Zip321Error, build_zip321_uri, parse_zip321_uri


def _ensure_pq_helper() -> Path:
    exe = "mantis-pq.exe" if sys.platform == "win32" else "mantis-pq"
    release = ROOT / "pq-helper" / "target" / "release" / exe
    if not release.is_file():
        subprocess.run(
            ["cargo", "build", "--release"],
            cwd=str(ROOT / "pq-helper"),
            check=True,
        )
    found = find_pq_binary()
    assert found is not None and found.is_file(), "pq-helper release binary missing"
    return found


@pytest.fixture(scope="module", autouse=True)
def _built_helper():
    _ensure_pq_helper()


def test_stealthkem_round_trip_1584_bytes():
    info = keygen()
    dk = bytes.fromhex(info["dk_hex"])
    minted = mint_address(dk)
    addr = bytes.fromhex(minted["addr_hex"])
    assert len(addr) == ADDR_BYTES == 1584
    mu = fresh_seed()
    enc = encapsulate(addr, mu)
    ct = bytes.fromhex(enc["ct_hex"])
    assert len(ct) == 1584
    opened = decapsulate(dk, ct)
    assert opened["matched"] is True
    assert opened["mu_hex"] == mu.hex()
    assert opened["k_hex"] == enc["k_hex"]


def test_stealthkem_unlinkable_addresses_and_wrong_key():
    dk = bytes.fromhex(keygen()["dk_hex"])
    other = bytes.fromhex(keygen()["dk_hex"])
    addrs = [bytes.fromhex(mint_address(dk)["addr_hex"]) for _ in range(4)]
    assert len({a.hex() for a in addrs}) == 4
    assert linkability_percent(addrs) < 2.0
    mu = fresh_seed()
    enc = encapsulate(addrs[0], mu)
    ct = bytes.fromhex(enc["ct_hex"])
    assert decapsulate(dk, ct)["matched"] is True
    rejected = decapsulate(other, ct)
    assert rejected.get("matched") is False


def test_zip321_uri_validation_and_encoding():
    ua = "u1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"
    uri = build_zip321_uri(ua, amount="0.25", memo="skem-envelope")
    assert uri.startswith("zcash:" + ua + "?")
    assert "amount=0.25" in uri
    assert "memo=" in uri
    parsed = parse_zip321_uri(uri)
    assert parsed["address"] == ua
    assert parsed["amount"] == "0.25"
    assert parsed["memo"] == "skem-envelope"
    t1 = "t1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLbs"
    t_uri = build_zip321_uri(t1, amount="0.10")
    assert t_uri.startswith("zcash:" + t1)
    assert parse_zip321_uri(t_uri)["address"] == t1
    with pytest.raises(Zip321Error):
        build_zip321_uri("t1notunified", amount="0.25")
    with pytest.raises(Zip321Error):
        build_zip321_uri(ua, amount="0.123456789")
    with pytest.raises(Zip321Error):
        parse_zip321_uri("zcash://u1qqqq")
    with pytest.raises(Zip321Error):
        parse_zip321_uri("bitcoin:u1qqqq")


def test_trial_scan_isolates_own_packets_from_decoys():
    dk = bytes.fromhex(keygen()["dk_hex"])
    addr = bytes.fromhex(mint_address(dk)["addr_hex"])
    own_cts = []
    for _ in range(2):
        mu = fresh_seed()
        own_cts.append(bytes.fromhex(encapsulate(addr, mu)["ct_hex"]))
    decoys = [bytes([i + 3]) * 1584 for i in range(6)]
    packets = [decoys[0], own_cts[0], decoys[1], decoys[2], own_cts[1], decoys[3], decoys[4], decoys[5]]
    scan = trial_scan(dk, packets)
    assert scan["ok"] is True
    assert scan["native_rust"] is True
    assert scan["packets"] == 8
    assert scan["matched"] == 2
    matched_idx = sorted(m["index"] for m in scan["matches"])
    assert matched_idx == [1, 4]
    assert float(scan["scan_ms"]) >= 0.0


def test_sealed_zip321_envelope_opens_only_for_owner():
    dk = bytes.fromhex(keygen()["dk_hex"])
    other = bytes.fromhex(keygen()["dk_hex"])
    addr = bytes.fromhex(mint_address(dk)["addr_hex"])
    uri = build_zip321_uri(
        "u1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
        amount="0.25",
        memo="skem-envelope",
    )
    sealed = seal_envelope(addr, uri.encode("utf-8"))
    blob = bytes.fromhex(sealed["envelope_hex"])
    assert sealed["kem_bytes"] == 1584
    assert open_envelope(dk, blob) == uri.encode("utf-8")
    assert open_envelope(other, blob) is None


def test_viewing_key_derivation_is_stable_and_rotatable():
    mk = b"11" * 32
    a = derive_viewing_key(mk, 0)
    b = derive_viewing_key(mk, 0)
    c = derive_viewing_key(mk, 1)
    assert a == b
    assert a != c
    assert len(a) == 32


def test_panel_exposes_v04_modals_and_endpoints():
    html = (ROOT / "mantis" / "panel.html").read_text(encoding="utf-8")
    assert "STEALTHKEM × ZCASH" in html
    assert "PRIVACY SHIELD // v0.4" in html
    # The outside size comparison was removed from Privacy Shield on request.
    assert "BONSAI" not in html.upper()
    assert "7,812 B" not in html
    assert "4.93× SMALLER" not in html
    for doc in ("README.md", "docs/USER-GUIDE.md"):
        assert "bonsai" not in (ROOT / doc).read_text(encoding="utf-8").lower()
    assert 'id="btn-stealthkem"' in html
    assert "ZCASH × STEALTHKEM" in html
    assert "ZCASH · STEALTH" in html
    assert 'id="skem-file-input"' in html
    assert "vault_blueprint.pdf" not in html
    assert "SEND FILE" in html and "OPEN .SKEM" in html and "MY ADDRESS" in html
    assert "SEAL &amp; SAVE .SKEM FILE" in html
    assert "Attach ZEC Payment Request" in html
    assert "+ MINT NEW ADDRESS" in html
    assert "⚙ ADVANCED" in html
    assert "COPY FILE (CTRL+V IN TELEGRAM)" in html
    assert "OPEN IN FOLDER" in html
    assert "SEND VIA SOLANA" in html
    assert "ZCASH · SKEM" in html
    assert 'id="skem-adv-toggle"' in html
    assert 'id="skem-pay-toggle"' in html
    server = (ROOT / "mantis" / "mantis_panel_server.py").read_text(encoding="utf-8")
    for path in (
        "/api/stealth/status",
        "/api/stealth/mint",
        "/api/stealth/seal",
        "/api/stealth/scan",
        "/api/stealth/zip321",
        "/api/stealth/unseal",
        "/api/stealth/rotate",
        "/api/stealth/copy-file",
        "/api/stealth/reveal-file",
        "/api/stealth/send-via-solana",
        "/api/stealth/unseal-share",
    ):
        assert path in server


def test_skem_binary_file_round_trip_and_wrong_key():
    dk = bytes.fromhex(keygen()["dk_hex"])
    other = bytes.fromhex(keygen()["dk_hex"])
    addr = bytes.fromhex(mint_address(dk)["addr_hex"])
    original = b"\x00\x01MANTIS-SKEM-FILE\xff\xfe" + bytes(range(256)) + os.urandom(64)
    payload = encode_payload(
        uri="zcash:u1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq?amount=0.25",
        amount="0.25",
        address="u1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
        filename="vault_payload.bin",
        file_bytes=original,
    )
    sealed = seal_envelope(addr, payload)
    bundle = pack_skem_bundle(sealed).encode("utf-8")
    opened = unseal_envelope(dk, bundle)
    assert opened["verified"] is True
    assert opened["filename"] == "vault_payload.bin"
    assert opened["size"] == len(original)
    assert opened["file_bytes"] == original
    assert opened["amount"] == "0.25"
    raw_blob = bytes.fromhex(sealed["envelope_hex"])
    opened_bin = unseal_envelope(dk, raw_blob)
    assert opened_bin["file_bytes"] == original
    with pytest.raises(StealthKemError):
        unseal_envelope(other, bundle)
