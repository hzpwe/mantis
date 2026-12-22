"""Tests for MANTIS In-Memory Metadata Scrubber (Feature 2)."""

from __future__ import annotations

import struct
import sys
import zlib
from pathlib import Path
from unittest.mock import MagicMock

REPO_ROOT = Path(__file__).resolve().parent.parent
MANTIS_DIR = REPO_ROOT / "mantis"
if str(MANTIS_DIR) not in sys.path:
    sys.path.insert(0, str(MANTIS_DIR))

from mantis_drive import MantisDrive
from metadata_scrubber import scrub_metadata_bytes
from privacy import PrivacyState, set_active_privacy
from vault_auth import derive_drive_master_key, generate_mnemonic_12, mnemonic_to_keypair


def _make_sample_jpeg_with_exif() -> bytes:
    # Minimal valid JPEG structure: SOI + APP0 + APP1(EXIF/GPS) + COM + SOS(scan) + EOI
    app0_body = b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    app0 = b"\xff\xe0" + struct.pack(">H", len(app0_body) + 2) + app0_body
    exif_body = b"Exif\x00\x00GPS:55.0598N,10.6067E;Camera:iPhone17Pro"
    app1 = b"\xff\xe1" + struct.pack(">H", len(exif_body) + 2) + exif_body
    com_body = b"Captured at home address"
    com = b"\xff\xfe" + struct.pack(">H", len(com_body) + 2) + com_body
    sos = b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00\x11\x22\x33\x44\xff\xd9"
    return b"\xff\xd8" + app0 + app1 + com + sos


def _png_chunk(ctype: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)


def _make_sample_png_with_meta() -> bytes:
    sig = b"\x89PNG\r\n\x1a\n"
    ihdr = _png_chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
    text = _png_chunk(b"tEXt", b"Author\x00Alexey Bosenko")
    exif = _png_chunk(b"eXIf", b"MM\x00*GPS_LAT_55_0598")
    idat = _png_chunk(b"IDAT", zlib.compress(b"\x00\xff\x00\x00"))
    iend = _png_chunk(b"IEND", b"")
    return sig + ihdr + text + exif + idat + iend


def _make_sample_pdf_with_meta() -> bytes:
    return (
        b"%PDF-1.4\n"
        b"1 0 obj << /Author (Alexey Bosenko) /Creator (Microsoft Word) /Producer (macOS Quartz) >> endobj\n"
        b"2 0 obj << /Type /Metadata >> stream\n"
        b"<?xpacket begin='' id='W5M0MpCehiHzreSzNTczkc9d'?><x:xmpmeta>SecretAuthor</x:xmpmeta><?xpacket end='w'?>\n"
        b"endstream endobj\n"
        b"%%EOF\n"
    )


def test_jpeg_exif_gps_and_comment_stripped_losslessly() -> None:
    raw = _make_sample_jpeg_with_exif()
    cleaned, res = scrub_metadata_bytes("photo.jpg", raw)
    assert res.scrubbed is True
    assert res.file_type == "jpeg"
    assert res.bytes_removed > 0
    assert cleaned.startswith(b"\xff\xd8")
    assert cleaned.endswith(b"\xff\xd9")
    assert b"GPS:55.0598N" not in cleaned
    assert b"iPhone17Pro" not in cleaned
    assert b"Captured at home address" not in cleaned
    assert b"JFIF" in cleaned  # APP0 preserved!


def test_png_text_and_exif_chunks_stripped_preserving_image() -> None:
    raw = _make_sample_png_with_meta()
    cleaned, res = scrub_metadata_bytes("shot.png", raw)
    assert res.scrubbed is True
    assert res.file_type == "png"
    assert res.bytes_removed > 0
    assert b"Alexey Bosenko" not in cleaned
    assert b"GPS_LAT_55_0598" not in cleaned
    assert b"IHDR" in cleaned and b"IDAT" in cleaned and b"IEND" in cleaned


def test_pdf_author_creator_and_xmp_blanked_preserving_length() -> None:
    raw = _make_sample_pdf_with_meta()
    cleaned, res = scrub_metadata_bytes("contract.pdf", raw)
    assert res.scrubbed is True
    assert res.file_type == "pdf"
    assert len(cleaned) == len(raw)  # Length-preserving so xref offsets stay 100% valid!
    assert b"Alexey Bosenko" not in cleaned
    assert b"Microsoft Word" not in cleaned
    assert b"SecretAuthor" not in cleaned
    assert cleaned.startswith(b"%PDF-1.4") and cleaned.endswith(b"%%EOF\n")


def test_write_file_respects_strip_metadata_toggle(tmp_path: Path) -> None:
    kp = mnemonic_to_keypair(generate_mnemonic_12())
    tx_store: dict[str, tuple[str, str, int, int]] = {}
    n = [0]

    class _SimTr:
        def __init__(self, keypair):
            self.keypair = keypair
            self.tun = MagicMock(fee_mode="cheap")

        def send_memos_parallel(self, memos, progress_cb=None):
            out = []
            for m in memos:
                n[0] += 1
                sig = f"MetaSig{n[0]}"
                tx_store[sig] = (sig, m, 5000, 7000 + n[0])
                out.append((sig, len(m)))
            return out

        def fetch_memos_parallel(self, sigs, on_batch_cb=None):
            return [tx_store[s] for s in sigs if s in tx_store]

    drv = MantisDrive(_SimTr(kp), derive_drive_master_key(kp.seed), pq_signer=None, cache_dir=tmp_path, network="devnet")
    raw_jpg = _make_sample_jpeg_with_exif()
    try:
        # 1. strip_metadata=True -> strips EXIF/GPS before encrypting!
        set_active_privacy(PrivacyState({"strip_metadata": True, "burner_wallets_enabled": False}))
        m_on = drv.write_file("clean.jpg", raw_jpg, storage_mode="inline")
        assert m_on.metadata_stripped is True
        assert m_on.metadata_bytes_removed > 0
        dec_on, _ = drv.read_file("clean.jpg", bypass_cache=True)
        assert b"GPS:55.0598N" not in dec_on

        # 2. strip_metadata=False -> preserves exact original bytes!
        set_active_privacy(PrivacyState({"strip_metadata": False, "burner_wallets_enabled": False}))
        m_off = drv.write_file("raw.jpg", raw_jpg, storage_mode="inline")
        assert m_off.metadata_stripped is False
        assert m_off.metadata_bytes_removed == 0
        dec_off, _ = drv.read_file("raw.jpg", bypass_cache=True)
        assert dec_off == raw_jpg
    finally:
        set_active_privacy(PrivacyState())
