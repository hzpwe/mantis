"""MANTIS In-Memory Metadata Scrubber: lossless EXIF/GPS/XMP/Author stripping strictly in RAM."""

from __future__ import annotations

import io
import re
import struct
import xml.etree.ElementTree as ET
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

_JPEG_STRIP_MARKERS = {
    0xE1: "APP1(EXIF/GPS/XMP)",
    0xE2: "APP2(ICC/FPXR)",
    0xEC: "APP12",
    0xED: "APP13(IPTC/Photoshop)",
    0xEE: "APP14(Adobe)",
    0xFE: "COM(Comment)",
}

_PNG_SIG = b"\x89PNG\r\n\x1a\n"
_PNG_STRIP_CHUNKS = {b"eXIf", b"tEXt", b"iTXt", b"zTXt", b"tIME"}

_PDF_META_KEYS = (
    b"/Author",
    b"/Creator",
    b"/Producer",
    b"/Title",
    b"/Subject",
    b"/Keywords",
    b"/CreationDate",
    b"/ModDate",
)


@dataclass
class ScrubResult:
    scrubbed: bool = False
    file_type: str = "other"
    bytes_removed: int = 0
    fields_removed: list[str] = field(default_factory=list)
    status: str = "clean"
    warning: Optional[str] = None


def _scrub_jpeg(data: bytes) -> tuple[bytes, ScrubResult]:
    if len(data) < 4 or data[:2] != b"\xff\xd8":
        return data, ScrubResult(False, "jpeg", 0, [])
    out = bytearray(b"\xff\xd8")
    pos = 2
    n = len(data)
    removed_bytes = 0
    removed_fields: list[str] = []

    while pos < n:
        if data[pos] != 0xFF:
            # Unexpected non-marker byte before SOS -> fail-safe return original
            return data, ScrubResult(False, "jpeg", 0, [])
        # Skip fill 0xFF bytes
        while pos < n and data[pos] == 0xFF:
            pos += 1
        if pos >= n:
            return data, ScrubResult(False, "jpeg", 0, [])
        marker = data[pos]
        pos += 1

        # EOI
        if marker == 0xD9:
            out.extend(b"\xff\xd9")
            break
        # Standalone markers (RST0..RST7, TEM, SOI)
        if marker == 0x01 or (0xD0 <= marker <= 0xD8):
            out.extend(bytes([0xFF, marker]))
            continue
        # SOS: copy SOS header + rest of scan data verbatim until EOF
        if marker == 0xDA:
            out.extend(bytes([0xFF, marker]))
            out.extend(data[pos:])
            break

        if pos + 2 > n:
            return data, ScrubResult(False, "jpeg", 0, [])
        seg_len = struct.unpack(">H", data[pos : pos + 2])[0]
        if seg_len < 2 or pos + seg_len > n:
            return data, ScrubResult(False, "jpeg", 0, [])

        seg_end = pos + seg_len
        if marker in _JPEG_STRIP_MARKERS:
            removed_bytes += 2 + seg_len
            lbl = _JPEG_STRIP_MARKERS[marker]
            if lbl not in removed_fields:
                removed_fields.append(lbl)
        else:
            out.extend(bytes([0xFF, marker]))
            out.extend(data[pos:seg_end])
        pos = seg_end

    if not removed_fields:
        return data, ScrubResult(False, "jpeg", 0, [])
    return bytes(out), ScrubResult(True, "jpeg", removed_bytes, removed_fields, status="scrubbed")


def _scrub_png(data: bytes) -> tuple[bytes, ScrubResult]:
    if len(data) < 8 or data[:8] != _PNG_SIG:
        return data, ScrubResult(False, "png", 0, [])
    out = bytearray(_PNG_SIG)
    pos = 8
    n = len(data)
    removed_bytes = 0
    removed_fields: list[str] = []

    while pos + 12 <= n:
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        ctype = data[pos + 4 : pos + 8]
        chunk_end = pos + 12 + length
        if chunk_end > n:
            return data, ScrubResult(False, "png", 0, [])
        if ctype in _PNG_STRIP_CHUNKS:
            removed_bytes += 12 + length
            lbl = ctype.decode("ascii", errors="replace")
            if lbl not in removed_fields:
                removed_fields.append(lbl)
        else:
            out.extend(data[pos:chunk_end])
        pos = chunk_end
        if ctype == b"IEND":
            if pos < n:
                out.extend(data[pos:])
            break

    if not removed_fields:
        return data, ScrubResult(False, "png", 0, [])
    return bytes(out), ScrubResult(True, "png", removed_bytes, removed_fields, status="scrubbed")


def _scrub_webp(data: bytes) -> tuple[bytes, ScrubResult]:
    if len(data) < 12 or data[:4] != b"RIFF" or data[8:12] != b"WEBP":
        return data, ScrubResult(False, "webp", 0, [])
    body = bytearray(b"WEBP")
    pos = 12
    n = len(data)
    removed_bytes = 0
    removed_fields: list[str] = []
    vp8x_offset: int | None = None

    while pos + 8 <= n:
        fourcc = data[pos : pos + 4]
        chunk_len = struct.unpack("<I", data[pos + 4 : pos + 8])[0]
        padded_len = chunk_len + (chunk_len & 1)
        chunk_end = pos + 8 + padded_len
        if chunk_end > n:
            return data, ScrubResult(False, "webp", 0, [])
        if fourcc in (b"EXIF", b"XMP "):
            removed_bytes += 8 + padded_len
            lbl = fourcc.decode("ascii").strip()
            if lbl not in removed_fields:
                removed_fields.append(lbl)
        else:
            if fourcc == b"VP8X" and chunk_len >= 10:
                vp8x_offset = len(body) + 8
            body.extend(data[pos:chunk_end])
        pos = chunk_end

    if not removed_fields:
        return data, ScrubResult(False, "webp", 0, [])

    # Clear EXIF (bit 3 = 0x08) and XMP (bit 2 = 0x04) flags in VP8X if present
    if vp8x_offset is not None and vp8x_offset < len(body):
        body[vp8x_offset] &= ~(0x08 | 0x04)

    out = b"RIFF" + struct.pack("<I", len(body)) + bytes(body)
    return out, ScrubResult(True, "webp", removed_bytes, removed_fields, status="scrubbed")


def _scrub_pdf(data: bytes) -> tuple[bytes, ScrubResult]:
    """In-place length-preserving PDF metadata blanking so xref byte offsets remain 100% valid."""
    if not data.startswith(b"%PDF-"):
        return data, ScrubResult(False, "pdf", 0, [])
    buf = bytearray(data)
    removed_bytes = 0
    removed_fields: list[str] = []

    # 1. Blank literal string values: /Author (John Doe) -> /Author (        )
    #    and hex string values:      /Author <4A6F686E> -> /Author <20202020>
    for key in _PDF_META_KEYS:
        pat_lit = re.compile(re.escape(key) + rb"\s*\(([^()\\]*(?:\\.[^()\\]*)*)\)")
        for m in pat_lit.finditer(data):
            s, e = m.start(1), m.end(1)
            if e > s and any(b != 0x20 for b in buf[s:e]):
                buf[s:e] = b" " * (e - s)
                removed_bytes += e - s
                lbl = key.decode("ascii")
                if lbl not in removed_fields:
                    removed_fields.append(lbl)

        pat_hex = re.compile(re.escape(key) + rb"\s*<([0-9A-Fa-f\s]+)>")
        for m in pat_hex.finditer(data):
            s, e = m.start(1), m.end(1)
            if e > s and any(b != 0x20 for b in buf[s:e]):
                buf[s:e] = b" " * (e - s)
                removed_bytes += e - s
                lbl = key.decode("ascii")
                if lbl not in removed_fields:
                    removed_fields.append(lbl)

    # 2. Blank uncompressed XMP metadata packets <?xpacket ... <?xpacket end=...?>
    pat_xmp = re.compile(rb"<\?xpacket\b.*?\?>.*?<\?xpacket\s+end=.*?\?>", re.DOTALL)
    for m in pat_xmp.finditer(data):
        s, e = m.start(), m.end()
        if e > s:
            buf[s:e] = b" " * (e - s)
            removed_bytes += e - s
            if "XMP" not in removed_fields:
                removed_fields.append("XMP")

    has_compressed_streams = (
        b"/ObjStm" in data
        or (b"/Metadata" in data and b"/FlateDecode" in data)
        or bool(re.search(rb"/Type\s*/Metadata[^>]{0,400}/Filter\s*(?:\[\s*)?/FlateDecode", data))
    )
    if has_compressed_streams:
        warn = (
            "This PDF contains compressed streams (/ObjStm or FlateDecode). "
            "Top-level metadata fields were checked, but metadata inside compressed PDF streams cannot be stripped without re-encoding."
        )
        if removed_fields:
            return bytes(buf), ScrubResult(
                True,
                "pdf",
                removed_bytes,
                removed_fields,
                status="pdf_compressed_streams_detected",
                warning=warn,
            )
        return data, ScrubResult(
            False,
            "pdf",
            0,
            [],
            status="pdf_compressed_streams_detected",
            warning=warn,
        )

    if not removed_fields:
        return data, ScrubResult(False, "pdf", 0, [], status="clean")
    return bytes(buf), ScrubResult(True, "pdf", removed_bytes, removed_fields, status="scrubbed")



_OOXML_EXTS = {".docx": "docx", ".xlsx": "xlsx", ".pptx": "pptx"}
_OOXML_CORE_STRIP = {
    "creator",
    "lastModifiedBy",
    "title",
    "subject",
    "description",
    "keywords",
    "category",
    "created",
    "modified",
    "lastPrinted",
    "contentStatus",
    "revision",
}
_OOXML_APP_STRIP = {
    "Company",
    "Manager",
    "Application",
    "AppVersion",
    "Template",
    "HyperlinkBase",
}


def _strip_ooxml_xml(xml_bytes: bytes, strip_local_names: set[str]) -> tuple[bytes, list[str]]:
    """Strip sensitive metadata element text from an OOXML XML part while preserving namespaces/structure."""
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return xml_bytes, []
    removed: list[str] = []
    for elem in root.iter():
        tag = elem.tag
        local = tag.split("}", 1)[1] if "}" in tag else tag
        if local in strip_local_names and (elem.text and elem.text.strip()):
            elem.text = ""
            if local not in removed:
                removed.append(local)
    if not removed:
        return xml_bytes, []
    out = ET.tostring(root, encoding="utf-8", xml_declaration=True)
    return out, removed


def _scrub_ooxml(data: bytes, ext: str) -> tuple[bytes, ScrubResult]:
    """Losslessly sanitize docProps/core.xml, docProps/app.xml, and remove docProps/custom.xml in RAM."""
    ftype = _OOXML_EXTS.get(ext, "ooxml")
    src_buf = io.BytesIO(data)
    if not zipfile.is_zipfile(src_buf):
        return data, ScrubResult(False, ftype, 0, [], status="clean")
    src_buf.seek(0)
    out_buf = io.BytesIO()
    removed_fields: list[str] = []
    removed_bytes = 0
    modified = False

    with zipfile.ZipFile(src_buf, "r") as zin, zipfile.ZipFile(out_buf, "w") as zout:
        for info in zin.infolist():
            name_low = info.filename.lower()
            raw_item = zin.read(info.filename)
            if name_low == "docprops/custom.xml":
                modified = True
                removed_bytes += len(raw_item)
                if "custom.xml" not in removed_fields:
                    removed_fields.append("custom.xml")
                continue
            elif name_low == "docprops/core.xml":
                cleaned, fields = _strip_ooxml_xml(raw_item, _OOXML_CORE_STRIP)
                if fields:
                    modified = True
                    removed_bytes += max(0, len(raw_item) - len(cleaned)) + sum(len(f) for f in fields)
                    for f in fields:
                        lbl = f"core:{f}"
                        if lbl not in removed_fields:
                            removed_fields.append(lbl)
                    raw_item = cleaned
            elif name_low == "docprops/app.xml":
                cleaned, fields = _strip_ooxml_xml(raw_item, _OOXML_APP_STRIP)
                if fields:
                    modified = True
                    removed_bytes += max(0, len(raw_item) - len(cleaned)) + sum(len(f) for f in fields)
                    for f in fields:
                        lbl = f"app:{f}"
                        if lbl not in removed_fields:
                            removed_fields.append(lbl)
                    raw_item = cleaned

            new_info = zipfile.ZipInfo(filename=info.filename, date_time=(1980, 1, 1, 0, 0, 0))
            new_info.compress_type = info.compress_type
            new_info.external_attr = info.external_attr
            zout.writestr(new_info, raw_item)

    if not modified:
        return data, ScrubResult(False, ftype, 0, [], status="clean")
    return out_buf.getvalue(), ScrubResult(True, ftype, removed_bytes, removed_fields, status="scrubbed")


def scrub_metadata_bytes(filename: str, data: bytes) -> tuple[bytes, ScrubResult]:
    """Losslessly strip EXIF/GPS/XMP/Author metadata strictly in RAM. Fails safe by returning original bytes."""
    if not data:
        return data, ScrubResult(False, "other", 0, [])
    ext = Path(filename).suffix.lower()
    try:
        if ext in (".jpg", ".jpeg") or data[:2] == b"\xff\xd8":
            return _scrub_jpeg(data)
        if ext == ".png" or data[:8] == _PNG_SIG:
            return _scrub_png(data)
        if ext == ".webp" or (len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP"):
            return _scrub_webp(data)
        if ext == ".pdf" or data.startswith(b"%PDF-"):
            return _scrub_pdf(data)
        if ext in _OOXML_EXTS:
            return _scrub_ooxml(data, ext)
    except Exception:
        return data, ScrubResult(False, "other", 0, [])
    ext_lbl = ext.lstrip(".").upper() if ext else "UNKNOWN"
    return data, ScrubResult(
        False,
        ext_lbl.lower() if ext else "other",
        0,
        [],
        status="unsupported_format",
        warning=(
            f"Metadata scrubber does not support {ext_lbl} files automatically "
            "(supported: JPEG, PNG, WebP, DOCX, XLSX, PPTX, uncompressed PDF). Any embedded metadata in this file was not stripped."
        ),
    )
