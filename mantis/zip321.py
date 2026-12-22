"""Zcash ZIP-321 payment request URI builder and parser."""

from __future__ import annotations

import base64
import re
from typing import Any, Optional
from urllib.parse import quote, unquote

_BECH32 = set("qpzry9x8gf2tvdw0s3jn54khce6mua7l")
_BASE58 = set("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")
_AMOUNT_RE = re.compile(r"^(?:0|[1-9][0-9]*)(?:\.[0-9]{1,8})?$")
_ADDR_RE = re.compile(r"^[A-Za-z0-9]+$")


class Zip321Error(ValueError):
    """Raised when a ZIP-321 URI or payment field is invalid."""


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(text: str) -> bytes:
    if any(ch in text for ch in "+/="):
        raise Zip321Error("memo must use unpadded base64url")
    pad = "=" * ((4 - len(text) % 4) % 4)
    try:
        return base64.urlsafe_b64decode(text + pad)
    except Exception as exc:
        raise Zip321Error("memo is not valid base64url") from exc


def validate_unified_address(address: str) -> str:
    addr = (address or "").strip()
    if not addr.startswith("u1"):
        raise Zip321Error("Zcash Unified Address must start with u1")
    if len(addr) < 20 or len(addr) > 512:
        raise Zip321Error("Zcash Unified Address length is invalid")
    body = addr[2:]
    if not body or any(ch not in _BECH32 for ch in body):
        raise Zip321Error("Zcash Unified Address contains invalid Bech32m characters")
    return addr


def validate_transparent_address(address: str) -> str:
    addr = (address or "").strip()
    if not addr.startswith("t1"):
        raise Zip321Error("Zcash transparent address must start with t1")
    if len(addr) != 35:
        raise Zip321Error("Zcash transparent address length is invalid")
    if any(ch not in _BASE58 for ch in addr):
        raise Zip321Error("Zcash transparent address contains invalid Base58 characters")
    return addr


def validate_zcash_address(address: str) -> str:
    addr = (address or "").strip()
    if addr.startswith("u1"):
        return validate_unified_address(addr)
    if addr.startswith("t1"):
        return validate_transparent_address(addr)
    raise Zip321Error("Zcash address must start with u1 or t1")


def validate_amount(amount: Optional[str]) -> Optional[str]:
    if amount is None:
        return None
    text = str(amount).strip()
    if text == "":
        return None
    if not _AMOUNT_RE.match(text):
        raise Zip321Error("amount must be a decimal ZEC value with at most 8 fractional digits")
    whole, _, frac = text.partition(".")
    value = int(whole) + (int(frac) / (10 ** len(frac)) if frac else 0)
    if value > 21_000_000:
        raise Zip321Error("amount must not exceed 21,000,000 ZEC")
    return text


def build_zip321_uri(
    address: str,
    amount: Optional[str] = None,
    memo: Optional[str] = None,
    message: Optional[str] = None,
) -> str:
    ua = validate_zcash_address(address)
    amt = validate_amount(amount)
    params: list[str] = []
    if amt is not None:
        params.append("amount=" + amt)
    if memo:
        raw = memo.encode("utf-8")
        if len(raw) > 512:
            raise Zip321Error("memo must not exceed 512 bytes")
        params.append("memo=" + _b64url_encode(raw))
    if message:
        params.append("message=" + quote(message, safe=""))
    if params:
        return "zcash:" + ua + "?" + "&".join(params)
    return "zcash:" + ua


def parse_zip321_uri(uri: str) -> dict[str, Any]:
    text = (uri or "").strip()
    if not text.startswith("zcash:"):
        raise Zip321Error("URI must start with zcash:")
    if text.startswith("zcash://"):
        raise Zip321Error("ZIP-321 URIs are not hierarchical")
    rest = text[6:]
    if "%" in rest.split("?", 1)[0]:
        raise Zip321Error("percent-encoding is not allowed in the address")
    if "?" in rest:
        addr_part, query = rest.split("?", 1)
    else:
        addr_part, query = rest, ""
    payments: dict[str, dict[str, str]] = {}
    if addr_part:
        if not _ADDR_RE.match(addr_part):
            raise Zip321Error("address contains invalid characters")
        payments[""] = {"address": addr_part}
    if query:
        if "%" in query and any(
            tok in query for tok in ("%61mount", "%61ddress")
        ):
            raise Zip321Error("percent-encoding is not allowed in parameter names")
        seen: set[str] = set()
        for item in query.split("&"):
            if not item:
                continue
            if "=" not in item:
                raise Zip321Error("payment parameter is missing '='")
            key, value = item.split("=", 1)
            if key in seen:
                raise Zip321Error("duplicate payment parameter")
            seen.add(key)
            if key.startswith("req-") and key not in ("req-asset",) and not key.startswith("req-asset."):
                raise Zip321Error("unrecognized required parameter")
            base, _, idx = key.partition(".")
            if idx:
                if idx.startswith("0") or not idx.isdigit():
                    raise Zip321Error("paramindex must be a positive integer without leading zeros")
            slot = payments.setdefault(idx, {})
            if base == "address":
                if not _ADDR_RE.match(value):
                    raise Zip321Error("address contains invalid characters")
                slot["address"] = value
            elif base == "amount":
                slot["amount"] = validate_amount(value) or ""
            elif base == "memo":
                memo = _b64url_decode(value)
                if len(memo) > 512:
                    raise Zip321Error("memo must not exceed 512 bytes")
                slot["memo"] = memo.decode("utf-8", errors="replace")
            elif base in ("message", "label"):
                slot[base] = unquote(value)
            elif base.startswith("req-"):
                slot[base] = value
            else:
                # unknown optional parameters are ignored
                continue
    if not payments:
        raise Zip321Error("payment request is missing an address")
    for idx, slot in payments.items():
        if "address" not in slot:
            raise Zip321Error("payment parameter is missing a matching address")
        if idx == "" and (slot["address"].startswith("u1") or slot["address"].startswith("t1")):
            validate_zcash_address(slot["address"])
    primary = payments.get("", next(iter(payments.values())))
    return {
        "uri": text,
        "address": primary.get("address", ""),
        "amount": primary.get("amount"),
        "memo": primary.get("memo"),
        "message": primary.get("message"),
        "payments": payments,
    }
