"""Pure-Python 100% Offline QR Code SVG Encoder (ISO/IEC 18004, Byte Mode, ECC Level L, Versions 1-15)."""

from __future__ import annotations

from typing import List, Tuple

_VER_L: dict[int, Tuple[int, int, int, int, int, int]] = {
    1:  (26,   7, 1, 19, 0, 0),
    2:  (44,  10, 1, 34, 0, 0),
    3:  (70,  15, 1, 55, 0, 0),
    4:  (100, 20, 1, 80, 0, 0),
    5:  (134, 26, 1, 108, 0, 0),
    6:  (172, 18, 2, 68, 0, 0),
    7:  (196, 20, 2, 78, 0, 0),
    8:  (242, 24, 2, 97, 0, 0),
    9:  (292, 30, 2, 116, 0, 0),
    10: (346, 18, 2, 68, 2, 69),
    11: (404, 20, 4, 81, 0, 0),
    12: (466, 24, 2, 92, 2, 93),
    13: (532, 26, 4, 107, 0, 0),
    14: (581, 30, 3, 115, 1, 116),
    15: (655, 22, 5, 87, 1, 88),
}

_VER_H: dict[int, Tuple[int, int, int, int, int, int]] = {
    1:  (26,  17,  1,  9,  0,  0),
    2:  (44,  28,  1, 16,  0,  0),
    3:  (70,  22,  2, 13,  0,  0),
    4:  (100, 16,  4,  9,  0,  0),
    5:  (134, 22,  2, 11,  2, 12),
    6:  (172, 28,  4, 15,  0,  0),
    7:  (196, 26,  4, 13,  1, 14),
    8:  (242, 26,  4, 14,  2, 15),
    9:  (292, 24,  4, 12,  4, 13),
    10: (346, 28,  6, 15,  2, 16),
    11: (404, 24,  3, 12,  8, 13),
    12: (466, 28,  7, 14,  4, 15),
    13: (532, 22, 12, 11,  4, 12),
    14: (581, 24, 11, 12,  5, 13),
    15: (655, 24, 11, 12,  7, 13),
    16: (733, 30,  3, 15, 13, 16),
    17: (815, 28,  2, 14, 17, 15),
    18: (901, 28,  2, 14, 19, 15),
}

_VER_M: dict[int, Tuple[int, int, int, int, int, int]] = {
    1:  (26,  10,  1, 16,  0,  0),
    2:  (44,  16,  1, 28,  0,  0),
    3:  (70,  26,  1, 44,  0,  0),
    4:  (100, 18,  2, 32,  0,  0),
    5:  (134, 24,  2, 43,  0,  0),
    6:  (172, 16,  4, 27,  0,  0),
    7:  (196, 18,  4, 31,  0,  0),
    8:  (242, 22,  2, 38,  2, 39),
    9:  (292, 22,  3, 36,  2, 37),
    10: (346, 26,  4, 43,  1, 44),
    11: (404, 30,  1, 50,  4, 51),
    12: (466, 22,  6, 36,  2, 37),
    13: (532, 22,  8, 37,  1, 38),
    14: (581, 24,  4, 40,  5, 41),
    15: (655, 24,  5, 41,  5, 42),
}

_VER_Q: dict[int, Tuple[int, int, int, int, int, int]] = {
    1:  (26,  13,  1, 13,  0,  0),
    2:  (44,  22,  1, 22,  0,  0),
    3:  (70,  18,  2, 17,  0,  0),
    4:  (100, 26,  2, 24,  0,  0),
    5:  (134, 18,  2, 15,  2, 16),
    6:  (172, 24,  4, 19,  0,  0),
    7:  (196, 18,  2, 14,  4, 15),
    8:  (242, 22,  4, 18,  2, 19),
    9:  (292, 20,  4, 16,  4, 17),
    10: (346, 24,  6, 19,  2, 20),
    11: (404, 28,  4, 22,  4, 23),
    12: (466, 26,  4, 20,  6, 21),
    13: (532, 24,  8, 20,  4, 21),
    14: (581, 20, 11, 16,  5, 17),
    15: (655, 30,  5, 24,  7, 25),
}

_ECC_TABLES = {"L": _VER_L, "M": _VER_M, "Q": _VER_Q, "H": _VER_H}
_ECC_INDICATOR = {"L": 0b01, "M": 0b00, "Q": 0b11, "H": 0b10}

_ALIGN_POS: dict[int, List[int]] = {
    1: [],
    2: [6, 18],
    3: [6, 22],
    4: [6, 26],
    5: [6, 30],
    6: [6, 34],
    7: [6, 22, 38],
    8: [6, 24, 42],
    9: [6, 26, 46],
    10: [6, 28, 50],
    11: [6, 30, 54],
    12: [6, 32, 58],
    13: [6, 34, 62],
    14: [6, 26, 46, 66],
    15: [6, 26, 48, 70],
    16: [6, 26, 50, 74],
    17: [6, 30, 54, 78],
    18: [6, 30, 56, 82],
}

_QR_EXP = [0] * 512
_QR_LOG = [0] * 256
_x = 1
for _i in range(255):
    _QR_EXP[_i] = _x
    _QR_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _QR_EXP[_i] = _QR_EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _QR_EXP[_QR_LOG[a] + _QR_LOG[b]]


def _rs_gen_poly(degree: int) -> List[int]:
    poly = [1]
    for i in range(degree):
        root = _QR_EXP[i]
        nxt = [0] * (len(poly) + 1)
        for j, c in enumerate(poly):
            nxt[j] ^= c
            nxt[j + 1] ^= _gf_mul(c, root)
        poly = nxt
    return poly


def _rs_encode(data: List[int], ec_len: int) -> List[int]:
    gen = _rs_gen_poly(ec_len)
    rem = [0] * ec_len
    for b in data:
        factor = b ^ rem[0]
        rem = rem[1:] + [0]
        if factor != 0:
            for i in range(ec_len):
                rem[i] ^= _gf_mul(gen[i + 1], factor)
    return rem


def _select_version(byte_len: int, ecc: str = "L") -> int:
    tbl = _ECC_TABLES[ecc]
    for v in sorted(tbl):
        _tot, _ec, g1, d1, g2, d2 = tbl[v]
        cap_bytes = g1 * d1 + g2 * d2
        cc_bits = 8 if v <= 9 else 16
        needed_bits = 4 + cc_bits + byte_len * 8
        if needed_bits <= cap_bytes * 8:
            return v
    raise ValueError(f"Payload too large for QR ECC {ecc} ({byte_len} bytes)")


def _encode_data_codewords(payload: bytes, ver: int, ecc: str = "L") -> List[int]:
    _tot, _ec, g1, d1, g2, d2 = _ECC_TABLES[ecc][ver]
    cap_bytes = g1 * d1 + g2 * d2
    bits: List[int] = []

    def _push(val: int, width: int) -> None:
        for i in range(width - 1, -1, -1):
            bits.append((val >> i) & 1)

    _push(0b0100, 4)
    _push(len(payload), 8 if ver <= 9 else 16)
    for b in payload:
        _push(b, 8)

    rem = cap_bytes * 8 - len(bits)
    _push(0, min(4, rem))
    while len(bits) % 8 != 0:
        bits.append(0)

    out: List[int] = []
    for i in range(0, len(bits), 8):
        v = 0
        for j in range(8):
            v = (v << 1) | bits[i + j]
        out.append(v)

    pad_bytes = (0xEC, 0x11)
    pi = 0
    while len(out) < cap_bytes:
        out.append(pad_bytes[pi & 1])
        pi += 1
    return out


def _interleave_blocks(data_cw: List[int], ver: int, ecc: str = "L") -> List[int]:
    _tot, ec_len, g1, d1, g2, d2 = _ECC_TABLES[ecc][ver]
    data_blocks: List[List[int]] = []
    ec_blocks: List[List[int]] = []
    off = 0
    for _ in range(g1):
        blk = data_cw[off : off + d1]
        off += d1
        data_blocks.append(blk)
        ec_blocks.append(_rs_encode(blk, ec_len))
    for _ in range(g2):
        blk = data_cw[off : off + d2]
        off += d2
        data_blocks.append(blk)
        ec_blocks.append(_rs_encode(blk, ec_len))

    result: List[int] = []
    max_d = max(len(b) for b in data_blocks)
    for i in range(max_d):
        for blk in data_blocks:
            if i < len(blk):
                result.append(blk[i])
    for i in range(ec_len):
        for blk in ec_blocks:
            result.append(blk[i])
    return result


def _format_bits(mask: int, ecc: str = "L") -> int:
    data = (_ECC_INDICATOR[ecc] << 3) | (mask & 0x7)
    rem = data << 10
    for i in range(4, -1, -1):
        if rem & (1 << (i + 10)):
            rem ^= 0x537 << i
    return ((data << 10) | rem) ^ 0x5412


def _format_bits_l(mask: int) -> int:
    return _format_bits(mask, "L")


def _version_bits(ver: int) -> int:
    rem = ver << 12
    for i in range(5, -1, -1):
        if rem & (1 << (i + 12)):
            rem ^= 0x1F25 << i
    return (ver << 12) | rem


def make_qr_matrix(text: str, *, ecc: str = "L") -> List[List[bool]]:
    """Build a standards-compliant ISO/IEC 18004 QR Code boolean matrix (True = dark module)."""
    ecc_u = ecc.upper()
    if ecc_u not in _ECC_TABLES:
        raise ValueError(f"Unsupported QR ECC level: {ecc}")
    payload = text.encode("utf-8")
    ver = _select_version(len(payload), ecc_u)
    size = ver * 4 + 17

    data_cw = _encode_data_codewords(payload, ver, ecc_u)
    codewords = _interleave_blocks(data_cw, ver, ecc_u)

    mat: List[List[bool]] = [[False] * size for _ in range(size)]
    is_func: List[List[bool]] = [[False] * size for _ in range(size)]

    def _set_func(r: int, c: int, dark: bool) -> None:
        if 0 <= r < size and 0 <= c < size:
            mat[r][c] = dark
            is_func[r][c] = True

    def _finder(r0: int, c0: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = r0 + dr, c0 + dc
                if not (0 <= r < size and 0 <= c < size):
                    continue
                if dr in (-1, 7) or dc in (-1, 7):
                    dark = False
                elif dr in (0, 6) or dc in (0, 6):
                    dark = True
                elif 2 <= dr <= 4 and 2 <= dc <= 4:
                    dark = True
                else:
                    dark = False
                _set_func(r, c, dark)

    _finder(0, 0)
    _finder(0, size - 7)
    _finder(size - 7, 0)

    pos = _ALIGN_POS[ver]
    for r in pos:
        for c in pos:
            if is_func[r][c]:
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    dark = max(abs(dr), abs(dc)) != 1
                    _set_func(r + dr, c + dc, dark)

    for i in range(8, size - 8):
        if not is_func[6][i]:
            _set_func(6, i, (i % 2) == 0)
        if not is_func[i][6]:
            _set_func(i, 6, (i % 2) == 0)

    for i in range(9):
        if not is_func[8][i]:
            _set_func(8, i, False)
        if not is_func[i][8]:
            _set_func(i, 8, False)
    for i in range(8):
        _set_func(8, size - 1 - i, False)
        _set_func(size - 1 - i, 8, False)
    _set_func(size - 8, 8, True)

    if ver >= 7:
        vb = _version_bits(ver)
        for i in range(18):
            bit = bool((vb >> i) & 1)
            r = i // 3
            c = size - 11 + (i % 3)
            _set_func(r, c, bit)
            _set_func(c, r, bit)

    bit_stream: List[bool] = []
    for cw in codewords:
        for b in range(7, -1, -1):
            bit_stream.append(bool((cw >> b) & 1))

    bi = 0
    upward = True
    col = size - 1
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for r in rows:
            for dc in (0, -1):
                c = col + dc
                if not is_func[r][c]:
                    mat[r][c] = bit_stream[bi] if bi < len(bit_stream) else False
                    bi += 1
        upward = not upward
        col -= 2

    mask = 0
    for r in range(size):
        for c in range(size):
            if not is_func[r][c] and ((r + c) % 2 == 0):
                mat[r][c] = not mat[r][c]

    fb = _format_bits(mask, ecc_u)
    for i in range(6):
        mat[8][i] = bool((fb >> (14 - i)) & 1)
    mat[8][7] = bool((fb >> 8) & 1)
    mat[8][8] = bool((fb >> 7) & 1)
    mat[7][8] = bool((fb >> 6) & 1)
    for i in range(6):
        mat[5 - i][8] = bool((fb >> (5 - i)) & 1)
    for i in range(8):
        mat[8][size - 1 - i] = bool((fb >> i) & 1)
    for i in range(7):
        mat[size - 1 - i][8] = bool((fb >> (14 - i)) & 1)

    return mat


def qr_to_svg(
    text: str,
    *,
    border: int = 4,
    dark_color: str = "#000000",
    light_color: str = "#ffffff",
    ecc: str = "L",
) -> str:
    """Render a 100% offline, self-contained SVG QR code string."""
    mat = make_qr_matrix(text, ecc=ecc)
    n = len(mat)
    dim = n + 2 * border
    parts: List[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {dim} {dim}" shape-rendering="crispEdges">',
        f'<rect width="{dim}" height="{dim}" fill="{light_color}"/>',
        f'<path fill="{dark_color}" d="',
    ]
    for r, row in enumerate(mat):
        y = r + border
        c = 0
        while c < n:
            if row[c]:
                start = c
                while c < n and row[c]:
                    c += 1
                parts.append(f"M{start + border},{y}h{c - start}v1h-{c - start}z")
            else:
                c += 1
    parts.append('"/></svg>')
    return "".join(parts)
