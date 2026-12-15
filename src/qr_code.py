"""Zero-dependency ISO/IEC 18004 QR Code encoder (Byte mode, ECC Level M, Versions 1..12).

Designed for offline `quicbraslet://v1?...` profile sharing (up to 287 UTF-8 bytes)
without external libraries or binary bloat.
"""

from __future__ import annotations

# (version, ec_cw_per_block, g1_blocks, g1_data_cw, g2_blocks, g2_data_cw, alignment_centers)
_VERSION_SPECS: tuple[tuple[int, int, int, int, int, int, tuple[int, ...]], ...] = (
    (1, 10, 1, 16, 0, 0, ()),
    (2, 16, 1, 28, 0, 0, (6, 18)),
    (3, 26, 1, 44, 0, 0, (6, 22)),
    (4, 18, 2, 32, 0, 0, (6, 26)),
    (5, 24, 2, 43, 0, 0, (6, 30)),
    (6, 16, 4, 27, 0, 0, (6, 34)),
    (7, 18, 4, 31, 0, 0, (6, 22, 38)),
    (8, 22, 2, 38, 2, 39, (6, 24, 42)),
    (9, 22, 3, 36, 2, 37, (6, 26, 46)),
    (10, 26, 4, 43, 1, 44, (6, 28, 50)),
    (11, 30, 1, 50, 4, 51, (6, 30, 54)),
    (12, 22, 6, 36, 2, 37, (6, 32, 58)),
)

# Precomputed GF(256) log/exp tables with primitive polynomial 0x11D
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator(degree: int) -> list[int]:
    poly = [1]
    for i in range(degree):
        root = _GF_EXP[i]
        nxt = [0] * (len(poly) + 1)
        for j, c in enumerate(poly):
            nxt[j] ^= c
            nxt[j + 1] ^= _gf_mul(c, root)
        poly = nxt
    return poly


def _rs_remainder(data: list[int], ec_count: int) -> list[int]:
    gen = _rs_generator(ec_count)
    rem = [0] * ec_count
    for b in data:
        factor = b ^ rem[0]
        rem = rem[1:] + [0]
        if factor:
            for j in range(ec_count):
                rem[j] ^= _gf_mul(gen[j + 1], factor)
    return rem


def _format_bits_ecc_m(mask: int) -> int:
    # ECC Level M indicator = 00 (2 bits), mask = 3 bits -> 5-bit data
    data = (0b00 << 3) | (mask & 0x7)
    rem = data << 10
    for i in range(14, 9, -1):
        if (rem >> i) & 1:
            rem ^= 0x537 << (i - 10)
    return ((data << 10) | rem) ^ 0x5412


def _version_bits(version: int) -> int:
    rem = version << 12
    for i in range(17, 11, -1):
        if (rem >> i) & 1:
            rem ^= 0x1F25 << (i - 12)
    return (version << 12) | rem


def _mask_cond(mask: int, r: int, c: int) -> bool:
    if mask == 0:
        return (r + c) % 2 == 0
    if mask == 1:
        return r % 2 == 0
    if mask == 2:
        return c % 3 == 0
    if mask == 3:
        return (r + c) % 3 == 0
    if mask == 4:
        return ((r // 2) + (c // 3)) % 2 == 0
    if mask == 5:
        return ((r * c) % 2) + ((r * c) % 3) == 0
    if mask == 6:
        return (((r * c) % 2) + ((r * c) % 3)) % 2 == 0
    return (((r + c) % 2) + ((r * c) % 3)) % 2 == 0


def _penalty_score(mat: list[list[bool]]) -> int:
    n = len(mat)
    score = 0
    # Rule 1: runs of >=5 identical modules in rows and columns
    for r in range(n):
        run = 1
        for c in range(1, n):
            if mat[r][c] == mat[r][c - 1]:
                run += 1
            else:
                if run >= 5:
                    score += 3 + (run - 5)
                run = 1
        if run >= 5:
            score += 3 + (run - 5)
    for c in range(n):
        run = 1
        for r in range(1, n):
            if mat[r][c] == mat[r - 1][c]:
                run += 1
            else:
                if run >= 5:
                    score += 3 + (run - 5)
                run = 1
        if run >= 5:
            score += 3 + (run - 5)
    # Rule 2: 2x2 blocks
    for r in range(n - 1):
        row0 = mat[r]
        row1 = mat[r + 1]
        for c in range(n - 1):
            v = row0[c]
            if v == row0[c + 1] == row1[c] == row1[c + 1]:
                score += 3
    # Rule 3: finder-like 1:1:3:1:1 with 4 light modules on either side
    p1 = (True, False, True, True, True, False, True, False, False, False, False)
    p2 = (False, False, False, False, True, False, True, True, True, False, True)
    for r in range(n):
        row = mat[r]
        for c in range(n - 10):
            seg = tuple(row[c : c + 11])
            if seg == p1 or seg == p2:
                score += 40
    for c in range(n):
        for r in range(n - 10):
            seg = tuple(mat[r + k][c] for k in range(11))
            if seg == p1 or seg == p2:
                score += 40
    # Rule 4: dark/light balance
    dark = sum(1 for row in mat for v in row if v)
    total = n * n
    k = abs(dark * 20 - total * 10) // total
    score += k * 10
    return score


def encode_qr_matrix(text: str) -> list[list[bool]]:
    """Encode UTF-8 text into a square QR boolean matrix (True=dark, False=light, no quiet zone)."""
    payload = text.encode("utf-8")
    spec = None
    for s in _VERSION_SPECS:
        ver, _ec, g1, d1, g2, d2, _align = s
        total_data_bytes = g1 * d1 + g2 * d2
        count_bits = 8 if ver <= 9 else 16
        needed_bits = 4 + count_bits + len(payload) * 8
        if needed_bits <= total_data_bytes * 8:
            spec = s
            break
    if spec is None:
        raise ValueError(f"QR payload too long ({len(payload)} bytes; max 287 bytes)")

    ver, ec_per_block, g1_blocks, g1_data, g2_blocks, g2_data, align_centers = spec
    total_data_bytes = g1_blocks * g1_data + g2_blocks * g2_data
    count_bits = 8 if ver <= 9 else 16

    # 1) Build bit stream: Byte mode (0100) + length + bytes + terminator + pad bytes
    bits: list[int] = []

    def _append_bits(val: int, width: int) -> None:
        for shift in range(width - 1, -1, -1):
            bits.append((val >> shift) & 1)

    _append_bits(0b0100, 4)
    _append_bits(len(payload), count_bits)
    for b in payload:
        _append_bits(b, 8)
    cap_bits = total_data_bytes * 8
    term = min(4, cap_bits - len(bits))
    _append_bits(0, term)
    while len(bits) % 8 != 0:
        bits.append(0)
    data_cw = [0] * (len(bits) // 8)
    for idx in range(len(data_cw)):
        v = 0
        base = idx * 8
        for k in range(8):
            v = (v << 1) | bits[base + k]
        data_cw[idx] = v
    pad_seq = (0xEC, 0x11)
    pi = 0
    while len(data_cw) < total_data_bytes:
        data_cw.append(pad_seq[pi & 1])
        pi += 1

    # 2) Split into RS blocks & interleave data + ECC codewords
    blocks_data: list[list[int]] = []
    blocks_ec: list[list[int]] = []
    pos = 0
    for _ in range(g1_blocks):
        blk = data_cw[pos : pos + g1_data]
        pos += g1_data
        blocks_data.append(blk)
        blocks_ec.append(_rs_remainder(blk, ec_per_block))
    for _ in range(g2_blocks):
        blk = data_cw[pos : pos + g2_data]
        pos += g2_data
        blocks_data.append(blk)
        blocks_ec.append(_rs_remainder(blk, ec_per_block))

    final_cw: list[int] = []
    max_d = max(len(b) for b in blocks_data)
    for i in range(max_d):
        for blk in blocks_data:
            if i < len(blk):
                final_cw.append(blk[i])
    for i in range(ec_per_block):
        for ec in blocks_ec:
            final_cw.append(ec[i])

    # 3) Place function patterns on the N x N matrix
    size = 17 + 4 * ver
    base_mat = [[False] * size for _ in range(size)]
    is_func = [[False] * size for _ in range(size)]

    def _set_func(r: int, c: int, dark: bool) -> None:
        base_mat[r][c] = dark
        is_func[r][c] = True

    def _draw_finder(tr: int, tc: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = tr + dr, tc + dc
                if 0 <= r < size and 0 <= c < size:
                    in_outer = 0 <= dr <= 6 and 0 <= dc <= 6
                    on_border = dr in (0, 6) or dc in (0, 6)
                    in_center = 2 <= dr <= 4 and 2 <= dc <= 4
                    _set_func(r, c, in_outer and (on_border or in_center))

    _draw_finder(0, 0)
    _draw_finder(0, size - 7)
    _draw_finder(size - 7, 0)

    # Timing patterns
    for i in range(8, size - 8):
        _set_func(6, i, (i % 2) == 0)
        _set_func(i, 6, (i % 2) == 0)

    # Alignment patterns (skip only the 3 finder corners: top-left, top-right, bottom-left)
    last_align = align_centers[-1] if align_centers else -1
    for ar in align_centers:
        for ac in align_centers:
            if (ar == 6 and ac == 6) or (ar == 6 and ac == last_align) or (ar == last_align and ac == 6):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    dark = max(abs(dr), abs(dc)) != 1
                    _set_func(ar + dr, ac + dc, dark)

    # Dark module + reserve format info areas
    _set_func(size - 8, 8, True)
    for i in range(9):
        if i != 6:
            is_func[8][i] = True
            is_func[i][8] = True
    for i in range(8):
        is_func[8][size - 1 - i] = True
        is_func[size - 1 - i][8] = True

    # Version info (v >= 7)
    if ver >= 7:
        vbits = _version_bits(ver)
        for i in range(18):
            bit = bool((vbits >> i) & 1)
            r = i // 3
            c = size - 11 + (i % 3)
            _set_func(r, c, bit)
            _set_func(c, r, bit)

    # 4) Place data + ECC bits in standard upward/downward 2-column zigzag
    bit_idx = 0
    total_bits = len(final_cw) * 8
    col = size - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for r in rows:
            for dc in (0, -1):
                c = col + dc
                if not is_func[r][c]:
                    dark = False
                    if bit_idx < total_bits:
                        dark = bool((final_cw[bit_idx >> 3] >> (7 - (bit_idx & 7))) & 1)
                    base_mat[r][c] = dark
                    bit_idx += 1
        col -= 2
        upward = not upward

    # 5) Evaluate all 8 masks and return lowest-penalty matrix
    best_mat: list[list[bool]] | None = None
    best_pen = 1 << 30
    for mask in range(8):
        cand = [row[:] for row in base_mat]
        for r in range(size):
            for c in range(size):
                if not is_func[r][c] and _mask_cond(mask, r, c):
                    cand[r][c] = not cand[r][c]
        fbits = _format_bits_ecc_m(mask)
        # Write format bits around top-left and split bottom-left / top-right
        for i in range(15):
            bit = bool((fbits >> i) & 1)
            # Copy 1 (around top-left finder)
            if i < 6:
                cand[i][8] = bit
            elif i < 8:
                cand[i + 1][8] = bit
            elif i == 8:
                cand[8][7] = bit
            else:
                cand[8][14 - i] = bit
            # Copy 2 (top-right & bottom-left)
            if i < 8:
                cand[8][size - 1 - i] = bit
            else:
                cand[size - 15 + i][8] = bit
        pen = _penalty_score(cand)
        if pen < best_pen:
            best_pen = pen
            best_mat = cand

    assert best_mat is not None
    return best_mat
