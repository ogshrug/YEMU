"""
TLSH, the locality-sensitive hash malware tools share: files with small differences get hashes a small distance
apart (0 is the same; under about 100, likely related). This is the standard form ("T1" + 70 hex digits: 128
buckets, a 1-byte checksum), so the hashes match those VirusTotal, MalwareBazaar and the tlsh tools show.

Ported from Trend Micro's TLSH (https://github.com/trendmicro/tlsh, Apache-2.0). The py-tlsh module (C++) is used
when installed, since this pure-Python version takes about a second per MB.
"""

from bisect import bisect_left
from collections import Counter

try:
    import tlsh as _native
except ImportError:  # optional: py-tlsh only comes as source, which needs a compiler to install
    _native = None

MIN_BYTES = 50
MAX_PURE_MB = 32  # without py-tlsh, bigger files get no hash rather than a minute of hashing

# Pearson hashing's permutation of 0..255
V = bytes([
    1, 87, 49, 12, 176, 178, 102, 166, 121, 193, 6, 84, 249, 230, 44, 163, 14, 197, 213, 181, 161, 85, 218, 80,
    64, 239, 24, 226, 236, 142, 38, 200, 110, 177, 104, 103, 141, 253, 255, 50, 77, 101, 81, 18, 45, 96, 31,
    222, 25, 107, 190, 70, 86, 237, 240, 34, 72, 242, 20, 214, 244, 227, 149, 235, 97, 234, 57, 22, 60, 250, 82,
    175, 208, 5, 127, 199, 111, 62, 135, 248, 174, 169, 211, 58, 66, 154, 106, 195, 245, 171, 17, 187, 182, 179,
    0, 243, 132, 56, 148, 75, 128, 133, 158, 100, 130, 126, 91, 13, 153, 246, 216, 219, 119, 68, 223, 78, 83,
    88, 201, 99, 122, 11, 92, 32, 136, 114, 52, 10, 138, 30, 48, 183, 156, 35, 61, 26, 143, 74, 251, 94, 129,
    162, 63, 152, 170, 7, 115, 167, 241, 206, 3, 150, 55, 59, 151, 220, 90, 53, 23, 131, 125, 173, 15, 238, 79,
    95, 89, 16, 105, 137, 225, 224, 217, 160, 37, 123, 118, 73, 2, 157, 46, 116, 9, 145, 134, 228, 207, 212,
    202, 215, 69, 229, 27, 188, 67, 124, 168, 252, 42, 4, 29, 108, 21, 247, 19, 205, 39, 203, 233, 40, 186, 147,
    198, 192, 155, 33, 164, 191, 98, 204, 165, 180, 117, 76, 140, 36, 210, 172, 41, 54, 159, 8, 185, 232, 113,
    196, 231, 47, 146, 120, 51, 65, 28, 144, 254, 221, 93, 189, 194, 139, 112, 43, 71, 109, 184, 209
])  # fmt: skip

# the largest length each 8-bit length code stands for
TOP = (
    1, 2, 3, 5, 7, 11, 17, 25, 38, 57, 86, 129, 194, 291, 437, 656, 854, 1110, 1443, 1876, 2439, 3171, 3475,
    3823, 4205, 4626, 5088, 5597, 6157, 6772, 7450, 8195, 9014, 9916, 10907, 11998, 13198, 14518, 15970, 17567,
    19323, 21256, 23382, 25720, 28292, 31121, 34233, 37656, 41422, 45564, 50121, 55133, 60646, 66711, 73382,
    80721, 88793, 97672, 107439, 118183, 130002, 143002, 157302, 173032, 190335, 209369, 230306, 253337, 278670,
    306538, 337191, 370911, 408002, 448802, 493682, 543050, 597356, 657091, 722800, 795081, 874589, 962048,
    1058252, 1164078, 1280486, 1408534, 1549388, 1704327, 1874759, 2062236, 2268459, 2495305, 2744836, 3019320,
    3321252, 3653374, 4018711, 4420582, 4862641, 5348905, 5883796, 6472176, 7119394, 7831333, 8614467, 9475909,
    10423501, 11465851, 12612437, 13873681, 15261050, 16787154, 18465870, 20312458, 22343706, 24578077,
    27035886, 29739474, 32713425, 35984770, 39583245, 43541573, 47895730, 52685306, 57953837, 63749221,
    70124148, 77136564, 84850228, 93335252, 102668779, 112935659, 124229227, 136652151, 150317384, 165349128,
    181884040, 200072456, 220079703, 242087671, 266296456, 292926096, 322218735, 354440623, 389884688,
    428873168, 471760495, 518936559, 570830240, 627913311, 690704607, 759775136, 835752671, 919327967,
    1011260767, 1112386880, 1223623232, 1345985727, 1480584256, 1628642751, 1791507135, 1970657856, 2167723648,
    2384496256, 2622945920, 2885240448, 3173764736, 3491141248, 3840255616, 4224281216
)  # fmt: skip

BLOCK = 1 << 20
# the triplets of each 5-byte window: a salt, then which two earlier bytes go with the newest (1 is the one before it)
TRIPLETS = ((49, 1, 2), (12, 1, 3), (178, 2, 3), (166, 2, 4), (84, 1, 4), (230, 3, 4))
_SALTED = {salt: bytes(V[salt ^ i] for i in range(256)) for salt in (1, *(t[0] for t in TRIPLETS))}


def _diff_table():
    def pair(x, y):
        d = abs(x - y)
        return 6 if d == 3 else d  # 0, 1, 2, or 6 for the two most distant quartiles

    return [[sum(pair((x >> s) & 3, (y >> s) & 3) for s in (0, 2, 4, 6)) for y in range(256)] for x in range(256)]


_BYTE_DIFF: list[list[int]] = []


def histogram(data):
    """How often each byte value occurs. Counted as byte pairs, which takes half as long as byte by byte."""
    counts = [0] * 256
    even = len(data) & ~1
    for pair, n in Counter(memoryview(data)[:even].cast("H")).items():
        counts[pair & 0xFF] += n
        counts[pair >> 8] += n
    if even != len(data):
        counts[data[-1]] += 1
    return counts


def _pure(data):
    if len(data) < MIN_BYTES:
        return None
    buckets, checksum = [0] * 128, 0
    # whole blocks at a time: bytes.translate() is Pearson's table lookup and XOR of two big integers is XOR of their
    # bytes, both in C, where a loop over the bytes takes several times as long
    for start in range(4, len(data), BLOCK):
        end = min(start + BLOCK, len(data))
        size = end - start
        newest = data[start:end]
        earlier = [0] + [int.from_bytes(data[start - n : end - n], "little") for n in (1, 2, 3, 4)]

        def step(block, n, size=size, earlier=earlier):  # V[block ^ the bytes n earlier]
            return (int.from_bytes(block, "little") ^ earlier[n]).to_bytes(size, "little").translate(V)

        for x in step(newest.translate(_SALTED[1]), 1):
            checksum = V[x ^ checksum]
        for salt, first, second in TRIPLETS:
            counts = histogram(step(step(newest.translate(_SALTED[salt]), first), second))
            for i in range(128):
                buckets[i] += counts[i]
    ordered = sorted(buckets)
    q1, q2, q3 = ordered[31], ordered[63], ordered[95]
    if q3 == 0 or sum(1 for x in buckets if x) <= 64:  # too little variety to say anything
        return None
    code = bytearray(32)
    for i in range(32):
        h = 0
        for j in range(4):
            k = buckets[4 * i + j]
            h += (3 if k > q3 else 2 if k > q2 else 1 if k > q1 else 0) << (2 * j)
        code[i] = h

    def swap(x):
        return ((x & 0x0F) << 4) | (x >> 4)

    length = bisect_left(TOP, len(data))
    head = bytes([swap(checksum), swap(length), ((q1 * 100 // q3) % 16) << 4 | ((q2 * 100 // q3) % 16)])
    return "T1" + (head + bytes(reversed(code))).hex().upper()


def hash_bytes(data):
    """The TLSH of data ("T1..."), or None when it's too short or too uniform to have one."""
    if _native is not None:
        h = _native.hash(bytes(data))
        return h if h and h != "TNULL" else None
    if len(data) > MAX_PURE_MB << 20:
        return None
    return _pure(data)


def hash_file(path):
    with open(path, "rb") as f:
        return hash_bytes(f.read())


def _parse(h):
    raw = bytes.fromhex(h[2:] if h[:2] in ("T1", "t1") else h)
    if len(raw) != 35:
        raise ValueError(f"not a TLSH: {h[:20]}")
    swap = ((raw[1] & 0x0F) << 4) | (raw[1] >> 4)
    return raw[0], swap, raw[2] >> 4, raw[2] & 0x0F, raw[3:]


def diff(a, b):
    """TLSH distance, length included: 0 for the same hash; under 30 very close, under 100 likely related."""
    if not _BYTE_DIFF:
        _BYTE_DIFF.extend(_diff_table())
    ca, la, q1a, q2a, code_a = _parse(a)
    cb, lb, q1b, q2b, code_b = _parse(b)

    def mod(x, y, r):
        d = abs(x - y)
        return min(d, r - d)

    total = 0
    ld = mod(la, lb, 256)
    total += ld if ld <= 1 else ld * 12
    for qa, qb in ((q1a, q1b), (q2a, q2b)):
        qd = mod(qa, qb, 16)
        total += qd if qd <= 1 else (qd - 1) * 12
    total += ca != cb
    return total + sum(_BYTE_DIFF[x][y] for x, y in zip(code_a, code_b, strict=True))
