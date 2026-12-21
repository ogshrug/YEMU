"""The .NET user-string heap (#US): the string literals of a .NET program, in the order the compiler wrote them.

Settings classes are compiled into one static constructor, so a family's settings sit next to each other here, and
in the order of the source. Read from the metadata root ("BSJB"), which a memory dump holds too."""

import encodings.utf_16_le  # noqa: F401  (loaded now: after the worker's lockdown, Linux opens no files)
import struct

MAX_STRINGS = 20000


def _length(heap, pos):
    """(blob length, where its bytes start) for the compressed length at pos (ECMA-335 II.24.2.4)."""
    b = heap[pos]
    if b & 0x80 == 0:
        return b, pos + 1
    if b & 0xC0 == 0x80 and pos + 1 < len(heap):
        return ((b & 0x3F) << 8) | heap[pos + 1], pos + 2
    if b & 0xE0 == 0xC0 and pos + 3 < len(heap):
        return ((b & 0x1F) << 24) | (heap[pos + 1] << 16) | (heap[pos + 2] << 8) | heap[pos + 3], pos + 4
    return None, pos + 1


def _heap(data, root):
    """The #US stream's bytes for the metadata root at offset root, or None."""
    try:
        (length,) = struct.unpack_from("<I", data, root + 12)
        pos = root + 16 + length + 2
        (count,) = struct.unpack_from("<H", data, pos)
        pos += 2
        for _ in range(min(count, 16)):
            offset, size = struct.unpack_from("<II", data, pos)
            end = data.index(b"\0", pos + 8, pos + 8 + 32)
            name = data[pos + 8 : end]
            pos += 8 + ((len(name) + 4) & ~3)  # the name and its terminator, padded to a multiple of 4
            if name == b"#US":
                return data[root + offset : root + offset + size]
    except (struct.error, ValueError):
        return None
    return None


def user_strings(data, limit=MAX_STRINGS):
    """The strings of the first .NET metadata root in data that has a #US heap; [] when there is none."""
    root = data.find(b"BSJB")
    while root != -1:
        heap = _heap(data, root)
        if heap:
            out: list[str] = []
            pos = 1  # entry 0 is the empty string
            while pos < len(heap) and len(out) < limit:
                n, pos = _length(heap, pos)
                if n is None:
                    break
                blob = heap[pos : pos + n]
                pos += n
                if n >= 1:
                    # n bytes: the UTF-16 text, then one flag byte
                    out.append(blob[: n - 1 if n % 2 else n].decode("utf-16-le", "replace"))
            return out
        root = data.find(b"BSJB", root + 4)
    return []
