"""Just enough of the PE format to find a named resource: the DOS and PE headers, the sections and the resource tree.
Every offset comes from the file and is checked before use."""

import struct

RT_RCDATA = 10


def _sections(data, pe):
    count = struct.unpack_from("<H", data, pe + 6)[0]
    opt = struct.unpack_from("<H", data, pe + 20)[0]
    start = pe + 24 + opt
    out = []
    for i in range(min(count, 96)):
        _, vsize, va, rsize, raw = struct.unpack_from("<8sIIII", data, start + 40 * i)
        out.append((va, max(vsize, rsize), raw))
    return out


def _offset(sections, rva):
    for va, size, raw in sections:
        if va <= rva < va + size:
            return raw + rva - va
    return None


def _entries(data, at):
    named, ids = struct.unpack_from("<HH", data, at + 12)
    for i in range(min(named + ids, 512)):
        yield struct.unpack_from("<II", data, at + 16 + 8 * i)


def _name(data, base, value):
    at = base + (value & 0x7FFFFFFF)
    (n,) = struct.unpack_from("<H", data, at)
    return data[at + 2 : at + 2 + 2 * min(n, 128)].decode("utf-16-le", "replace")


def resource(data, name, kind=RT_RCDATA):
    """The bytes of the first resource of this type with this name (any language), or None."""
    try:
        if data[:2] != b"MZ":
            return None
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe : pe + 4] != b"PE\0\0":
            return None
        magic = struct.unpack_from("<H", data, pe + 24)[0]
        directory = pe + 24 + (112 if magic == 0x20B else 96) + 8 * 2  # data directory 2: resources
        rva = struct.unpack_from("<I", data, directory)[0]
        sections = _sections(data, pe)
        base = _offset(sections, rva) if rva else None
        if base is None:
            return None
        for type_id, sub in _entries(data, base):
            if type_id != kind or not sub & 0x80000000:
                continue
            for entry_name, sub2 in _entries(data, base + (sub & 0x7FFFFFFF)):
                named = entry_name & 0x80000000 and sub2 & 0x80000000
                if not named or _name(data, base, entry_name).upper() != name:
                    continue
                for _lang, leaf in _entries(data, base + (sub2 & 0x7FFFFFFF)):
                    if leaf & 0x80000000:
                        continue
                    data_rva, size = struct.unpack_from("<II", data, base + leaf)
                    at = _offset(sections, data_rva)
                    if at is not None and size <= 1 << 20:
                        return bytes(data[at : at + size])
    except (struct.error, IndexError):
        return None
    return None
