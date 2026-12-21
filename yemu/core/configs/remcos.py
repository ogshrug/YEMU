"""Remcos: the settings are the RCDATA resource SETTINGS: a key length byte, the RC4 key, then the encrypted settings.
Newer builds compress them first with LZNT1 (Windows' RtlCompressBuffer). Fields are separated by "|\\x1e\\x1e\\x1f|":
the C2 list comes first (host:port:TLS, separated by \\x1e), then the botnet name; the mutex is field 14."""

import encodings.utf_16_le  # noqa: F401  (loaded now: after the worker's lockdown, Linux opens no files)
import re

from yemu.core.configs.pe import resource

FAMILY = "Remcos"
RULE = """
rule yemu_config_remcos
{
    meta:
        family = "Remcos"
    strings:
        $settings = "SETTINGS" wide
        $a = "Remcos" ascii wide nocase
        $b = "Breaking-Security" ascii wide nocase
        $c = "Rmc-" ascii wide
    condition:
        uint16(0) == 0x5A4D and $settings and any of ($a, $b, $c)
}
"""
SEPARATOR = b"|\x1e\x1e\x1f|"
MAX_OUT = 1 << 20
_C2 = re.compile(r"([^:\s]{1,253}):(\d{1,5})(?::(\d))?")
_TEXT = re.compile(r"[\x20-\x7e]{1,200}")
_VERSION = re.compile(rb"(\d\.\d{1,2}\.\d{1,2} (?:Pro|Light))")


def rc4(key, data):
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray(len(data))
    i = j = 0
    for n, byte in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[n] = byte ^ s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


def lznt1(buf, limit=MAX_OUT):
    """LZNT1 decompression (MS-XCA 2.5); stops at the first malformed chunk."""
    out = bytearray()
    pos = 0
    while pos + 2 <= len(buf) and len(out) < limit:
        header = int.from_bytes(buf[pos : pos + 2], "little")
        if header == 0:
            break
        size = (header & 0xFFF) + 1
        chunk, pos = buf[pos + 2 : pos + 2 + size], pos + 2 + size
        if not header & 0x8000:
            out += chunk
            continue
        start, i = len(out), 0
        while i < len(chunk):
            flags = chunk[i]
            i += 1
            for bit in range(8):
                if i >= len(chunk):
                    break
                if not flags >> bit & 1:
                    out.append(chunk[i])
                    i += 1
                    continue
                if i + 1 >= len(chunk):
                    return bytes(out)
                token = int.from_bytes(chunk[i : i + 2], "little")
                i += 2
                # the offset takes more bits the further into the chunk the output is
                shift, done = 12, len(out) - start - 1
                while done >= 0x10:
                    done >>= 1
                    shift -= 1
                back, length = (token >> shift) + 1, (token & ((1 << shift) - 1)) + 3
                if back > len(out) - start or len(out) + length > limit:
                    return bytes(out)
                for _ in range(length):
                    out.append(out[-back])
    return bytes(out)


def _text(field):
    if len(field) > 2 and field[1::2].strip(b"\0") == b"":  # UTF-16
        field = field.decode("utf-16-le", "replace").rstrip("\0").encode("latin-1", "replace")
    text = field.rstrip(b"\0").decode("latin-1")
    return text if _TEXT.fullmatch(text) else ""


def _c2(field):
    from yemu.core.configs import is_host

    c2 = []
    for entry in re.split(rb"[\x1e|]", field):
        m = _C2.fullmatch(entry.decode("latin-1").strip("\0 "))
        if m and is_host(m[1]) and 0 < int(m[2]) < 65536:
            c2.append({"host": m[1], "port": int(m[2]), "protocol": "tls" if m[3] == "1" else "tcp"})
    return c2


def extract(data):
    res = resource(data, "SETTINGS")
    if not res or len(res) < 3 or not 1 <= res[0] < len(res) - 1:
        return None
    key = res[1 : 1 + res[0]]
    clear = rc4(key, res[1 + res[0] :])
    # compressed settings keep runs of plain text, the separator too: the reading with the longer C2 list wins
    readings = [f for f in (clear.split(SEPARATOR), lznt1(clear).split(SEPARATOR)) if len(f) > 2]
    fields = max(readings, key=lambda f: len(_c2(f[0])), default=None)
    c2 = _c2(fields[0]) if fields else []
    if not fields or not c2:
        return None
    version = _VERSION.search(data)
    install = _text(fields[10]) if len(fields) > 10 else ""
    return {
        "version": version[1].decode() if version else "",
        "c2": c2,
        "keys": [{"kind": "rc4_key", "value": key.hex()}],
        "campaign_id": _text(fields[1]) if len(fields) > 1 else "",
        "mutex": _text(fields[14]) if len(fields) > 14 else "",
        "other": {"install_name": install} if install else {},
    }
