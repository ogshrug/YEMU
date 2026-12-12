"""Cobalt Strike beacon: the settings block, XORed with 0x69 (3.x) or 0x2e (4.x), as id/type/length/value entries."""

import re
import struct

FAMILY = "Cobalt Strike"
RULE = """
rule yemu_config_cobaltstrike
{
    meta:
        family = "Cobalt Strike"
    strings:
        $v3 = { 69 68 69 68 69 6B ?? ?? 69 6B 69 68 69 6B ?? ?? 69 6A 69 6B 69 6D }
        $v4 = { 2E 2F 2E 2F 2E 2C ?? ?? 2E 2C 2E 2F 2E 2C ?? ?? 2E 2D 2E 2C 2E 2A }
        $plain = { 00 01 00 01 00 02 ?? ?? 00 02 00 01 00 02 ?? ?? 00 03 00 02 00 04 }
    condition:
        any of them
}
"""
# the block opens with setting 1 (beacon type, a short), 2 (port, a short) and 3 (sleep, an int)
HEADER = (bytes.fromhex("000100010002"), bytes.fromhex("000200010002"), bytes.fromhex("000300020004"))
SHORT, INT, BLOB = 1, 2, 3
BEACON_TYPES = {0: "http", 1: "hybrid http dns", 2: "smb", 4: "tcp", 8: "https", 16: "tcp bind"}
MAX_SETTINGS = 128


def _find(data):
    for key in (0x69, 0x2E, 0x00):
        x = [re.escape(bytes(b ^ key for b in part)) for part in HEADER]
        m = re.search(x[0] + b".." + x[1] + b".." + x[2], data, re.S)
        if m:
            return key, bytes(b ^ key for b in data[m.start() : m.start() + 4096])
    return None, b""


def _settings(block):
    settings, at = {}, 0
    for _ in range(MAX_SETTINGS):
        if at + 6 > len(block):
            break
        sid, kind, size = struct.unpack_from(">HHH", block, at)
        at += 6
        if sid == 0 or kind not in (SHORT, INT, BLOB) or at + size > len(block):
            break
        raw = block[at : at + size]
        at += size
        if kind == SHORT and size == 2:
            settings[sid] = struct.unpack(">H", raw)[0]
        elif kind == INT and size == 4:
            settings[sid] = struct.unpack(">I", raw)[0]
        elif kind == BLOB:
            settings[sid] = raw
    return settings


def _text(raw):
    return raw.split(b"\0", 1)[0].decode("latin-1") if isinstance(raw, bytes) else ""


def extract(data):
    key, block = _find(data)
    if key is None:
        return None
    s = _settings(block)
    if 1 not in s or 8 not in s:
        return None
    btype = BEACON_TYPES.get(s[1], str(s[1]))
    protocol = "https" if btype == "https" else "http" if "http" in btype else btype.split()[0]
    servers = _text(s[8]).split(",")
    c2 = []
    for host, uri in zip(servers[::2], servers[1::2] + [""] * len(servers), strict=False):
        if host:
            c2.append({"host": host.strip(), "port": s.get(2), "protocol": protocol, "uri": uri.strip()})
    other = {"beacon_type": btype, "sleep_ms": s.get(3, ""), "user_agent": _text(s.get(9, b"")),
             "post_uri": _text(s.get(10, b"")), "xor_key": hex(key)}  # fmt: skip
    keys = [{"kind": "rsa_public_key", "value": s[7].rstrip(b"\0").hex()}] if isinstance(s.get(7), bytes) else []
    return {
        "version": "3" if key == 0x69 else "4" if key == 0x2E else "", "c2": c2, "keys": keys,
        "campaign_id": str(s.get(37, "")), "other": other,
    }  # fmt: skip
