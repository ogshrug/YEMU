"""XorDDoS: its C2 list and other strings are XORed with a 16-character key, kept in clear in the binary
(BB2FA36AAA9541F0 in every variant reported so far); each encoded string starts at the key's first character."""

import re

FAMILY = "XorDDoS"
RULE = """
rule yemu_config_xorddos
{
    meta:
        family = "XorDDoS"
    strings:
        $key = "BB2FA36AAA9541F0"
    condition:
        uint32(0) == 0x464c457f and $key
}
"""
KEYS = (b"BB2FA36AAA9541F0",)
_C2 = re.compile(rb"((?:[a-z0-9-]{1,63}\.)+[a-z]{2,24}|(?:\d{1,3}\.){3}\d{1,3}):(\d{1,5})\x00", re.I)


def _decoded(data, key, shift):
    """data XORed with the key, aligned so the key starts at offsets equal to shift modulo its length."""
    pad = (-shift) % len(key)
    stream = (key[pad:] + key * (len(data) // len(key) + 2))[: len(data)]
    return (int.from_bytes(data, "big") ^ int.from_bytes(stream, "big")).to_bytes(len(data), "big")


def extract(data):
    data = data[: 8 << 20]
    for key in KEYS:
        if key not in data:
            continue
        c2 = []
        for shift in range(len(key)):
            for m in _C2.finditer(_decoded(data, key, shift)):
                port = int(m.group(2))
                if (m.start() - shift) % len(key) or not 0 < port < 65536:
                    continue  # an encoded string starts where the key does
                c2.append({"host": m.group(1).decode("ascii").lower(), "port": port, "protocol": "tcp"})
        if c2:
            unique = list({(c["host"], c["port"]): c for c in c2}.values())
            return {"c2": unique[:20], "keys": [{"kind": "xor", "value": key.decode("ascii")}]}
    return None
