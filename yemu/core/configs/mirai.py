"""Mirai and its forks: the string table is XORed with one byte (0x22 in the original, from the key 0xdeadbeef), and
holds the C2 and report domains next to strings like /dev/watchdog. The key is found from that string."""

import re

FAMILY = "Mirai"
RULE = """
rule yemu_config_mirai
{
    meta:
        family = "Mirai"
    strings:
        $watchdog = "/dev/watchdog" xor(1-255)
        $misc = "/dev/misc/watchdog" xor(1-255)
    condition:
        uint32(0) == 0x464c457f and all of them
}
"""
ANCHOR = b"/dev/watchdog"
_DOMAIN = re.compile(rb"(?:[a-z0-9-]{1,63}\.)+[a-z]{2,24}", re.I)
_IP = re.compile(rb"(?:\d{1,3}\.){3}\d{1,3}")
# names in the table that aren't C2s
NOT_C2 = {b"/proc/net/tcp", b"resolv.conf"}


def _key(data):
    for key in range(1, 256):
        if bytes(b ^ key for b in ANCHOR) in data:
            return key
    return None


def extract(data):
    key = _key(data)
    if key is None:
        return None
    # each table string is a C literal: its bytes, encoded (with an encoded NUL), then the compiler's real NUL
    hosts: list[bytes] = []
    for chunk in data[: 16 << 20].split(b"\0"):
        if not 4 <= len(chunk) <= 256:
            continue
        text = bytes(b ^ key for b in chunk).rstrip(b"\0")
        if (_DOMAIN.fullmatch(text) or _IP.fullmatch(text)) and text not in NOT_C2 and text.lower() not in hosts:
            hosts.append(text.lower())
    if not hosts:
        return None
    return {
        "c2": [{"host": h.decode("ascii"), "protocol": "tcp"} for h in hosts[:10]],
        "keys": [{"kind": "table_xor", "value": hex(key)}],
    }
