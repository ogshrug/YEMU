"""XWorm: settings are base64 strings in the .NET string heap, AES-256-ECB encrypted. The key is the MD5 of the
mutex, a plain string next to them, written twice into 32 bytes (at 0 and at 15). A key counts when at least three
settings decrypt to text."""

import base64
import hashlib
import re

# imported here, not in extract(): the worker loads extractors before its lockdown, after which Linux opens no files
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from yemu.core.configs.dotnet import user_strings

FAMILY = "XWorm"
RULE = """
rule yemu_config_xworm
{
    meta:
        family = "XWorm"
    strings:
        $a = "sendPlugin" wide
        $b = "OfflineGet" wide
        $c = "StartDDos" wide
        $d = "StopDDos" wide
        $e = "PCRestart" wide
        $f = "Xwormmm" wide
    condition:
        3 of them
}
"""
MAX_CANDIDATES = 40
_B64 = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_MUTEX = re.compile(r"[A-Za-z0-9_-]{6,40}")
_TEXT = re.compile(r"[\x20-\x7e]{1,300}")


def key(mutex):
    digest = hashlib.md5(mutex.encode("utf-8")).digest()
    out = bytearray(32)
    out[0:16] = digest
    out[15:31] = digest
    return bytes(out)


def _decrypt(aes_key, raw):
    clear = Cipher(algorithms.AES(aes_key), modes.ECB()).decryptor()  # the family's format, not a choice
    out = clear.update(raw) + clear.finalize()
    pad = out[-1]
    if not 1 <= pad <= 16 or not out.endswith(bytes([pad]) * pad):
        return None
    try:
        text = out[:-pad].decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text if _TEXT.fullmatch(text) else None


def extract(data):
    strings = user_strings(data)
    encrypted = {}
    for s in strings:
        if len(s) % 4 == 0 and _B64.fullmatch(s):
            raw = base64.b64decode(s)
            if len(raw) % 16 == 0:
                encrypted[s] = raw
    if len(encrypted) < 3:
        return None
    # the mutex is often random letters and digits, which can look like base64 too
    candidates = [s for s in strings if _MUTEX.fullmatch(s) and s not in encrypted]
    for mutex in candidates[:MAX_CANDIDATES]:
        aes_key = key(mutex)
        settings = [v for v in (_decrypt(aes_key, raw) for raw in encrypted.values()) if v is not None]
        if len(settings) >= 3:
            return _config(mutex, settings)
    return None


def _config(mutex, settings):
    from yemu.core.configs import is_host

    hosts = next(([h.strip() for h in v.split(",")] for v in settings
                  if v.strip() and all(is_host(h.strip()) for h in v.split(","))), [])  # fmt: skip
    port_at = next((i for i, v in enumerate(settings) if v.isdigit() and 0 < int(v) < 65536), None)
    if not hosts:
        return None
    # the builder's order: host, port, key, splitter
    after = settings[port_at + 1 : port_at + 3] if port_at is not None else []
    token = next((v for v in settings if re.fullmatch(r"\d{6,12}:[A-Za-z0-9_-]{30,}", v)), "")
    other = {
        "key": after[0] if after else "",
        "splitter": after[1] if len(after) > 1 else "",
        "install_name": next((v for v in settings if v.lower().endswith(".exe")), ""),
        "settings": len(settings),
    }
    port = int(settings[port_at]) if port_at is not None else None
    return {
        "version": next((v for v in settings if v.lower().startswith("xworm")), ""),
        "c2": [{"host": h, "port": port, "protocol": "tcp"} for h in hosts],
        "keys": [{"kind": "aes_key_from_mutex", "value": mutex}]
        + ([{"kind": "telegram_bot_token", "value": token}] if token else []),
        "mutex": mutex,
        "other": {k: v for k, v in other.items() if v},
    }
