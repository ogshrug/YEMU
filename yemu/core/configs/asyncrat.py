"""AsyncRAT (and DcRat): settings are base64 strings in the .NET string heap, each AES-256-CBC encrypted with an
HMAC-SHA256 in front; both keys come from PBKDF2-SHA1 (50,000 rounds) over the Key setting and a fixed salt. A
setting only counts when its HMAC checks out."""

import base64
import hashlib
import hmac
import re

# imported here, not in extract(): the worker loads extractors before its lockdown, after which Linux opens no files
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

FAMILY = "AsyncRAT"
RULE = """
rule yemu_config_asyncrat
{
    meta:
        family = "AsyncRAT"
    strings:
        $master = "masterKey can not be null or empty." wide
        $input = "nput can not be null." wide  // "Input ..." in DcRat, "input ..." in AsyncRAT 0.5.8
    condition:
        all of them
}
"""
SALTS = {
    "AsyncRAT": bytes.fromhex("bfeb1e56fbcd973bb219022430a57843003d5644d21e62b9d4f180e7e6c33941"),
    "DcRat": b"DcRatByqwqdanchun",
}
ROUNDS = 50000
MAX_CANDIDATES = 12
# base64 strings in the .NET user-string heap: UTF-16LE
_VERSION = re.compile(r"\d+(\.\d+)+[^,]*")
_B64 = re.compile(rb"((?:[A-Za-z0-9+/]\x00){16,}(?:=\x00){0,2})")


def _strings(data):
    out = []
    for m in _B64.finditer(data[: 32 << 20]):
        text = m.group(1).decode("utf-16-le")
        if len(text) % 4 == 0 and text not in out:
            out.append(text)
    return out[:400]


def _decrypt(keys, text):
    aes_key, auth_key = keys
    try:
        raw = base64.b64decode(text, validate=True)
    except ValueError:
        return None
    if len(raw) < 64 or (len(raw) - 48) % 16:
        return None
    mac, iv, body = raw[:32], raw[32:48], raw[48:]
    if not hmac.compare_digest(mac, hmac.new(auth_key, iv + body, hashlib.sha256).digest()):
        return None
    clear = Cipher(algorithms.AES(aes_key), modes.CBC(iv)).decryptor()
    out = clear.update(body) + clear.finalize()
    unpad = padding.PKCS7(128).unpadder()
    try:
        return (unpad.update(out) + unpad.finalize()).decode("utf-8", "replace")
    except ValueError:
        return None


def _keys(master, salt):
    derived = hashlib.pbkdf2_hmac("sha1", master, salt, ROUNDS, 96)
    return derived[:32], derived[32:]


def extract(data):
    strings = _strings(data)
    # the Key setting: base64 of the master key, short; the encrypted settings are the long ones
    candidates = [s for s in strings if 24 <= len(s) <= 64][:MAX_CANDIDATES]
    encrypted = [s for s in strings if len(s) >= 88]
    for candidate in candidates:
        try:
            master = base64.b64decode(candidate, validate=True)
        except ValueError:
            continue
        for variant, salt in SALTS.items():
            keys = _keys(master, salt)
            settings = [v for v in (_decrypt(keys, s) for s in encrypted) if v is not None]
            if settings:
                return _config(variant, candidate, settings)
    return None


def _config(variant, key, settings):
    """The settings by what they hold: the port list, the host list, the version, the mutex."""
    from yemu.core.configs import is_host

    ports = next(([int(p) for p in v.split(",")] for v in settings if re.fullmatch(r"\d{1,5}(,\d{1,5})*", v)), [])
    hosts = next(([h.strip() for h in v.split(",")] for v in settings
                  if not v.isdigit() and v.strip() and all(is_host(h.strip()) for h in v.split(","))), [])  # fmt: skip
    c2 = [{"host": h, "port": p, "protocol": "tcp"} for h in hosts for p in (ports or [0])]
    return {
        "version": next((v for v in settings if _VERSION.fullmatch(v) and not is_host(v)), ""), "c2": c2,
        "keys": [{"kind": "aes_master_key", "value": key}],
        "mutex": next((v for v in settings if v.startswith(("AsyncMutex", "DcRatMutex"))), ""),
        "other": {"variant": variant, "settings": len(settings)},
    }  # fmt: skip
