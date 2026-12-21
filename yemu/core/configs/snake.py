"""Snake Keylogger: the exfiltration settings (SMTP account, FTP, Telegram bot) are base64 strings in the .NET string
heap, DES-ECB encrypted with the first 8 bytes of the MD5 of a fixed key string the builder puts in every build. A key
counts when at least three strings decrypt to text."""

import base64
import binascii
import hashlib
import importlib
import re

# imported here, not in extract(): the worker loads extractors before its lockdown, after which Linux opens no files
from cryptography.hazmat.primitives.ciphers import Cipher, modes

from yemu.core.configs.dotnet import user_strings


def _triple_des():
    # TripleDES moved to "decrepit" in cryptography 43; older releases have it with the other ciphers
    for where in ("decrepit.ciphers.algorithms", "primitives.ciphers.algorithms"):
        try:
            return importlib.import_module(f"cryptography.hazmat.{where}").TripleDES
        except (ImportError, AttributeError):
            continue
    raise ImportError("cryptography has no TripleDES")


TRIPLE_DES = _triple_des()

FAMILY = "Snake Keylogger"
KEY = "BsrOkyiChvpfhAkipZAxnnChkMGkLnAiZhGMyrnJfULiDGkfTkrTELinhfkLkJrkDExMvkEUCxUkUGr"
RULE = f"""
rule yemu_config_snake
{{
    meta:
        family = "Snake Keylogger"
    strings:
        $key = "{KEY}" wide
    condition:
        $key
}}
"""
_B64 = re.compile(r"[A-Za-z0-9+/]{11,}={0,2}")  # one DES block is 11 characters and "="
_TEXT = re.compile(r"[\x20-\x7e]{1,300}")
_EMAIL = re.compile(r"[^@\s]{1,64}@[A-Za-z0-9.-]{1,200}\.[A-Za-z]{2,24}")
_TOKEN = re.compile(r"\d{6,12}:[A-Za-z0-9_-]{30,}")


def des_key(text=KEY):
    return hashlib.md5(text.encode("utf-8")).digest()[:8]


def _cipher(key):
    return Cipher(TRIPLE_DES(key * 3), modes.ECB())  # the same key three times is single DES; the family's format


def _decrypt(key, text):
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None
    if not raw or len(raw) % 8:
        return None
    clear = _cipher(key).decryptor()
    out = clear.update(raw) + clear.finalize()
    pad = out[-1]
    if not 1 <= pad <= 8 or not out.endswith(bytes([pad]) * pad):
        return None
    try:
        value = out[:-pad].decode("utf-8")
    except UnicodeDecodeError:
        return None
    return value if _TEXT.fullmatch(value) else None


def extract(data):
    strings = user_strings(data)
    if KEY not in strings:
        return None
    key = des_key()
    settings = [v for v in (_decrypt(key, s) for s in strings if len(s) % 4 == 0 and _B64.fullmatch(s)) if v]
    if len(settings) < 3:
        return None
    return _config(settings)


def _config(settings):
    from yemu.core.configs import is_host

    emails = [v for v in settings if _EMAIL.fullmatch(v)]
    hosts = [v for v in settings if is_host(v) and not _EMAIL.fullmatch(v)]
    port = next((int(v) for v in settings if v.isdigit() and len(v) <= 5 and 0 < int(v) < 65536), None)
    token = next((v for v in settings if _TOKEN.fullmatch(v)), "")
    chat = next((v for v in settings if re.fullmatch(r"-?\d{6,15}", v) and v not in token), "")
    c2 = [{"host": h, "port": port, "protocol": "smtp"} for h in hosts[:3]]
    c2 += [{"host": m[1], "port": None, "protocol": "ftp", "uri": v} for v in settings
           if (m := re.match(r"ftp://([^/:]+)", v)) and is_host(m[1])]  # fmt: skip
    keys = []
    if emails:
        # the builder writes the sender's address, then its password
        after = settings[settings.index(emails[0]) + 1] if settings.index(emails[0]) + 1 < len(settings) else ""
        if after and not _EMAIL.fullmatch(after) and not is_host(after):
            keys.append({"kind": "smtp_password", "value": after})
    if token:
        keys.append({"kind": "telegram_bot_token", "value": token})
    if not c2 and not keys:
        return None
    other = {"smtp_user": emails[0] if emails else "", "receiver": emails[1] if len(emails) > 1 else "",
             "telegram_chat_id": chat, "settings": len(settings)}  # fmt: skip
    return {"c2": c2, "keys": keys, "other": {k: v for k, v in other.items() if v}}
