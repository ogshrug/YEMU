"""Quasar RAT (1.4 and later): the settings are base64 strings in the .NET string heap, encrypted the way AsyncRAT
does (AsyncRAT took the code from Quasar): AES-256-CBC with an HMAC-SHA256 in front, both keys from PBKDF2-SHA1
(50,000 rounds) over the ENCRYPTIONKEY setting, which is plain, and the same fixed salt. A setting only counts when
its HMAC checks out."""

import re

from yemu.core.configs import asyncrat
from yemu.core.configs.dotnet import user_strings

FAMILY = "QuasarRAT"
RULE = """
rule yemu_config_quasar
{
    meta:
        family = "QuasarRAT"
    strings:
        $a = "Quasar.Common" ascii
        $b = "Quasar.Client" ascii
        $c = "Quasar Client" wide
        $d = "QSR_MUTEX_" wide
    condition:
        any of them
}
"""
MAX_CANDIDATES = 12
_HEX_KEY = re.compile(r"[0-9A-F]{40}")
_KEYISH = re.compile(r"[A-Za-z0-9+/=_-]{16,64}")
_B64 = re.compile(r"[A-Za-z0-9+/]{64,}={0,2}")
_HOSTS = re.compile(r"(?:[^:;\s]+:\d{1,5};?)+")
_GUID = re.compile(r"(?:QSR_MUTEX_\w+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})", re.I)


def extract(data):
    strings = user_strings(data)
    encrypted = [s for s in strings if len(s) % 4 == 0 and _B64.fullmatch(s)]
    if not encrypted:
        return None
    # the ENCRYPTIONKEY of the builder: 40 hex digits; other plain strings of a key's length after them
    candidates = [s for s in strings if _HEX_KEY.fullmatch(s)]
    candidates += [s for s in strings if _KEYISH.fullmatch(s) and s not in candidates and s not in encrypted]
    for candidate in candidates[:MAX_CANDIDATES]:
        keys = asyncrat._keys(candidate.encode("utf-8"), asyncrat.SALTS["AsyncRAT"])
        settings = [v for v in (asyncrat._decrypt(keys, s) for s in encrypted) if v is not None]
        if len(settings) >= 2:
            return _config(candidate, settings)
    return None


def _config(key, settings):
    from yemu.core.configs import is_host

    hosts_at = next((i for i, v in enumerate(settings) if _HOSTS.fullmatch(v)), None)
    if hosts_at is None:
        return None
    c2 = []
    for entry in filter(None, settings[hosts_at].split(";")):
        host, _, port = entry.rpartition(":")
        if is_host(host) and port.isdigit():
            c2.append({"host": host, "port": int(port), "protocol": "tcp"})
    after = settings[hosts_at + 1 : hosts_at + 6]
    mutex_at = next((i for i, v in enumerate(after) if _GUID.fullmatch(v)), None)
    other = {"settings": len(settings)}
    if mutex_at is not None:
        # the builder's order: sub-directory, install name, mutex, startup key, tag
        names = {mutex_at - 2: "subdirectory", mutex_at - 1: "install_name", mutex_at + 1: "startup_key",
                 mutex_at + 2: "tag"}  # fmt: skip
        other.update({name: after[i] for i, name in names.items() if 0 <= i < len(after) and len(after[i]) <= 100})
    return {
        "version": next((v for v in settings[:hosts_at] if re.fullmatch(r"\d+\.\d+\.\d+(\.\d+)?", v)), ""),
        "c2": c2,
        "keys": [{"kind": "aes_master_key", "value": key}],
        "mutex": after[mutex_at] if mutex_at is not None else "",
        "campaign_id": other.pop("tag", ""),
        "other": other,
    }
