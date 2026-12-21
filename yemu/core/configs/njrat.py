"""njRAT (Bladabindi): plain settings in the .NET string heap, next to the field separator ("|'|'|" in most builds).
Before it come the host, the port and the registry key (also the mutex); after it, the campaign name in base64 and
the version. The host and port must check out for a configuration to count."""

import base64
import binascii
import re

from yemu.core.configs.dotnet import user_strings

FAMILY = "njRAT"
RULE = """
rule yemu_config_njrat
{
    meta:
        family = "njRAT"
    strings:
        $sep = "|'|'|" wide
        $a = "netsh firewall" wide nocase
        $b = "SEE_MASK_NOZONECHECKS" wide
        $c = "ping 0 -n 2" wide nocase
        $d = "[ENTER]" wide
        $e = "Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run" wide nocase
    condition:
        $sep and any of ($a, $b, $c, $d, $e)
}
"""
SEPARATORS = ("|'|'|", "|'L'|", "|Kiler|", "|Coringa|")
_VERSION = re.compile(r"(?:\d+\.\d+[A-Za-z]{0,4}|im\d+|[A-Za-z]{2,12}\s?\d[\w.]{0,6})")
_PRINTABLE = re.compile(r"[\x20-\x7e]{1,100}")


def _b64_text(value):
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text if _PRINTABLE.fullmatch(text) else None


def _host(value):
    from yemu.core.configs import is_host

    if is_host(value):
        return value
    decoded = _b64_text(value)  # some builds keep the host in base64 too
    return decoded if decoded and is_host(decoded) else None


def extract(data):
    strings = user_strings(data)
    for sep in SEPARATORS:
        if sep not in strings:
            continue
        i = strings.index(sep)
        before, after = strings[max(0, i - 6) : i], strings[i + 1 : i + 6]
        for j in range(len(before) - 1, 0, -1):
            port, host = before[j], _host(before[j - 1])
            if port.isdigit() and 0 < int(port) < 65536 and host:
                break
        else:
            continue
        rest = before[j + 1 :]
        campaign_at = next((k for k, v in enumerate(after) if _b64_text(v)), None)
        version = ""
        if campaign_at is not None and campaign_at + 1 < len(after) and _VERSION.fullmatch(after[campaign_at + 1]):
            version = after[campaign_at + 1]
        return {
            "version": version,
            "c2": [{"host": host, "port": int(port), "protocol": "tcp"}],
            "campaign_id": _b64_text(after[campaign_at]) if campaign_at is not None else "",
            "mutex": rest[0] if rest and re.fullmatch(r"\w{4,64}", rest[0]) else "",
            "other": {"separator": sep},
        }
    return None
