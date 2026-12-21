"""
Malware configuration extraction: a family's C2 addresses, keys and campaign ID, read out of a file or a memory dump.

Each extractor is a module in this package with FAMILY, a YARA rule (RULE) that selects it, and extract(data), which
returns the configuration or None. A match alone names nothing: only a configuration that decodes and checks out
does. Results use the field names of MaCo (CybercentreCanada/Maco): family, version, c2 [{host, port, protocol,
uri}], keys [{kind, value}], campaign_id, mutex, other. The data is hostile; extractors run in the locked-down
worker and every value they return is cut to plain, short strings.
"""

import importlib
import re

NAMES = ("cobaltstrike", "metasploit", "mirai", "xorddos", "asyncrat", "njrat", "xworm", "quasar", "remcos", "snake")
MAX_TARGET = 64 << 20
MAX_C2 = 50
MAX_VALUE = 300
_DOMAIN = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$", re.I)


def extractors():
    return [importlib.import_module(f"yemu.core.configs.{name}") for name in NAMES]


def rules_source():
    return "\n".join(m.RULE for m in extractors())


def is_host(value):
    """A domain name or an IPv4 address."""
    if not value or len(value) > 253:
        return False
    parts = value.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return all(int(p) < 256 for p in parts)
    return bool(_DOMAIN.match(value))


def _s(value):
    return str(value)[:MAX_VALUE]


def clean(config, family):
    """The extractor's result as plain, bounded data; None when it names no C2 and no key."""
    if not isinstance(config, dict):
        return None
    c2 = []
    for c in config.get("c2", [])[:MAX_C2]:
        port = c.get("port")
        c2.append({
            "host": _s(c.get("host", "")), "port": int(port) if isinstance(port, int) and 0 < port < 65536 else None,
            "protocol": _s(c.get("protocol", ""))[:10], "uri": _s(c.get("uri", "")),
        })  # fmt: skip
    keys = [{"kind": _s(k.get("kind", ""))[:40], "value": _s(k.get("value", ""))} for k in config.get("keys", [])[:20]]
    if not c2 and not keys:
        return None
    other = {_s(k)[:40]: _s(v) for k, v in list((config.get("other") or {}).items())[:20]}
    return {
        "family": family, "version": _s(config.get("version", "")), "c2": c2, "keys": keys,
        "campaign_id": _s(config.get("campaign_id", "")), "mutex": _s(config.get("mutex", "")), "other": other,
    }  # fmt: skip


def prepare(args):
    """The worker's task: compile the selection rules and open every target now (before the lockdown)."""
    import mmap
    import os

    import yara

    rules = yara.compile(source=rules_source())
    modules = {m.FAMILY: m for m in extractors()}
    targets = []
    for label, path in args["targets"]:
        try:
            with open(path, "rb") as f:
                size = os.fstat(f.fileno()).st_size
                if 0 < size <= MAX_TARGET:
                    targets.append((label, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)))
        except OSError:
            continue

    def run():
        found = []
        for label, data in targets:
            families = {m.meta.get("family") for m in rules.match(data=data)}
            for family in sorted(f for f in families if f in modules):
                try:
                    config = clean(modules[family].extract(bytes(data)), family)
                except Exception:  # noqa: BLE001  (a malformed or lying configuration)
                    config = None
                if config:
                    found.append({**config, "source": label})
        return found

    return run


def iocs(configs):
    """(type, value) for the network IOC list: each C2 host, and host:port."""
    out = []
    for c in configs:
        for c2 in c["c2"]:
            host = c2["host"]
            if not is_host(host):
                continue
            kind = "ip" if host.replace(".", "").isdigit() else "domain"
            out.append((kind, host))
            if c2["port"]:
                out.append(("c2", f"{host}:{c2['port']}"))
    return list(dict.fromkeys(out))


def findings(configs):
    """(score findings, reasons)."""
    if not configs:
        return {}, []
    reasons = []
    for c in configs[:5]:
        where = ", ".join(f"{x['host']}:{x['port']}" if x["port"] else x["host"] for x in c["c2"][:3]) or "no C2"
        more = f" and {len(c['c2']) - 3} more" if len(c["c2"]) > 3 else ""
        reasons.append({
            "kind": "config",
            "text": f"The {c['family']} configuration was decoded from {c['source']}: C2 {where}{more}"
                    + (f", campaign {c['campaign_id']}" if c["campaign_id"] else "") + ".",
        })  # fmt: skip
    return {"malware_configs": len(configs)}, reasons
