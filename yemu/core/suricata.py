"""
Suricata over a run's PCAP: network signatures (ET Open, fetched with suricata-update) on the host.

Suricata isn't bundled (it's GPLv2 native code with its own packages): YEMU uses the one installed, from [suricata].path
or the PATH. It parses hostile packets, so it runs like Volatility, under the parser worker's limits
(isolate.run_program: no network, capped memory and CPU, Low integrity on Windows), and its eve.json is read in the
locked-down worker. A severity-1 alert outside ET's INFO, POLICY and HUNTING rules adds [scoring].suricata_alert, once.

HTTPS stays encrypted in the PCAP. The fake internet logs what it decrypted, so those requests are written to a
plaintext PCAP of their own and checked in a second pass, labelled "decrypted HTTPS" in the report.
"""

import asyncio
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from yemu import paths
from yemu.core import isolate, programs
from yemu.core.qemu_tools import NO_WINDOW

MAX_ALERTS = 1000
RULES_FILE = "suricata.rules"
MANIFEST = "manifest.json"
WINDOWS_DIRS = (r"C:\Program Files\Suricata",)
CONFIG = """%YAML 1.1
---
vars:
  address-groups:
    HOME_NET: "[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fec0::/10,fe80::/10]"
    EXTERNAL_NET: "!$HOME_NET"
    HTTP_SERVERS: "$HOME_NET"
    SMTP_SERVERS: "$HOME_NET"
    SQL_SERVERS: "$HOME_NET"
    DNS_SERVERS: "$HOME_NET"
    TELNET_SERVERS: "$HOME_NET"
    AIM_SERVERS: "$EXTERNAL_NET"
    DC_SERVERS: "$HOME_NET"
    DNP3_SERVER: "$HOME_NET"
    DNP3_CLIENT: "$HOME_NET"
    MODBUS_CLIENT: "$HOME_NET"
    MODBUS_SERVER: "$HOME_NET"
    ENIP_CLIENT: "$HOME_NET"
    ENIP_SERVER: "$HOME_NET"
  port-groups:
    HTTP_PORTS: "80"
    SHELLCODE_PORTS: "!80"
    ORACLE_PORTS: 1521
    SSH_PORTS: 22
    DNP3_PORTS: 20000
    MODBUS_PORTS: 502
    FILE_DATA_PORTS: "[$HTTP_PORTS,110,143]"
    FTP_PORTS: 21
    GENEVE_PORTS: 6081
    VXLAN_PORTS: 4789
    TEREDO_PORTS: 3544
default-rule-path: {rules}
rule-files:
  - {rules_file}
{classification}
default-log-dir: {logs}
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert:
            metadata: yes
logging:
  default-log-level: notice
  outputs:
    - console:
        enabled: yes
"""


# suricata-update copies its download from a temporary file that is still open, which Windows only allows when the
# file isn't delete-on-close
UPDATE = (
    "import functools, tempfile; "
    "tempfile.NamedTemporaryFile = functools.partial(tempfile.NamedTemporaryFile, delete=False); "
    "from suricata.update.main import main; main()"
)


class SuricataError(RuntimeError):
    pass


def binary(cfg):
    """The suricata executable: [suricata].path, the PATH, then its Windows install folder; None when missing."""
    given = (cfg or {}).get("path") or ""
    if given:
        return programs.which(given)
    found = programs.which("suricata")
    if found:
        return found
    if sys.platform == "win32":
        for folder in WINDOWS_DIRS:
            exe = Path(folder) / "suricata.exe"
            if exe.is_file():
                return str(exe)
    return None


def rules_dir(cfg=None):
    given = (cfg or {}).get("rules") or ""
    return Path(given) if given else paths.data_dir() / "suricata" / "rules"


def rules_status(cfg=None):
    """{"path", "rules" (count), "sha256", "updated", "source"} of the installed rules, or None."""
    folder = rules_dir(cfg)
    try:
        return json.loads((folder / MANIFEST).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        pass
    if (folder / RULES_FILE).is_file():  # rules put there by hand
        return _manifest(folder, "local")
    return None


def _manifest(folder, source):
    data = (folder / RULES_FILE).read_bytes()
    count = sum(1 for line in data.splitlines() if line.lstrip()[:5] in (b"alert", b"drop ", b"pass ", b"rejec"))
    return {
        "path": str(folder / RULES_FILE), "rules": count, "sha256": hashlib.sha256(data).hexdigest(),
        "updated": datetime.now(timezone.utc).isoformat(timespec="seconds"), "source": source,
    }  # fmt: skip


def _update_command():
    if sys.platform != "win32" and (tool := programs.which("suricata-update")):
        return [tool]
    python = programs.which("python") if getattr(sys, "frozen", False) else sys.executable
    if not python:
        raise SuricataError("suricata-update needs Python on the PATH (then: python -m pip install suricata-update)")
    return [python, "-c", UPDATE]


def update_rules(cfg, suricata=None):
    """Fetch ET Open with suricata-update (the user asks for it: it goes online) into rules_dir; the manifest records
    the result's SHA-256. ET Open has no versioned releases; suricata-update checks each download against the
    checksum the source publishes. Returns the manifest."""
    command = _update_command()
    folder = rules_dir(cfg)
    state = paths.data_dir() / "suricata" / "state"
    folder.mkdir(parents=True, exist_ok=True)
    state.mkdir(parents=True, exist_ok=True)
    argv = [*command, "--data-dir", str(state), "--output", str(folder), "--no-test", "--no-reload", "--quiet"]
    if suricata := suricata or binary(cfg):
        argv += ["--suricata", suricata]  # rules for the installed version
    try:
        with tempfile.TemporaryDirectory(prefix="yemu-rules-") as empty:  # `python -c` imports from the working folder
            env = {**os.environ, "TMP": empty, "TEMP": empty, "TMPDIR": empty}  # what UPDATE leaves goes with it
            proc = subprocess.run(argv, cwd=empty, env=env, capture_output=True, text=True, timeout=900, **NO_WINDOW)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise SuricataError(f"suricata-update could not run: {e} (pip install suricata-update)") from None
    if proc.returncode != 0 or not (folder / RULES_FILE).is_file():
        raise SuricataError(f"suricata-update failed: {(proc.stderr or proc.stdout).strip()[-600:]}")
    for name in ("classification.config", "reference.config"):
        made = state / name
        if made.is_file() and not (folder / name).is_file():
            shutil.copyfile(made, folder / name)
    manifest = _manifest(folder, "et/open")
    (folder / MANIFEST).write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def config_text(rules, logs):
    classification = rules / "classification.config"
    return CONFIG.format(
        rules=json.dumps(str(rules)),
        rules_file=RULES_FILE,
        classification=f"classification-file: {json.dumps(str(classification))}" if classification.is_file() else "",
        logs=json.dumps(str(logs)),
    )


def run_once(suricata, pcap, rules, workdir, timeout, memory_mb, confine=True):
    """Suricata over one PCAP in workdir (its eve.json lands there); raises SuricataError when it fails."""
    workdir = Path(workdir)
    (workdir / "suricata.yaml").write_text(config_text(Path(rules), workdir), encoding="utf-8")
    argv = [suricata, "-c", str(workdir / "suricata.yaml"), "-r", str(pcap), "-k", "none", "-l", str(workdir),
            "--runmode", "single"]  # fmt: skip
    try:
        out = isolate.run_program(
            argv, workdir=workdir, timeout=timeout, memory_mb=memory_mb, network=False, confine=confine
        )
    except isolate.ParserError as e:
        raise SuricataError(str(e)) from None
    if out["code"] != 0:
        raise SuricataError(f"Suricata exited with code {out['code']}: {out['stderr'].strip()[-600:]}")
    return workdir / "eve.json"


def parse_eve(lines, limit=MAX_ALERTS):
    """The alerts in an eve.json (its lines: an open file): [{time, sid, rev, signature, category, severity, proto,
    src, dst, app_proto, hostname, url}], each (sid, src, dst) once. Every field comes from hostile packets: kept
    as plain strings, cut."""
    alerts: list[dict] = []
    seen = set()
    for line in lines:
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if not isinstance(e, dict) or e.get("event_type") != "alert" or not isinstance(e.get("alert"), dict):
            continue
        a = e["alert"]
        http = e["http"] if isinstance(e.get("http"), dict) else {}
        src = f"{e.get('src_ip', '')}:{e.get('src_port', '')}".rstrip(":")
        dst = f"{e.get('dest_ip', '')}:{e.get('dest_port', '')}".rstrip(":")
        key = (a.get("signature_id"), src, dst)
        if key in seen:
            continue
        seen.add(key)
        alerts.append({
            "time": _s(e.get("timestamp"), 40), "sid": _int(a.get("signature_id")), "rev": _int(a.get("rev")),
            "signature": _s(a.get("signature")), "category": _s(a.get("category")),
            "severity": _int(a.get("severity")), "proto": _s(e.get("proto"), 10), "src": _s(src, 60),
            "dst": _s(dst, 60), "app_proto": _s(e.get("app_proto"), 20), "hostname": _s(http.get("hostname")),
            "url": _s(http.get("url")),
        })  # fmt: skip
        if len(alerts) >= limit:
            break
    return alerts


def _s(value, limit=300):
    return str(value)[:limit] if value is not None else ""


def _int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


# --- decrypted HTTPS as a plaintext capture -------------------------------------------------------------------


def synthetic_pcap(requests, path):
    """Write the fake internet's decrypted HTTPS requests ([{method, host, path, user_agent, body, dst_ip,
    dst_port}]) as plain HTTP/1.1 TCP sessions to port 80, so HTTP signatures can see them. Returns how many."""
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)]  # pcap header, Ethernet
    t = time.time()
    count = 0
    for i, r in enumerate(requests):
        if not isinstance(r, dict):
            continue
        method, target = str(r.get("method") or "GET")[:16], str(r.get("path") or "/")[:2000]
        head = f"{method} {target} HTTP/1.1\r\nHost: {str(r.get('host') or '')[:255]}\r\n"
        if r.get("user_agent"):
            head += f"User-Agent: {str(r['user_agent'])[:500]}\r\n"
        body = str(r.get("body") or "").encode("latin-1", "replace")
        if body:
            head += f"Content-Length: {len(body)}\r\n"
        request = (head + "\r\n").encode("latin-1", "replace") + body
        response = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
        client = ("10.0.2.15", 40000 + i % 20000)
        server = (_ipv4(r.get("dst_ip")) or "203.0.113.1", 80)
        for packet in _session(client, server, request, response):
            out.append(struct.pack("<IIII", int(t), int((t % 1) * 1e6), len(packet), len(packet)) + packet)
            t += 0.001
        count += 1
    Path(path).write_bytes(b"".join(out))
    return count


def _ipv4(value):
    parts = str(value or "").split(".")
    return value if len(parts) == 4 and all(p.isdigit() and int(p) < 256 for p in parts) else None


def _session(client, server, request, response):
    c_seq, s_seq = 1000, 5000
    syn, ack, psh, fin = 0x02, 0x10, 0x08, 0x01
    return [
        _packet(client, server, c_seq, 0, syn),
        _packet(server, client, s_seq, c_seq + 1, syn | ack),
        _packet(client, server, c_seq + 1, s_seq + 1, ack),
        _packet(client, server, c_seq + 1, s_seq + 1, psh | ack, request),
        _packet(server, client, s_seq + 1, c_seq + 1 + len(request), ack),
        _packet(server, client, s_seq + 1, c_seq + 1 + len(request), psh | ack, response),
        _packet(client, server, c_seq + 1 + len(request), s_seq + 1 + len(response), ack),
        _packet(client, server, c_seq + 1 + len(request), s_seq + 1 + len(response), fin | ack),
        _packet(server, client, s_seq + 1 + len(response), c_seq + 2 + len(request), fin | ack),
        _packet(client, server, c_seq + 2 + len(request), s_seq + 2 + len(response), ack),
    ]


def _packet(src, dst, seq, ack, flags, payload=b""):
    tcp = struct.pack("!HHIIBBHHH", src[1], dst[1], seq, ack, 5 << 4, flags, 65535, 0, 0) + payload
    ip = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0x4000, 64, 6, 0, _addr(src[0]), _addr(dst[0])
    )  # checksums left 0: Suricata runs with -k none
    return b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00" + ip + tcp


def _addr(ip):
    return bytes(int(p) for p in ip.split("."))


# --- a run ---------------------------------------------------------------------------------------------------


async def scan(cfg, pcap, decrypted, parse, notify, confine=True):
    """Suricata over the run's PCAP, then over the decrypted HTTPS requests. Returns {"alerts", "decrypted_alerts",
    "rules", "version", "errors"} for the report, or None when Suricata is off. parse(task, args) is the
    orchestrator's isolated parser."""
    if not cfg.get("enabled", True):
        return None
    suricata = binary(cfg)
    if not suricata:
        notify("Suricata isn't installed: network signatures skipped (see README, Suricata).")
        return None
    status = rules_status(cfg)
    if not status:
        notify("Suricata has no rules yet: run `yemu update suricata` (fetches ET Open).", "WARN")
        return None
    result = {"alerts": [], "decrypted_alerts": [], "rules": status, "errors": []}
    timeout, memory_mb = int(cfg.get("timeout", 300)), int(cfg.get("memory_mb", 3072))
    work = Path(tempfile.mkdtemp(prefix="yemu-suricata-"))
    try:
        jobs = []
        if pcap and os.path.isfile(pcap) and os.path.getsize(pcap) > 24:
            jobs.append(("alerts", pcap))
        https = [r for r in decrypted or [] if isinstance(r, dict) and r.get("kind") == "http" and r.get("tls")]
        if https:
            fake = work / "decrypted-https.pcap"
            synthetic_pcap(https, fake)
            jobs.append(("decrypted_alerts", fake))
        if not jobs:
            return result
        notify("Running Suricata over the capture...")
        for key, capture in jobs:
            folder = work / key
            folder.mkdir()
            try:
                eve = await asyncio.to_thread(
                    run_once, suricata, capture, rules_dir(cfg), folder, timeout, memory_mb, confine
                )
                result[key] = await parse("suricata_eve", {"path": str(eve)}) if eve.is_file() else []
            except (SuricataError, isolate.ParserError) as e:
                result["errors"].append(f"{key}: {e}")
                notify(f"Suricata failed: {e}", "WARN")
        found = len(result["alerts"]) + len(result["decrypted_alerts"])
        notify(f"Suricata: {found} alert(s)", "WARN" if found else "INFO")
        return result
    finally:
        shutil.rmtree(work, ignore_errors=True)
