"""
Turns the raw DB rows of an analysis into one normalized report structure,
shared by the GUI, the CLI and the PDF export.
"""

import json
import re
from collections import Counter
from datetime import datetime, timezone

from yemu.core import attack, screenshots


def _loads(value, default):
    if isinstance(value, str):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return default
    return value if value is not None else default


def printable(hex_bytes, limit=80):
    """The first bytes a sample sent (hex, as the fake internet logs them) as text, non-printables as '.'."""
    try:
        data = bytes.fromhex(hex_bytes)
    except (TypeError, ValueError):
        return ""
    text = "".join(chr(b) if 32 <= b < 127 else "." for b in data[:limit])
    return text + ("..." if len(data) > limit else "")


def describe_event(event_type, det):
    """One-line human description of a behaviour event."""
    if event_type == "process":
        if det.get("msg"):
            return det["msg"]
        action = det.get("action", "")
        if action == "execute":
            return f"exec {det.get('cmdline') or det.get('path', '')}"
        if action == "fork":
            return f"{det.get('process_name', 'process')} spawned PID {det.get('child_pid', '?')}"
        return f"{action} {det.get('path', '')}".strip()
    failed = f" (failed: {det['result']})" if det.get("result") else ""
    if event_type == "network":
        if det.get("source") in ("pcap", "config"):
            return f"{det.get('type', 'ioc')}: {det.get('value', '')}"
        if det.get("action") == "dns":
            return f"DNS lookup {det.get('query', '?')}"
        if det.get("action") == "http":
            scheme = "HTTPS" if det.get("tls") else "HTTP"
            return f"{scheme} {det.get('method', '?')} {det.get('host') or det.get('dst_ip', '?')}{det.get('path', '')}"
        if det.get("action") == "tls":
            where = f"TLS to {det.get('sni') or '?'} ({det.get('dst_ip', '?')}:{det.get('dst_port', '?')})"
            if det.get("decrypted"):
                return f"{where}, decrypted"
            if det.get("error"):  # usually the client refusing the certificate: pinned, or its own CA list
                return f"{where}, certificate refused: {det['error']}"
            return where
        if det.get("action") == "relay":  # an address the analyst let through to the real internet
            where = f"{det.get('dst_ip', '?')}:{det.get('dst_port', '?')}"
            if det.get("name"):
                where = f"{det['name']} ({where})"
            if det.get("result", "relayed") != "relayed":
                return f"real internet {where} ({det['result']})"
            return f"real internet {where}: {det.get('bytes_out', 0)} bytes out, {det.get('bytes_in', 0)} in"
        sent = f" sent {printable(det['first_bytes'])!r}" if det.get("first_bytes") else ""
        return f"connect {det.get('dst_ip', '?')}:{det.get('dst_port', '?')}{sent}{failed}"
    if event_type == "file":
        action, path = det.get("action", "access"), det.get("path", "")
        if action == "rename":
            return f"rename {det.get('src', '?')} -> {path}{failed}"
        if action == "link":
            return f"link {path} -> {det.get('target', '?')}{failed}"
        if action == "chmod":
            return f"chmod {det.get('mode', '')} {path}{failed}".replace("  ", " ")
        if det.get("source") == "fsdiff":
            return f"changed on disk: {path}"
        if det.get("source") == "diskdiff":
            if action == "dropped":
                rules = f" (YARA: {', '.join(det['yara'])})" if det.get("yara") else ""
                return f"dropped {path} sha256 {det.get('sha256', '')[:16]}...{rules}"
            return f"{action} on disk: {path}"
        return f"{action} {path}{failed}"
    if event_type == "registry":
        data = f" = {det['data']}" if det.get("data") else ""
        return f"registry {det.get('action', '?')} {det.get('path', '')}{data}{failed}"
    if event_type == "yara":
        return f"YARA {det.get('rule', '?')} ({det.get('source', '?')})"
    if event_type == "error":
        return det.get("error", str(det))
    return json.dumps(det)[:200]


# what the report's Sigma and Suricata sections say about the score
SIGMA_SCORED = "A rule rated high or critical adds to the score, once."
SURICATA_SCORED = "A severity 1 alert adds to the score, once, unless it is one of ET's INFO, POLICY or HUNTING rules."

CHANGING = {"write", "rename", "delete", "mkdir", "chmod", "link"}


WINDOWS_PATH = re.compile(r"[A-Za-z]:\\|\\\\")


def _changed_files(parsed):
    out, seen = [], set()
    for e in parsed:
        det = e["details"]
        if e["type"] != "file" or det.get("result"):
            continue
        action = det.get("action")
        source = det.get("source")
        traced = source not in ("fsdiff", "diskdiff")
        if traced:
            source = "procmon" if WINDOWS_PATH.match(det.get("path", "")) else "strace"
        if (traced and action not in CHANGING) or (source, det.get("path")) in seen:
            continue
        seen.add((source, det.get("path")))
        out.append({"path": det.get("path", ""), "action": action, "process": e["process"], "source": source})
    return out


def archive_text(archive):
    """'run.exe from sample.zip (zip, SHA-256 ...)' for a sample unpacked from an archive, else ''."""
    if not archive:
        return ""
    sha = f", SHA-256 {archive['sha256']}" if archive.get("sha256") else ""
    return f"{archive.get('member', '?')} from {archive.get('archive', '?')} ({archive.get('kind', 'archive')}{sha})"


def internet_text(net):
    """One line for a run that had the real internet (internet.py), else ""."""
    if not net:
        return ""
    out = f"REAL, through {net.get('via', '?')}"
    if net.get("exit_address"):
        out += f" (seen as {net['exit_address']})"
    out += f": {net.get('connections', 0)} connections, {net.get('refused', 0)} requests refused"
    out += f", {net.get('bytes_out', 0):,} bytes sent, {net.get('bytes_in', 0):,} received"
    return out + (f". Cut: {net['cut']}" if net.get("cut") else "")


def url_text(url):
    """One line for a sample fetched from a URL: where it was asked for and where the file came from."""
    if not url:
        return ""
    hops = len(url.get("chain") or []) - 1
    end = url.get("final_url") or url.get("url", "?")
    if end == url.get("url"):
        return end
    return f"{url.get('url', '?')} -> {end} ({hops} step{'s' if hops != 1 else ''})"


def hop_text(hop):
    """One step of a URL's redirect chain."""
    if hop.get("error"):
        return f"{hop.get('url', '?')}: {hop['error']}"
    parts = [f"{hop.get('url', '?')}: HTTP {hop.get('status', '?')}"]
    if hop.get("via"):
        parts.append(f"reached by {hop['via']}")
    if hop.get("ip"):
        parts.append(hop["ip"])
    if hop.get("tls"):
        parts.append(hop["tls"])
    if hop.get("title"):
        parts.append(f"page \"{hop['title']}\"")
    return ", ".join(parts)


def static_rows(static, archive=None, url=None, internet=None):
    """(label, value) rows describing the file, for the report page and the PDF."""
    rows = []
    if internet:
        rows.append(("Internet", internet_text(internet)))
    if url:
        rows.append(("Fetched from", url_text(url)))
        rows += [(f"Step {i}", hop_text(hop)) for i, hop in enumerate(url.get("chain") or [], 1)]
        page = url.get("page") or {}
        if page.get("forms_with_password"):
            rows.append(("Password form", "the page asks for a password"))
        if page.get("downloads"):
            rows.append(("Page links to", ", ".join(page["downloads"][:5])))
        if url.get("proxy") and url["proxy"] != "direct":
            rows.append(("Fetched through", url["proxy"]))
    if archive:
        rows.append(("Unpacked from", archive_text(archive)))
    rows.append(("Type", static.get("type", "?")))
    if static.get("tlsh"):
        rows.append(("TLSH", static["tlsh"]))
    if static.get("arch"):
        rows.append(("Architecture", f"{static['arch']}, {static.get('bits', '?')}-bit"))
    entropy = static.get("entropy", 0)
    high = " (high: probably compressed or encrypted)" if entropy > 7.2 else ""
    rows.append(("Entropy", f"{entropy} of 8{high}"))
    if static.get("packer"):
        rows.append(("Packer", static["packer"]))
    if static.get("linking"):
        rows.append(("Linking", static["linking"]))
    if static.get("stripped"):
        rows.append(("Symbols", "stripped"))
    if static.get("overlay"):
        rows.append(
            ("Appended data", f"{static['overlay']:,} bytes after the last section (where installers keep payloads)")
        )
    if static.get("format") == "pe":
        rows.append((".NET", "yes" if static.get("dotnet") else "no"))
        rows.append(("Signature block", "present (Authenticode)" if static.get("authenticode") else "none"))
        ts = static.get("timestamp") or 0
        if 315532800 < ts < 4102444800:  # 1980 to 2100; reproducible builds write a hash here instead
            rows.append(("Compile time", datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")))
    return rows


def build_report(details, events):
    """
    details: row from Database.get_analysis_details; events: rows from get_analysis_events.
    Returns a dict with parsed yara matches, parsed events, IOCs and counts.
    """
    details = dict(details or {})
    yara_matches = _loads(details.get("yara_matches"), [])
    scoring = _loads(details.get("scoring"), {}) or {}
    parsed = []
    for ev in events or []:
        det = _loads(ev.get("details"), {})
        if not isinstance(det, dict):
            det = {"value": det}
        etype = ev.get("event_type", "unknown")
        parsed.append(
            {
                "id": ev.get("id"),
                "type": etype,
                "severity": ev.get("severity", "INFO"),
                "timestamp": ev.get("timestamp") or 0,
                "pid": det.get("pid", ""),
                "process": det.get("process_name", ""),
                "description": describe_event(etype, det),
                "details": det,
            }
        )

    behaviour = [e for e in parsed if e["type"] in ("process", "file", "network", "registry")]
    # one row per indicator; seen by both strace (the sample's processes) and the PCAP, it lists both
    by_key: dict[tuple, dict] = {}
    for e in parsed:
        det = e["details"]
        if e["type"] != "network":
            continue
        if det.get("source") in ("pcap", "config"):
            key = (det.get("type", "ioc"), det.get("value", ""))
        elif det.get("action") == "dns":
            key = ("domain", det.get("query", ""))
        elif det.get("action") == "http":
            scheme = "https://" if det.get("tls") else ""
            key = ("url", f"{scheme}{det.get('host') or det.get('dst_ip', '?')}{det.get('path', '')}")
        elif det.get("action") == "tls" and det.get("sni"):
            key = ("domain", det["sni"])
        else:
            key = ("ip:port", f"{det.get('dst_ip', '?')}:{det.get('dst_port', '?')}")
        ioc = by_key.setdefault(key, {"type": key[0], "value": key[1], "sources": [], "processes": []})
        source = det.get("source", "strace")
        if source not in ioc["sources"]:
            ioc["sources"].append(source)
        if source != "pcap" and e["process"] and e["process"] not in ioc["processes"]:
            ioc["processes"].append(e["process"])
    iocs = []
    for ioc in by_key.values():
        sources, processes = sorted(ioc.pop("sources"), key=lambda s: s == "pcap"), ioc.pop("processes")
        iocs.append({**ioc, "source": ", ".join(sources), "process": ", ".join(processes)})
    # what the sample did first; PCAP-only rows can be the guest OS's own traffic
    iocs.sort(key=lambda i: not i["process"])

    processes = []
    for e in parsed:
        det = e["details"]
        if e["type"] == "process" and det.get("action") == "execute":
            processes.append(
                {
                    "pid": det.get("pid", ""),
                    "ppid": det.get("ppid", ""),
                    "name": det.get("process_name", ""),
                    "cmdline": det.get("cmdline", ""),
                }
            )

    return {
        "id": details.get("id"),
        "filename": details.get("filename") or "unknown",
        "sha256": details.get("sha256") or "",
        "md5": details.get("md5") or "",
        "size_bytes": details.get("size_bytes") or 0,
        "started_at": details.get("started_at"),
        "finished_at": details.get("finished_at"),
        "verdict": details.get("verdict") or "unknown",
        "status": details.get("status") or ("completed" if details.get("finished_at") else "running"),
        "error": details.get("error") or "",
        "guest_os": details.get("guest_os") or "",
        "findings": (scoring.get("findings") or {}).get("reasons", []),
        "static": (scoring.get("findings") or {}).get("static") or {},
        # the archive the sample was taken out of: {archive, sha256, member, kind}
        "archive": (scoring.get("findings") or {}).get("archive") or {},
        "url": (scoring.get("findings") or {}).get("url") or {},
        # the real internet, when the run had it: {exit, via, exit_address, connections, refused, bytes_*, cut}
        "internet": (scoring.get("findings") or {}).get("internet") or {},
        # the guest's screen while the sample ran: [{path (a PNG), t (seconds after it started)}]
        "screenshots": screenshots.frames(details.get("id") or 0, (scoring.get("findings") or {}).get("screenshots")),
        # capa: {"capabilities": [{name, namespace, attack, mbc, matches}], "techniques": [...], "total", "version"}
        "capa": (scoring.get("findings") or {}).get("capa") or {},
        "capa_error": (scoring.get("findings") or {}).get("capa_error") or "",
        # MITRE ATT&CK: [{id, name, tactic, observed (finding texts), possible (capa capabilities)}]
        "attack": attack.matrix(
            (scoring.get("findings") or {}).get("reasons", []),
            ((scoring.get("findings") or {}).get("capa") or {}).get("techniques"),
        ),
        # memory forensics (Volatility): see memory_forensics.summarise
        "memory": (scoring.get("findings") or {}).get("memory") or {},
        # Suricata: {alerts, decrypted_alerts (the fake internet's decrypted HTTPS), rules, errors}; empty when it
        # didn't run
        "suricata": (scoring.get("findings") or {}).get("suricata") or {},
        # Sigma: {matches: [{id, title, author, level, status, category, references, count, example}], rules}
        "sigma": (scoring.get("findings") or {}).get("sigma") or {},
        # the suspicious memory regions copied out of the sample's processes (Linux): process_dumps.describe's rows
        "process_dumps": (scoring.get("findings") or {}).get("process_dumps") or [],
        # malware configurations decoded from the sample, dropped files or memory dumps (yemu/core/configs)
        "configs": (scoring.get("findings") or {}).get("configs") or [],
        # automated interactivity: the email's attachments and links, and what was opened and clicked
        "interaction": (scoring.get("findings") or {}).get("interaction") or {},
        "score": details.get("threat_score") or 0,
        "yara_matches": yara_matches if isinstance(yara_matches, list) else [],
        "events": parsed,
        "behaviour": behaviour,
        "iocs": iocs,
        "processes": processes,
        "counts": dict(Counter(e["type"] for e in parsed)),
        # what the sample's own processes created, wrote, moved or deleted (strace), then the disk diff
        "changed_files": _changed_files(parsed),
        "errors": [e["description"] for e in parsed if e["type"] == "error"],
        "raw_details": details,
    }
