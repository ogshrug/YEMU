"""
Exports of one analysis, all built from report_model.build_report: a self-contained HTML page, a STIX 2.1 bundle
and a MISP event. Only indicators from the sample's own processes are exported as indicators: PCAP-only rows can
be the guest OS's own traffic, and the fake internet's addresses aren't real.
"""

import base64
import hashlib
import html
import ipaddress
import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path

from yemu import __version__
from yemu.core import attack, screenshots
from yemu.core.report_model import SIGMA_SCORED, SURICATA_SCORED, static_rows

# STIX 2.1 namespace for deterministic SCO ids (section 2.9 of the spec)
STIX_SCO_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
# YEMU's own namespace, so exporting the same analysis twice gives the same ids
YEMU_NAMESPACE = uuid.UUID("5e0b1a38-0c4f-4d55-9a9c-1f6c3a0e7d21")
MISP_FILE_TEMPLATE = "688c46fb-5edb-40a3-8273-1af7923e2215"
STIX_RESULTS = {"malicious": "malicious", "suspicious": "suspicious", "clean": "benign"}
MISP_THREAT_LEVEL = {"malicious": "1", "suspicious": "2", "clean": "4"}  # 1 high, 2 medium, 3 low, 4 undefined
MAX_HTML_ROWS = 1000

FORMATS = {"json": ".json", "html": ".html", "stix": ".stix.json", "misp": ".misp.json", "pdf": ".pdf"}


def _ts(value=None):
    """STIX/ISO timestamp in UTC; the DB stores this computer's local time without a zone."""
    dt = None
    if isinstance(value, datetime):
        dt = value
    elif value:
        try:
            dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError:
            dt = None
    dt = dt or datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.astimezone()  # naive: local time
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _public_ip(value):
    try:
        return ipaddress.ip_address(str(value).strip("[]")).is_global
    except ValueError:
        return False


def indicators(report):
    """[(kind, value, how)] the sample's own processes used: kind is ipv4-addr, ipv6-addr, domain-name or url."""
    out, seen = [], set()

    def add(kind, value, how):
        if value and (kind, value) not in seen:
            seen.add((kind, value))
            out.append((kind, value, how))

    # the fake internet's rows aren't tied to a process on Windows: keep a name the sample's own command lines use
    cmdlines = " ".join(str(p.get("cmdline") or "") for p in report.get("processes", [])).lower()
    for ioc in report.get("iocs", []):
        value = ioc.get("value") or ""
        host = value.split("/", 1)[0].lower()
        named = "fakenet" in ioc.get("source", "") and ioc["type"] in ("domain", "url") and host and host in cmdlines
        if not ioc.get("process") and not named:  # PCAP-only or unattributed rows can be the guest OS's own
            continue
        if ioc["type"] in ("ip:port", "ip"):
            ip = value.rsplit(":", 1)[0].strip("[]") if ioc["type"] == "ip:port" else value
            if _public_ip(ip):
                add("ipv6-addr" if ":" in ip else "ipv4-addr", ip, f"connected to {value}")
        elif ioc["type"] == "domain":
            add("domain-name", value.lower().rstrip("."), f"looked up {value}")
        elif ioc["type"] == "url":
            url = value if "://" in value else f"http://{value}"
            add("url", url, f"requested {url}")
    return out


def embedded(report):
    """[(kind, value)] written in the sample's file (static analysis), not necessarily used."""
    ind = (report.get("static") or {}).get("indicators") or {}
    out = [("url", u) for u in ind.get("urls", [])]
    out += [("ipv6-addr" if ":" in i else "ipv4-addr", i) for i in ind.get("ips", []) if _public_ip(i)]
    return out


def dropped(report):
    """Programs and scripts the run dropped (disk diff): [{"path", "sha256", "size", "yara"}]."""
    out = []
    for e in report.get("events", []):
        det = e.get("details") or {}
        if e.get("type") == "file" and det.get("action") == "dropped" and len(det.get("sha256") or "") == 64:
            out.append(det)
    return out


def _clean_json(report):
    return {k: v for k, v in report.items() if k != "raw_details"}


def to_json(report):
    return json.dumps(_clean_json(report), indent=2, default=str)


# --- STIX 2.1 ---


def _sco_id(kind, props):
    canonical = json.dumps(props, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return f"{kind}--{uuid.uuid5(STIX_SCO_NAMESPACE, canonical)}"


def _sdo_id(kind, *parts):
    """SDOs should have UUIDv4 ids: v4-shaped, but taken from a hash so the same analysis exports the same ids."""
    seed = "|".join([str(YEMU_NAMESPACE), kind, *(str(p) for p in parts)]).encode()
    return f"{kind}--{uuid.UUID(bytes=hashlib.sha256(seed).digest()[:16], version=4)}"


def _pattern_value(value):
    return str(value).replace("\\", "\\\\").replace("'", "\\'")


def techniques(report):
    """The MITRE ATT&CK techniques capa found in the sample's code: [{"id", "name", "category", "capabilities"}]."""
    return (report.get("capa") or {}).get("techniques") or []


def attack_matrix(report):
    """Techniques seen in the run and those capa says the code could use: see attack.matrix."""
    if "attack" in report:
        return report["attack"]
    return attack.matrix(report.get("findings"), techniques(report))


def _evidence(row):
    return [k for k in ("observed", "possible") if row[k]]


attack_url = attack.url


def to_stix(report):
    """A STIX 2.1 bundle: the sample (file), a malware-analysis with what it touched, a note with the reasons, and
    indicators for what the sample used when the verdict isn't clean."""
    key = report.get("sha256") or report.get("id")
    created = _ts(report.get("finished_at") or report.get("started_at"))
    identity = {
        "type": "identity",
        "spec_version": "2.1",
        "id": _sdo_id("identity", "YEMU"),
        "created": "2026-01-01T00:00:00.000Z",
        "modified": "2026-01-01T00:00:00.000Z",
        "name": "YEMU",
        "identity_class": "system",
    }
    common = {"spec_version": "2.1", "created": created, "modified": created, "created_by_ref": identity["id"]}
    objects: list[dict] = [identity]

    sample = {"type": "file", "spec_version": "2.1", "name": report.get("filename") or "sample"}
    if report.get("sha256"):
        sample["id"] = _sco_id("file", {"hashes": {"SHA-256": report["sha256"]}})
        sample["hashes"] = {"SHA-256": report["sha256"], **({"MD5": report["md5"]} if report.get("md5") else {})}
    else:
        sample["id"] = _sco_id("file", {"name": sample["name"]})
    if report.get("size_bytes"):
        sample["size"] = report["size_bytes"]
    objects.append(sample)

    observed = []
    for kind, value, _how in indicators(report):
        sco = {"type": kind, "spec_version": "2.1", "id": _sco_id(kind, {"value": value}), "value": value}
        observed.append(sco)
    for kind, value in embedded(report):
        sco = {"type": kind, "spec_version": "2.1", "id": _sco_id(kind, {"value": value}), "value": value}
        observed.append(sco)
    for d in dropped(report):
        name = d["path"].replace("\\", "/").rsplit("/", 1)[-1]
        observed.append(
            {
                "type": "file",
                "spec_version": "2.1",
                "id": _sco_id("file", {"hashes": {"SHA-256": d["sha256"]}}),
                "hashes": {"SHA-256": d["sha256"]},
                "name": name or d["sha256"],
                **({"size": d["size"]} if d.get("size") else {}),
            }
        )
    unique = {o["id"]: o for o in observed}
    objects += unique.values()

    verdict = report.get("verdict") or "unknown"
    analysis = {
        "type": "malware-analysis",
        "id": _sdo_id("malware-analysis", key, report.get("id")),
        **common,
        "product": "yemu",
        "version": __version__,
        "result": STIX_RESULTS.get(verdict, "unknown"),
        "sample_ref": sample["id"],
        "analysis_sco_refs": [sample["id"], *unique],
    }
    if report.get("started_at"):
        analysis["analysis_started"] = _ts(report["started_at"])
    if report.get("finished_at"):
        analysis["analysis_ended"] = _ts(report["finished_at"])
    if report.get("guest_os"):
        analysis["configuration_version"] = str(report["guest_os"])
    objects.append(analysis)

    patterns = []
    for t in attack_matrix(report):
        said = []
        if t["observed"]:
            said.append("Seen during the run: " + "; ".join(t["observed"]))
        if t["possible"]:
            said.append("Possible from the code (capa): " + "; ".join(t["possible"]))
        patterns.append(
            {
                "type": "attack-pattern",
                "id": _sdo_id("attack-pattern", "mitre-attack", t["id"]),
                **common,
                "name": t["name"],
                "description": "\n".join(said),
                "external_references": [
                    {"source_name": "mitre-attack", "external_id": t["id"], "url": attack_url(t["id"])}
                ],
                **({"kill_chain_phases": [_phase(t["tactic"])]} if t.get("tactic") else {}),
                "x_yemu_evidence": _evidence(t),  # observed (the run), possible (capa), or both
            }
        )
    objects += patterns

    reasons = [r.get("text", "") for r in report.get("findings", []) if r.get("text")]
    objects.append(
        {
            "type": "note",
            "id": _sdo_id("note", key, report.get("id")),
            **common,
            "abstract": f"YEMU verdict: {verdict}, score {report.get('score', 0)}/100",
            "content": "\n".join(reasons) or "No findings.",
            "object_refs": [analysis["id"], sample["id"], *(p["id"] for p in patterns)],
        }
    )

    if verdict in ("malicious", "suspicious"):
        kind_of = ["malicious-activity"] if verdict == "malicious" else ["anomalous-activity"]
        rows = [(k, v, f"The sample {how}") for k, v, how in indicators(report)]
        if verdict == "malicious" and report.get("sha256"):
            rows.append(("file", report["sha256"], "The analysed sample"))
        for d in dropped(report):
            if verdict == "malicious" or d.get("yara"):
                rows.append(("file", d["sha256"], f"Dropped by the sample as {d['path']}"))
        for kind, value, desc in rows:
            prop = "hashes.'SHA-256'" if kind == "file" else "value"
            objects.append(
                {
                    "type": "indicator",
                    "id": _sdo_id("indicator", key, kind, value),
                    **common,
                    "name": value,
                    "description": desc,
                    "indicator_types": kind_of,
                    "pattern": f"[{kind}:{prop} = '{_pattern_value(value)}']",
                    "pattern_type": "stix",
                    "valid_from": created,
                }
            )
    return {"type": "bundle", "id": _sdo_id("bundle", key, report.get("id")), "objects": objects}


def _phase(tactic):
    return {"kill_chain_name": "mitre-attack", "phase_name": tactic.strip().lower().replace(" ", "-")}


# --- MISP ---


def _attr(key, type_, category, value, to_ids, comment="", relation=None):
    a = {
        "uuid": str(uuid.uuid5(YEMU_NAMESPACE, f"{key}|{relation or ''}|{type_}|{value}")),
        "type": type_,
        "category": category,
        "value": str(value),
        "to_ids": bool(to_ids),
        "comment": comment,
    }
    if relation:
        a["object_relation"] = relation
    return a


def to_misp(report):
    """A MISP event (the JSON MISP's "Add event from JSON" and the API accept), unpublished and organisation-only."""
    key = report.get("sha256") or report.get("id")
    verdict = report.get("verdict") or "unknown"
    flag = verdict in ("malicious", "suspicious")
    misp_types = {"ipv4-addr": "ip-dst", "ipv6-addr": "ip-dst", "domain-name": "domain", "url": "url"}
    attributes = [
        _attr(key, misp_types[kind], "Network activity", value, flag, f"The sample {how}")
        for kind, value, how in indicators(report)
    ]
    attributes += [
        _attr(key, misp_types[kind], "Network activity", value, False, "Written in the sample's file")
        for kind, value in embedded(report)
    ]
    for d in dropped(report):
        note = f"Dropped as {d['path']}" + (f"; YARA: {', '.join(d['yara'])}" if d.get("yara") else "")
        attributes.append(_attr(key, "sha256", "Artifacts dropped", d["sha256"], flag, note))
    for r in report.get("findings", []):
        if r.get("text"):
            attributes.append(_attr(key, "text", "Other", r["text"], False, f"YEMU finding ({r.get('kind', '')})"))
    for m in {m.get("rule") for m in report.get("yara_matches", []) if m.get("rule")}:
        attributes.append(_attr(key, "text", "Other", m, False, "YARA rule that matched"))

    file_attrs = [
        _attr(key, "filename", "Payload delivery", report.get("filename") or "sample", False, relation="filename")
    ]
    if report.get("sha256"):
        file_attrs.append(
            _attr(key, "sha256", "Payload delivery", report["sha256"], verdict == "malicious", relation="sha256")
        )
    if report.get("md5"):
        file_attrs.append(_attr(key, "md5", "Payload delivery", report["md5"], verdict == "malicious", relation="md5"))
    if report.get("size_bytes"):
        file_attrs.append(_attr(key, "size-in-bytes", "Other", report["size_bytes"], False, relation="size-in-bytes"))
    static = report.get("static") or {}
    if static.get("type"):
        file_attrs.append(_attr(key, "mime-type", "Payload delivery", static["type"], False, relation="mimetype"))

    finished = report.get("finished_at") or report.get("started_at")
    summary = f"{report.get('filename')} ({verdict}, {report.get('score', 0)}/100)"
    return {
        "Event": {
            "uuid": str(uuid.uuid5(YEMU_NAMESPACE, f"event|{key}|{report.get('id')}")),
            "info": f"YEMU analysis #{report.get('id')}: {summary}",
            "date": _ts(finished)[:10],
            "threat_level_id": MISP_THREAT_LEVEL.get(verdict, "4"),
            "analysis": "2",  # completed
            "distribution": "0",  # your organisation only
            "published": False,
            "Tag": [{"name": f'yemu:verdict="{verdict}"'}, {"name": "tlp:amber"}]
            + [{"name": f'misp-galaxy:mitre-attack-pattern="{t["name"]} - {t["id"]}"'} for t in attack_matrix(report)]
            + [{"name": f'yemu:attack-{e}="{t["id"]}"'} for t in attack_matrix(report) for e in _evidence(t)],
            "Attribute": attributes,
            "Object": [
                {
                    "name": "file",
                    "meta-category": "file",
                    "template_uuid": MISP_FILE_TEMPLATE,
                    "uuid": str(uuid.uuid5(YEMU_NAMESPACE, f"file|{key}")),
                    "comment": "The analysed sample",
                    "Attribute": file_attrs,
                }
            ],
        }
    }


# --- HTML ---

VERDICT_COLORS = {"malicious": "#c0392b", "suspicious": "#c77d0a", "clean": "#2e7d4f"}

CSS = """
body{font-family:Inter,"Segoe UI",system-ui,-apple-system,sans-serif;margin:0;background:#fff;color:#121212}
main{max-width:1100px;margin:0 auto;padding:32px 24px}
.brand{display:flex;align-items:center;gap:12px;margin-bottom:20px;color:#5b574f;font-size:13px}
.brand svg{height:40px;width:auto}
.mono{font-family:"JetBrains Mono","Cascadia Mono",Consolas,monospace;font-size:12px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:17px;margin:32px 0 10px}
.card{background:#f3ede2;border:1px solid #e4dfd5;border-radius:4px;padding:18px 20px}
.head{display:flex;gap:24px;align-items:center}
.score{font-size:40px;font-weight:700;min-width:110px;text-align:center}
.score small{display:block;font-size:12px;font-weight:400;color:#5b574f}
.badge{display:inline-block;padding:3px 10px;border-radius:2px;font-weight:700;font-size:12px;
letter-spacing:.06em;text-transform:uppercase;color:#fff}
table{border-collapse:collapse;width:100%;font-size:13px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #e4dfd5;vertical-align:top;word-break:break-all}
td.nw,th{white-space:nowrap}th{font-size:11px;letter-spacing:.06em;text-transform:uppercase;color:#5b574f}
.meta td:first-child{width:130px;color:#5b574f;word-break:normal}
.shots{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:14px}
.shots figure{margin:0}.shots img{width:100%;border:1px solid #e4dfd5;border-radius:4px;display:block}
.shots figcaption{font-size:12px;color:#5b574f;margin-top:4px}
.warn{color:#c0392b}.muted{color:#5b574f}footer{margin-top:40px;font-size:12px;color:#5b574f}
"""


LOGO = Path(__file__).resolve().parent.parent / "gui" / "assets" / "yemu-logo-horizontal.svg"


def _logo():
    """The YEMU lockup as inline SVG (the page loads nothing, so no <img>); empty if the file is missing."""
    try:
        return LOGO.read_text(encoding="utf-8")
    except OSError:
        return ""


def _e(value):
    return html.escape(str(value if value is not None else ""), quote=True)


def _table(headers, rows, limit=MAX_HTML_ROWS):
    if not rows:
        return '<p class="muted">None.</p>'
    head = "".join(f"<th>{_e(h)}</th>" for h in headers)

    def cell(c):  # short values (PIDs, kinds) never wrap; long ones (paths, command lines) may break anywhere
        return f"<td class='nw'>{_e(c)}</td>" if len(str(c)) <= 14 else f"<td>{_e(c)}</td>"

    body = "".join("<tr>" + "".join(cell(c) for c in row) + "</tr>" for row in rows[:limit])
    more = f'<p class="muted">{len(rows) - limit} more not shown.</p>' if len(rows) > limit else ""
    return f'<table><tr>{head}</tr>{body}</table>{more}'


def to_html(report):
    """One HTML file with no scripts and nothing loaded from elsewhere (a strict Content-Security-Policy)."""
    verdict = report.get("verdict") or "unknown"
    color = VERDICT_COLORS.get(verdict, "#5b574f")
    parts = [
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>",
        "<meta http-equiv='Content-Security-Policy' "
        "content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">",
        "<meta name='viewport' content='width=device-width, initial-scale=1'>",
        f"<title>YEMU report #{_e(report.get('id'))}: {_e(report.get('filename'))}</title>",
        f"<style>{CSS}</style></head><body><main>",
        f"<div class='brand'>{_logo()}<span>Malware analysis report</span></div>",
        "<div class='card head'>",
        f"<div class='score' style='color:{color}'>{_e(report.get('score', 0))}<small>/ 100</small></div><div>",
        f"<h1>#{_e(report.get('id'))} {_e(report.get('filename'))}</h1>",
        f"<span class='badge' style='background:{color}'>{_e(verdict)}</span>",
    ]
    if report.get("status") not in (None, "completed"):
        parts.append(f" <span class='warn'>Analysis {_e(report['status'])}: {_e(report.get('error'))}</span>")
    parts.append("<table class='meta'>")
    for name, value in (
        ("SHA-256", report.get("sha256")),
        ("MD5", report.get("md5")),
        ("Size", f"{report.get('size_bytes', 0):,} bytes"),
        ("Guest", report.get("guest_os")),
        ("Started", str(report.get("started_at") or "")[:19]),
        ("Finished", str(report.get("finished_at") or "")[:19]),
    ):
        mono = " class='mono'" if name in ("SHA-256", "MD5") else ""
        parts.append(f"<tr><td>{_e(name)}</td><td{mono}>{_e(value)}</td></tr>")
    parts.append("</table></div></div>")

    parts.append("<h2>Why this verdict</h2><div class='card'>")
    parts.append(
        _table(
            ["Finding", "Detail"],
            [(r.get("kind", "").capitalize(), r.get("text", "")) for r in report.get("findings", [])],
        )
    )
    parts.append("</div>")

    static = report.get("static") or {}
    if static:
        parts.append("<h2>File</h2><div class='card'>")
        rows = list(static_rows(static, report.get("archive"), report.get("url"), report.get("internet")))
        strong = set(static.get("strong", []))
        rows += [("Signal (scored)" if s in strong else "Signal", s) for s in static.get("signals", [])]
        ind = static.get("indicators") or {}
        rows += [("Embedded URL", u) for u in ind.get("urls", [])] + [("Embedded IP", i) for i in ind.get("ips", [])]
        rows += [("Registry key", k) for k in ind.get("registry", [])]
        parts.append(_table(["Item", "Value"], rows))
        sections = [
            (s.get("name") or "?", f"{s.get('size', 0):,}", s.get("entropy"), "yes" if s.get("executable") else "")
            for s in static.get("sections", [])
        ]
        if sections:
            parts.append(_table(["Section", "Size", "Entropy", "Executable"], sections))
        libs = (static.get("imports") or {}).get("libraries", [])
        if libs:
            parts.append(f"<p><b>Imported libraries:</b> {_e(', '.join(libs))}</p>")
        parts.append("</div>")

    matrix = attack_matrix(report)
    if matrix:
        parts.append("<h2>MITRE ATT&amp;CK</h2><div class='card'>")
        parts.append(
            "<p class='muted'>Seen in the run: what the sample did. Possible: what capa found the code could do.</p>"
        )
        parts.append(
            _table(
                ["Tactic", "Technique", "Seen in the run", "Possible (capa)"],
                [
                    (t["tactic"], f"{t['id']} {t['name']}", "; ".join(t["observed"]), "; ".join(t["possible"]))
                    for t in matrix
                ],
            )
        )
        parts.append("</div>")

    parts.append("<h2>YARA matches</h2><div class='card'>")
    parts.append(
        _table(
            ["Rule", "Source", "Description"],
            [
                (
                    m.get("rule", "?"),
                    m.get("source", ""),
                    (m.get("meta") or {}).get("description", "") or m.get("path", ""),
                )
                for m in report.get("yara_matches", [])
            ],
        )
    )
    capa = report.get("capa") or {}
    if capa:
        parts.append("</div><h2>Capabilities (capa)</h2><div class='card'>")  # its techniques: in the ATT&CK table
        parts.append(
            _table(
                ["Capability", "Namespace", "ATT&CK", "MBC"],
                [
                    (
                        c["name"],
                        c.get("namespace", ""),
                        ", ".join(a["id"] for a in c.get("attack", [])),
                        ", ".join(m["id"] for m in c.get("mbc", [])),
                    )
                    for c in capa.get("capabilities", [])
                ],
            )
        )
    found = report.get("suricata") or {}
    if found:
        parts.append("</div><h2>Network signatures (Suricata)</h2><div class='card'>")
        rules = found.get("rules") or {}
        parts.append(
            f"<p class='muted'>{rules.get('rules', 0):,} rules ({_e(rules.get('source', '?'))}). {SURICATA_SCORED} "
            "HTTPS is encrypted in the capture; the fake internet's decrypted requests are checked separately.</p>"
        )
        for key, title in (("alerts", "In the capture"), ("decrypted_alerts", "In decrypted HTTPS")):
            parts.append(f"<h3>{_e(title)}</h3>")
            parts.append(
                _table(
                    ["Signature", "SID", "Category", "Severity", "From", "To"],
                    [
                        (a["signature"], a["sid"], a["category"], a["severity"], a["src"], a["dst"])
                        for a in found.get(key) or []
                    ],
                )  # fmt: skip
            )
    found = report.get("sigma") or {}
    if found:
        rules = found.get("rules") or {}
        parts.append("</div><h2>Sigma rules</h2><div class='card'>")
        parts.append(
            f"<p class='muted'>{len(found.get('matches') or [])} of {rules.get('rules', 0):,} SigmaHQ rules "
            f"({_e(rules.get('release', '?'))}, Detection Rule License 1.1) matched. {SIGMA_SCORED}</p>"
        )
        parts.append(
            _table(
                ["Rule", "Level", "Author", "Matched", "Example"],
                [
                    (
                        m["title"],
                        m["level"],
                        m["author"],
                        m["count"],
                        "; ".join(f"{k}={v}" for k, v in list((m.get("example") or {}).items())[:3]),
                    )
                    for m in found.get("matches") or []
                ],
            )  # fmt: skip
        )
    dumps = report.get("process_dumps") or []
    if dumps:
        parts.append("</div><h2>Process dumps</h2><div class='card'>")
        parts.append(
            _table(
                ["Process", "Region", "Protection", "Backing", "Size", "Holds", "YARA", "SHA-256"],
                [
                    (
                        f"{d['process']} ({d['pid']})",
                        f"{d['start']}-{d['end']}",
                        d["perms"],
                        d["backing"],
                        d["size"],
                        d["header"],
                        ", ".join(d["yara"]),
                        d["sha256"],
                    )
                    for d in dumps
                ],
            )  # fmt: skip
        )
    for c in report.get("configs") or []:
        parts.append(f"</div><h2>Configuration: {_e(c['family'])} {_e(c['version'])}</h2><div class='card'>")
        parts.append(f"<p class='muted'>Decoded from {_e(c['source'])}.</p>")
        rows = [("C2", f"{x['host']}:{x['port']}" if x["port"] else x["host"]) for x in c["c2"]]
        rows += [(f"Key ({k['kind']})", k["value"]) for k in c["keys"]]
        rows += [(n, c[k]) for n, k in (("Campaign", "campaign_id"), ("Mutex", "mutex")) if c[k]]
        rows += [(k, v) for k, v in c["other"].items() if v]
        parts.append(_table(["Field", "Value"], rows))
    it = report.get("interaction") or {}
    if it:
        parts.append("</div><h2>Interaction</h2><div class='card'>")
        if it.get("root") == "email":
            parts.append(
                f"<p>Email: <b>{_e(it.get('subject') or '(no subject)')}</b> from {_e(it.get('sender', ''))}</p>"
            )
        rows = [("Attachment", f["name"], f"{f['size']:,} bytes, {f['kind']}") for f in it.get("files") or []]
        rows += [("Link", lk["url"], f"unwrapped from {lk['wrapped']}" if lk.get("wrapped") else "")
                 for lk in it.get("links") or []]  # fmt: skip
        rows += [(s["kind"], s["text"], "") for s in it.get("steps") or []]
        parts.append(_table(["What", "Detail", ""], rows))
    memory = report.get("memory") or {}
    if memory.get("checked"):
        parts.append("</div><h2>Memory (Volatility)</h2><div class='card'>")
        parts.append(
            f"<p>{memory.get('process_count', 0)} processes and {memory.get('socket_count', 0)} network sockets in "
            "the guest's memory at the end of the run.</p>"
        )
        parts.append(
            _table(
                ["Injected code in", "Address", "Protection", "Header", "Sample"],
                [
                    (
                        f"{i['process']} ({i['pid']})",
                        f"{i['start']}-{i['end']}",
                        i["protection"],
                        i["header"],
                        "yes" if i["sample"] else "",
                    )
                    for i in memory.get("injected", [])
                ],
            )  # fmt: skip
        )
        if memory.get("hidden"):
            parts.append(
                _table(["Hidden process", "PID"], [(h["name"], str(h["pid"])) for h in memory.get("hidden", [])])
            )
        if memory.get("hooks"):
            parts.append(
                _table(
                    ["Hooked system call table", "Index", "Handler"],
                    [(h["table"], str(h["index"]), h["handler"]) for h in memory.get("hooks", [])],
                )
            )
        parts.append(
            _table(
                ["Socket of", "Protocol", "Local", "Remote", "State"],
                [
                    (f"{x['process']} ({x['pid']})", x["proto"], x["local"], x["remote"], x["state"])
                    for x in memory.get("sockets", [])
                    if x["sample"] or x["public"]
                ],
            )
        )
    parts.append("</div><h2>Network indicators</h2><div class='card'>")
    parts.append(
        _table(
            ["Type", "Value", "Seen by", "Process"],
            [(i["type"], i["value"], i["source"], i["process"]) for i in report.get("iocs", [])],
        )
    )
    parts.append("</div><h2>Processes</h2><div class='card'>")
    parts.append(
        _table(
            ["PID", "Parent", "Name", "Command line"],
            [(p["pid"], p["ppid"], p["name"], p["cmdline"]) for p in report.get("processes", [])],
        )
    )
    parts.append("</div><h2>Dropped programs</h2><div class='card'>")
    parts.append(
        _table(
            ["Path", "SHA-256", "YARA"],
            [(d["path"], d["sha256"], ", ".join(d.get("yara") or [])) for d in dropped(report)],
        )
    )
    parts.append("</div><h2>Files changed</h2><div class='card'>")
    parts.append(
        _table(
            ["Change", "Seen by", "Path", "Process"],
            [(f["action"], f["source"], f["path"], f["process"]) for f in report.get("changed_files", [])],
        )
    )
    parts.append("</div>")
    parts.append(_screenshots_html(report.get("screenshots") or []))
    if report.get("errors"):
        parts.append("<h2>Errors</h2><div class='card'>")
        parts.append("".join(f"<p class='warn'>{_e(t)}</p>" for t in report["errors"]))
        parts.append("</div>")
    parts.append(f"<footer>Generated by YEMU {_e(__version__)} on {_e(_ts()[:16].replace('T', ' '))} UTC.</footer>")
    parts.append("</main></body></html>")
    return "".join(parts)


def _screenshots_html(frames):
    """Up to 12 frames, embedded as data: URIs (the page loads nothing from elsewhere)."""
    figures = []
    for frame in screenshots.pick(frames):
        try:
            data = Path(frame["path"]).read_bytes()
        except OSError:
            continue
        if not data.startswith(screenshots.PNG_SIGNATURE) or len(data) > 8 << 20:
            continue
        t = f"+{frame['t']:.0f} s"
        figures.append(
            f"<figure><img alt='The guest screen at {t}' src='data:image/png;base64,{base64.b64encode(data).decode()}'>"
            f"<figcaption>{t}</figcaption></figure>"
        )
    if not figures:
        return ""
    total = f" ({len(figures)} of {len(frames)})" if len(frames) > len(figures) else ""
    return f"<h2>Screenshots{total}</h2><div class='card shots'>{''.join(figures)}</div>"


def _scrub(value):
    """value with lone surrogates (bytes of a file name that weren't UTF-8) as U+FFFD: UTF-8 can't hold them."""
    if isinstance(value, str):
        return value.encode("utf-8", "surrogatepass").decode("utf-8", "replace") if not value.isascii() else value
    if isinstance(value, dict):
        return {_scrub(k): _scrub(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_scrub(v) for v in value]
    return value


def export_text(report, fmt):
    """The export as text, for every format but PDF."""
    report = _scrub(report)
    if fmt == "json":
        return to_json(report)
    if fmt == "html":
        return to_html(report)
    if fmt == "stix":
        return json.dumps(to_stix(report), indent=2, ensure_ascii=False)
    if fmt == "misp":
        return json.dumps(to_misp(report), indent=2, ensure_ascii=False)
    raise ValueError(f"unknown export format: {fmt}")


def write(report, fmt, path, details=None, events=None):
    """Writes one export to path. PDF needs the raw DB rows (details, events)."""
    if fmt == "pdf":
        from yemu.core.report_generator import PDFGenerator

        PDFGenerator(str(path)).generate(details or report.get("raw_details") or {}, events or [])
        return
    tmp = f"{path}.part"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write(export_text(report, fmt))
    os.replace(tmp, path)
