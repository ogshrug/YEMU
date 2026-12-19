"""
Search across every analysis on this machine: by hash, domain, IP, URL, file path, registry key, command line,
ATT&CK technique, YARA rule or signature name, and file name.

Each analysis's searchable values go into the search_terms table when it's saved (older analyses the first time
anyone searches). A query is matched by what it looks like: a hash exactly, an ATT&CK ID as itself and its
sub-techniques, a domain as itself and its subdomains and in URLs, anything else as a piece of any value.
`kind:value` picks the kind.
"""

import ipaddress
import re

from yemu.core import report_model

INDEXED = "_indexed"  # a row every indexed analysis has, so one with nothing to search isn't indexed again
KINDS = {
    "hash": "hash",
    "filename": "file name",
    "domain": "domain",
    "ip": "IP address",
    "url": "URL",
    "path": "file path",
    "registry": "registry key",
    "cmdline": "command line",
    "attack": "ATT&CK technique",
    "yara": "YARA rule",
    "signature": "Sigma or Suricata rule",
}
MAX_VALUE = 1024  # longer values are cut: a search for a piece of them still finds the start
MAX_TERMS = 50_000  # per analysis; a run that touched more files than this keeps the first ones
MAX_RESULTS = 500
MATCHES_SHOWN = 5  # matching values kept per analysis

HASH = re.compile(r"^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$")
ATTACK = re.compile(r"^t\d{4}(?:\.\d{3})?$")
DOMAIN = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}\.?$")


def _ip(text):
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def _host(url):
    host = str(url).split("://", 1)[-1].split("/", 1)[0].split("?", 1)[0]
    if host.startswith("["):
        return host[1:].split("]", 1)[0]
    return host.rsplit(":", 1)[0] if host.count(":") == 1 else host


def terms(report):
    """{(kind, value)} of a report (report_model.build_report)."""
    out = set()

    def add(kind, value):
        value = str(value or "").strip()
        if not value or value in ("?", "[unreadable]"):
            return
        if kind in ("hash", "domain", "attack"):
            value = value.lower().rstrip(".") if kind == "domain" else value.lower()
        out.add((kind, value[:MAX_VALUE]))

    def add_network(kind, value):
        if kind == "domain":
            add("domain", value)
        elif kind == "url" and value:
            add("url", value)
            host = _host(value)
            add("ip" if _ip(host) else "domain", host)
        elif kind in ("ip", "ip:port"):
            ip = _ip(value) or _ip(str(value).rsplit(":", 1)[0].strip("[]"))
            add("ip", ip)

    add("hash", report.get("sha256"))
    add("hash", report.get("md5"))
    add("filename", report.get("filename"))
    archive = report.get("archive") or {}
    add("hash", archive.get("sha256"))
    add("filename", archive.get("member"))
    add_network("url", (report.get("url") or {}).get("url"))
    for ioc in report.get("iocs") or []:
        add_network(ioc.get("type"), ioc.get("value"))
    for kind, values in ((report.get("static") or {}).get("indicators") or {}).items():
        for value in values or []:
            add_network({"urls": "url", "domains": "domain", "ips": "ip"}.get(kind, ""), value)
    for row in report.get("attack") or []:
        if row.get("observed"):  # what the run did, not what capa says the file could do
            add("attack", row.get("id"))
    for m in report.get("yara_matches") or []:
        if isinstance(m, dict):
            add("yara", m.get("rule"))
    for m in (report.get("sigma") or {}).get("matches") or []:
        add("signature", m.get("title"))
    suricata = report.get("suricata") or {}
    for a in (suricata.get("alerts") or []) + (suricata.get("decrypted_alerts") or []):
        add("signature", a.get("signature"))
    for d in report.get("process_dumps") or []:
        add("hash", d.get("sha256"))
    for e in report.get("events") or []:
        if len(out) >= MAX_TERMS:
            break
        det, etype = e.get("details") or {}, e.get("type")
        if etype == "process":
            add("cmdline", det.get("cmdline"))
            add("path", det.get("exe_path"))
            add("filename", det.get("process_name"))
        elif etype == "file":
            add("path", det.get("path"))
            add("path", det.get("dest") or det.get("new_path"))
            add("hash", det.get("sha256"))
        elif etype == "registry":
            add("registry", det.get("path") or det.get("key"))
        elif etype == "network":
            add_network("ip", det.get("dst_ip"))
            add_network("domain", det.get("query") or det.get("sni") or det.get("host"))
            if det.get("source") in ("pcap", "config"):
                add_network(det.get("type"), det.get("value"))
    return out


async def index(db, analysis_id, report=None):
    """Store an analysis's search terms."""
    if report is None:
        details = await db.get_analysis_details(analysis_id)
        if not details:
            return
        report = report_model.build_report(details, await db.get_analysis_events(analysis_id))
    await db.set_search_terms(analysis_id, terms(report) | {(INDEXED, "")})


async def index_all(db):
    """Index the finished analyses saved before search existed; returns how many."""
    todo = await db.unsearchable_analyses()
    for analysis_id in todo:
        await index(db, analysis_id)
    return len(todo)


def _like(text):
    return "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def parse(query):
    """(kind or None, text, [(sql, params)]): how a query is matched. Each clause selects (analysis_id, kind,
    value) rows of search_terms."""
    query = (query or "").strip()
    kind = None
    head, sep, rest = query.partition(":")
    if sep and head.lower() in KINDS and rest.strip():
        kind, query = head.lower(), rest.strip()
    text = query.strip().strip('"').strip()
    low = text.lower()
    sql = "SELECT analysis_id, kind, value FROM search_terms WHERE "
    exact = sql + "kind = ? AND value = ?"
    contains = sql + "kind = ? AND value LIKE ? ESCAPE '\\'"
    if kind is None:
        if HASH.match(low):
            return "hash", text, [(exact, ("hash", low))]
        if ATTACK.match(low):
            return (
                "attack",
                text,
                [(exact, ("attack", low)), (sql + "kind = ? AND value LIKE ?", ("attack", low + ".%"))],
            )
        if _ip(text.strip("[]")):
            ip = _ip(text.strip("[]"))
            return "ip", text, [(exact, ("ip", ip)), (contains, ("url", _like(ip)))]
        if DOMAIN.match(low) and low.rsplit(".", 1)[-1] not in ("exe", "dll", "bat", "ps1", "vbs", "js", "txt", "cmd"):
            d = low.rstrip(".")
            return (
                "domain",
                text,
                [
                    (exact, ("domain", d)),
                    (sql + "kind = ? AND value LIKE ? ESCAPE '\\'", ("domain", "%." + _like(d)[1:])),
                    (contains, ("url", _like(d))),
                    # many file names look like domains (invoice.pdf, run.sh, setup.zip)
                    (contains, ("filename", _like(d))),
                    (contains, ("path", _like(d))),
                ],
            )
        return None, text, [(sql + "kind != ? AND value LIKE ? ESCAPE '\\'", (INDEXED, _like(text)))]
    if kind == "hash":
        return kind, text, [(exact, ("hash", low))]
    if kind == "attack":
        return kind, text, [(exact, ("attack", low)), (sql + "kind = ? AND value LIKE ?", ("attack", low + ".%"))]
    if kind == "domain":
        d = low.rstrip(".")
        return kind, text, [(exact, ("domain", d)), (contains, ("domain", "%." + _like(d)[1:]))]
    if kind == "ip":
        return kind, text, [(exact, ("ip", _ip(text.strip("[]")) or text))]
    return kind, text, [(contains, (kind, _like(text)))]


async def search(db, query, limit=MAX_RESULTS):
    """[{id, filename, verdict, score, status, started_at, matches: [(kind, value)], total}] of the analyses with
    a match, newest first; the kind the query was read as."""
    kind, text, clauses = parse(query)
    if len(text) < 2:
        return kind, []
    await index_all(db)
    found: dict[int, list] = {}
    for sql, params in clauses:
        for analysis_id, k, value in await db.search_rows(sql, params):
            found.setdefault(analysis_id, []).append((k, value))
    if not found:
        return kind, []
    rows = await db.analyses_by_id(sorted(found, reverse=True)[:limit])
    out = []
    for r in rows:
        order = list(KINDS)
        matches = sorted(
            set(found[r["id"]]), key=lambda m: (order.index(m[0]) if m[0] in order else len(order), len(m[1]), m[1])
        )
        out.append(
            {
                "id": r["id"],
                "filename": r.get("filename") or "",
                "verdict": r.get("verdict") or "unknown",
                "score": r.get("threat_score") or 0,
                "status": r.get("status") or "",
                "started_at": r.get("started_at"),
                "matches": matches[:MATCHES_SHOWN],
                "total": len(matches),
            }
        )
    out.sort(key=lambda r: r["id"], reverse=True)
    return kind, out


def describe(match):
    kind, value = match
    return f"{KINDS.get(kind, kind)}: {value}"
