"""
Sigma: the community's detection rules (SigmaHQ) over a run's events.

`yemu update sigma` downloads a pinned SigmaHQ release (SHA-256 checked) and converts each rule once, with pySigma's
SQLite backend, into a query. A run then needs only SQLite: its events are mapped to the field names Sigma's rules
use (Sysmon's, on Windows and Linux), one table per log source, and every query that fits runs over them. That
happens in the locked-down worker, because the events are the guest's. Matches are shown with the rule's name and
author (the rules' licence, DRL 1.1, asks for that). A rule rated high or critical adds [scoring].sigma_match, once.
"""

import hashlib
import io
import json
import re
import sqlite3
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from yemu import paths

RELEASE = "r2026-07-01"
PACKAGE = "sigma_core.zip"
URL = f"https://github.com/SigmaHQ/sigma/releases/download/{RELEASE}/{PACKAGE}"
SHA256 = "45ccbd62cbf0d7ccca6f44eaa010f86bb24f082b5411c5e22c71907e7770ee46"
MAX_DOWNLOAD = 50 << 20
QUERIES = "queries.json"
MAX_VALUE = 2000
MAX_MATCHES = 200
# the log sources YEMU's events can stand in for: (product, category)
SOURCES = {
    ("windows", "process_creation"), ("windows", "file_event"), ("windows", "registry_set"),
    ("windows", "registry_event"), ("windows", "registry_add"), ("windows", "registry_delete"),
    ("windows", "network_connection"), ("windows", "dns_query"), ("windows", "image_load"),
    ("windows", "process_access"), ("windows", "create_remote_thread"),
    ("linux", "process_creation"), ("linux", "file_event"), ("linux", "network_connection"),
    (None, "proxy"),
}  # fmt: skip


# where Windows Installer notes the path of every file it installed: a list of names, which rules mistake for scripts
INSTALLER_RECORDS = "\\currentversion\\installer\\userdata\\"


class SigmaError(RuntimeError):
    pass


def folder():
    return paths.data_dir() / "sigma"


def status():
    """{"release", "sha256", "rules", "failed", "converted"} of the converted rules, or None."""
    try:
        data = json.loads((folder() / QUERIES).read_text(encoding="utf-8"))
        return {k: v for k, v in data.items() if k != "queries"}
    except (OSError, ValueError):
        return None


def update(progress=None):
    """Download the pinned release, check its SHA-256, and convert every rule YEMU can use. Returns the status."""
    import requests

    try:
        r = requests.get(URL, timeout=60, stream=True)
        r.raise_for_status()
        data = b""
        for chunk in r.iter_content(1 << 16):
            data += chunk
            if len(data) > MAX_DOWNLOAD:
                raise SigmaError("the rule package is bigger than expected")
    except requests.RequestException as e:
        raise SigmaError(f"download failed: {e}") from None
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise SigmaError("the rule package's SHA-256 doesn't match the pinned one; not used")
    return install(data, progress)


def install(data, progress=None, release=RELEASE):
    """Convert a rule package (zip bytes) into <data>/sigma/queries.json. Returns the status."""
    try:
        from sigma.backends.sqlite import sqliteBackend
        from sigma.collection import SigmaCollection
        from sigma.rule import SigmaRule
    except ImportError as e:
        raise SigmaError(f"pySigma isn't installed ({e}): pip install pySigma pySigma-backend-sqlite") from None
    backend, queries, failed = sqliteBackend(), [], 0
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        names = [n for n in z.namelist() if n.endswith(".yml") and not n.startswith("/") and ".." not in n]
        for i, name in enumerate(names):
            if progress and i % 200 == 0:
                progress(i, len(names))
            try:
                collection = SigmaCollection.from_yaml(z.read(name).decode("utf-8"))
                rule = collection.rules[0]
                if not isinstance(rule, SigmaRule):
                    continue  # correlation rules need more than one run's events
                source = (rule.logsource.product, rule.logsource.category)
                if source not in SOURCES:
                    continue
                converted = backend.convert(collection)
            except Exception:  # noqa: BLE001  (a rule pySigma or its SQLite backend can't handle)
                failed += 1
                continue
            if len(converted) != 1 or not str(converted[0]).startswith("SELECT"):
                failed += 1
                continue
            queries.append({
                "id": str(rule.id or ""), "title": rule.title, "author": rule.author or "",
                "level": rule.level.name.lower() if rule.level else "",
                "status": rule.status.name.lower() if rule.status else "", "product": source[0],
                "category": source[1], "references": [str(r) for r in (rule.references or [])][:3],
                "query": str(converted[0]), "file": name,
            })  # fmt: skip
    result = {
        "release": release, "sha256": hashlib.sha256(data).hexdigest(), "rules": len(queries), "failed": failed,
        "converted": datetime.now(timezone.utc).isoformat(timespec="seconds"), "queries": queries,
    }  # fmt: skip
    folder().mkdir(parents=True, exist_ok=True)
    tmp = folder() / (QUERIES + ".tmp")
    tmp.write_text(json.dumps(result), encoding="utf-8")
    tmp.replace(folder() / QUERIES)
    return {k: v for k, v in result.items() if k != "queries"}


# --- a run's events as Sigma's log sources --------------------------------------------------------------------


def _v(value):
    return None if value in (None, "") else str(value)[:MAX_VALUE]


def _registry_value(event):
    """A registry event's value the way Sysmon writes it, which the rules expect: Procmon has numbers in decimal and
    binary data as bytes."""
    data, kind = event.get("data", ""), event.get("reg_type")
    if kind == "REG_DWORD" and data.isdecimal():
        return f"DWORD (0x{int(data):08x})"
    if kind == "REG_QWORD" and data.isdecimal():
        return f"QWORD (0x{int(data) >> 32:08x}-0x{int(data) & 0xFFFFFFFF:08x})"
    return "Binary Data" if kind == "REG_BINARY" else data


def tables(events, windows, fakenet=()):
    """{(product, category): [row dicts with Sigma's field names]} for a run's behaviour events."""
    product = "windows" if windows else "linux"
    sep = "\\" if windows else "/"

    def full(path):
        # Sigma's Image is a full path; a bare name (only the process's name was known) would read as a missing file
        return path if path and sep in str(path) else None

    images: dict[str, tuple] = {}  # pid -> (image, command line)
    out: dict[tuple, list] = {}

    def add(category, row, prod=product):
        out.setdefault((prod, category), []).append({k: _v(v) for k, v in row.items()})

    for e in events:
        kind, action, pid = e.get("type"), e.get("action"), str(e.get("pid", ""))
        if e.get("result") or e.get("source") in ("fsdiff", "diskdiff", "fakenet", "pcap"):
            continue  # failed calls did nothing; the disk diff and the network log aren't the sample's own events
        image = images.get(pid, (full(e.get("exe_path")), None))[0]
        if kind == "process" and action == "execute":
            parent = images.get(str(e.get("ppid", "")), (None, None))
            images[pid] = (full(e.get("path") or e.get("exe_path")), e.get("cmdline"))
            add("process_creation", {
                "Image": images[pid][0], "CommandLine": e.get("cmdline"), "ParentImage": parent[0],
                "ParentCommandLine": parent[1], "ProcessId": pid, "ParentProcessId": e.get("ppid"),
            })  # fmt: skip
        elif kind == "file" and action in ("write", "create", "created", "rename") and e.get("path"):
            if action == "write" and windows and not e.get("created"):
                continue  # Sysmon's FileCreate: new files, not every write
            add("file_event", {"TargetFilename": e["path"], "Image": image, "ProcessId": pid})
        elif kind == "registry" and action in ("set", "create", "delete") and windows:
            if INSTALLER_RECORDS in str(e.get("path")).lower():
                continue
            row = {"TargetObject": e.get("path"), "Details": _registry_value(e), "Image": image}
            category = {"set": "registry_set", "create": "registry_add", "delete": "registry_delete"}[action]
            add(category, {**row, "EventType": {"set": "SetValue", "create": "CreateKey"}.get(action, "DeleteKey")})
            add("registry_event", row)
        elif kind == "network" and action == "connect" and e.get("dst_ip"):
            add("network_connection", {
                "DestinationIp": e.get("dst_ip"), "DestinationPort": e.get("dst_port"), "Image": image,
                "Initiated": "true", "Protocol": e.get("proto", "tcp"),
            })  # fmt: skip
        elif kind == "network" and action == "dns" and windows:
            add("dns_query", {"QueryName": e.get("query"), "Image": image})
        elif kind == "module" and action == "load":
            add("image_load", {"ImageLoaded": e.get("path"), "Image": image, "Signed": "false"})
        elif kind == "process" and action in ("access", "inject"):
            row = {"SourceImage": image, "TargetImage": e.get("path"), "GrantedAccess": e.get("access")}
            add("process_access" if action == "access" else "create_remote_thread", row)
    for r in fakenet:
        if isinstance(r, dict) and r.get("kind") == "http":
            add("proxy", {
                "c-uri": f"http{'s' * bool(r.get('tls'))}://{r.get('host', '')}{r.get('path', '')}",
                "c-uri-stem": r.get("path"), "cs-host": r.get("host"), "cs-method": r.get("method"),
                "c-useragent": r.get("user_agent"), "r-dns": r.get("host"), "cs-uri-query": None,
            }, None)  # fmt: skip
    return out


_NO_COLUMN = re.compile(r"no such column: (?:\w+\.)?\"?([^\s\"]+)")


def evaluate(queries, rows_by_source, limit=MAX_MATCHES):
    """Runs each query over its log source's rows. Returns [{id, title, author, level, status, category,
    references, count, example}] (example: the first matching row's main fields)."""
    matches = []
    for source, rows in rows_by_source.items():
        mine = [q for q in queries if (q.get("product"), q.get("category")) == tuple(source)]
        if not mine or not rows:
            continue
        db = sqlite3.connect(":memory:")
        columns = sorted({k for row in rows for k in row})
        db.execute("CREATE TABLE logs (" + ", ".join(_quote(c) for c in columns) + ")")
        db.executemany(
            "INSERT INTO logs ("
            + ", ".join(_quote(c) for c in columns)
            + ") VALUES ("
            + ", ".join("?" * len(columns))
            + ")",
            [tuple(row.get(c) for c in columns) for row in rows],
        )
        for q in mine:
            found = _run(db, q["query"])
            if found:
                cols, hits = found
                example = {c: v for c, v in zip(cols, hits[0], strict=False) if v is not None}
                matches.append({
                    **{k: q.get(k, "") for k in ("id", "title", "author", "level", "status", "category")},
                    "references": q.get("references", []), "count": len(hits), "example": example,
                })  # fmt: skip
                if len(matches) >= limit:
                    return matches
        db.close()
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
    return sorted(matches, key=lambda m: (order.get(m["level"], 5), m["title"]))


def _quote(name):
    return '"' + name.replace('"', '""') + '"'


def _run(db, query):
    """(columns, rows) a query matched, or None. A field this log source never has is added as an empty column."""
    for _ in range(20):
        try:
            cur = db.execute(query)
            hits = cur.fetchmany(1000)
            return ([d[0] for d in cur.description], hits) if hits else None
        except sqlite3.OperationalError as e:
            m = _NO_COLUMN.search(str(e))
            if not m:
                return None
            try:
                db.execute(f"ALTER TABLE logs ADD COLUMN {_quote(m.group(1))}")
            except sqlite3.OperationalError:
                return None
    return None


def load_queries(path=None):
    data = json.loads(Path(path or folder() / QUERIES).read_text(encoding="utf-8"))
    return data.get("queries", [])


async def scan(cfg, events, windows, fakenet, parse, notify):
    """Sigma's matches for a run: {"matches", "rules"} or None when it's off or has no rules. Runs in the worker."""
    if not cfg.get("enabled", True):
        return None
    rules = status()
    if not rules:
        notify("Sigma has no rules yet: run `yemu update sigma` (fetches SigmaHQ's core rules).", "WARN")
        return None
    notify(f"Checking {rules['rules']:,} Sigma rules...")
    try:
        matches = await parse("sigma", {
            "path": str(folder() / QUERIES), "events": list(events), "windows": bool(windows),
            "fakenet": [r for r in fakenet or [] if isinstance(r, dict) and r.get("kind") == "http"],
        })  # fmt: skip
    except Exception as e:  # noqa: BLE001  (Sigma is extra: the run goes on)
        notify(f"Sigma failed: {e}", "WARN")
        return {"matches": [], "rules": rules, "error": str(e)[:300]}
    high = sum(m.get("level") in ("high", "critical") for m in matches)
    notify(f"Sigma: {len(matches)} rule(s) matched" + (f", {high} rated high or critical (scored)" if high else ""))
    return {"matches": matches, "rules": rules}
