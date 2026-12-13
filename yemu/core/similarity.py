"""
Similar samples: earlier analyses that look like this one. Two kinds of evidence:

- the file itself: its TLSH (yemu/core/tlsh_hash.py; a small distance means mostly the same bytes) and the set of
  functions it imports;
- what it did and held: YARA rules that matched, domains, URLs and IPs it contacted (the PCAP's alone are left out:
  they include the guest OS's own traffic), indicators embedded in the file, and files it dropped (by SHA-256).

Each analysis's features go into the features table when it's saved (older ones the first time they're
compared). Values that most analyses share, and a short list of the guest OSes' own update and time servers, are
not counted: they say nothing about the sample.
"""

import hashlib

from yemu.core import report_model, search, tlsh_hash

INDEXED = "_indexed"  # a row every indexed analysis has, so one without features isn't indexed again

# what one shared feature of each kind is worth when ranking
WEIGHTS = {"yara": 3, "imports": 4, "dropped": 4, "url": 3, "domain": 3, "ip": 2, "embedded": 2}
LABELS = {  # (one, more than one)
    "yara": ("YARA rule", "YARA rules"),
    "imports": ("the same imported functions", "the same imported functions"),
    "dropped": ("dropped file", "dropped files"),
    "url": ("URL", "URLs"),
    "domain": ("domain", "domains"),
    "ip": ("IP address", "IP addresses"),
    "embedded": ("embedded indicator", "embedded indicators"),
}
TLSH_CLOSE, TLSH_RELATED = 30, 100
MIN_IMPORTS = 8  # a handful of imports is what most small programs have
COMMON_SHARE = 0.4  # a value in more than this share of analyses is background, once it's in at least COMMON_MIN
COMMON_MIN = 4

# the guest OSes' own traffic (updates, time, connectivity checks), which the fake internet sees too
BACKGROUND = (
    "ubuntu.com", "canonical.com", "snapcraft.io", "launchpad.net", "debian.org", "fedoraproject.org",
    "archlinux.org", "opensuse.org", "msftconnecttest.com", "msftncsi.com", "windowsupdate.com",
    "update.microsoft.com", "pool.ntp.org", "time.windows.com",
)  # fmt: skip


def _background(host):
    host = host.lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for d in BACKGROUND)


def features(report):
    """{(kind, value)} of a report (report_model.build_report)."""
    out = set()
    for m in report.get("yara_matches") or []:
        if isinstance(m, dict) and m.get("rule"):
            out.add(("yara", str(m["rule"])))
    for ioc in report.get("iocs") or []:
        if ioc.get("source") == "pcap":
            continue
        kind, value = ioc.get("type"), str(ioc.get("value") or "")
        host = value.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
        if kind in ("domain", "url") and value and not _background(host):
            out.add((kind, value.lower() if kind == "domain" else value))
        elif kind == "ip:port" and value:
            out.add(("ip", value.rsplit(":", 1)[0]))
    static = report.get("static") or {}
    for kind in ("urls", "domains", "ips"):
        for value in (static.get("indicators") or {}).get(kind) or []:
            out.add(("embedded", str(value)))
    functions = {str(f).lower() for f in (static.get("imports") or {}).get("functions") or [] if f}
    if len(functions) >= MIN_IMPORTS:
        out.add(("imports", hashlib.sha256("\n".join(sorted(functions)).encode()).hexdigest()[:32]))
    for e in report.get("events") or []:
        det = e.get("details") or {}
        if det.get("action") == "dropped" and det.get("sha256"):
            out.add(("dropped", det["sha256"]))
    return out


async def index(db, analysis_id):
    """Store an analysis's features; returns them."""
    details = await db.get_analysis_details(analysis_id)
    if not details:
        return set()
    report = report_model.build_report(details, await db.get_analysis_events(analysis_id))
    found = features(report)
    await db.set_features(analysis_id, found | {(INDEXED, "")})
    await search.index(db, analysis_id, report)  # the same report, built once
    return found


def _tlsh_label(distance):
    if distance == 0:
        return "TLSH identical"
    if distance <= TLSH_CLOSE:
        return f"TLSH distance {distance} (very close)"
    return f"TLSH distance {distance} (related)"


async def similar(db, analysis_id, limit=10):
    """Earlier analyses like this one, best first: [{id, filename, verdict, score, started_at, tlsh_distance,
    same_file, shared: {kind: [values]}, reasons: [text], rank}]."""
    for other in await db.unindexed_analyses():
        await index(db, other)
    details = await db.get_analysis_details(analysis_id)
    if not details:
        return []
    mine = {(k, v) for k, v in await db.get_features(analysis_id) if k != INDEXED}
    total = await db.indexed_count()
    common = set()
    if total >= COMMON_MIN:
        common = {(k, v) for k, v, n in await db.feature_counts(mine) if n >= COMMON_MIN and n > total * COMMON_SHARE}
    candidates: dict[int, dict] = {}
    for other, kind, value in await db.analyses_sharing(mine - common, analysis_id):
        entry = candidates.setdefault(other, {"shared": {}})
        entry["shared"].setdefault(kind, []).append(value)
    own_tlsh = details.get("tlsh")
    if own_tlsh:
        for other, other_tlsh in await db.analyses_with_tlsh(analysis_id):
            try:
                distance = tlsh_hash.diff(own_tlsh, other_tlsh)
            except ValueError:
                continue
            if distance <= TLSH_RELATED:
                candidates.setdefault(other, {"shared": {}})["tlsh_distance"] = distance
    for other, _ in await db.analyses_of_sample(details.get("sha256"), analysis_id):
        candidates.setdefault(other, {"shared": {}})["same_file"] = True
    out = []
    for other, entry in candidates.items():
        row = await db.get_analysis_details(other)
        if not row:
            continue
        distance = entry.get("tlsh_distance")
        rank = sum(WEIGHTS.get(k, 1) * len(v) for k, v in entry["shared"].items())
        reasons = []
        if entry.get("same_file"):
            rank += 100
            reasons.append("the same file (SHA-256)")
        elif distance is not None:
            rank += 20 if distance <= TLSH_CLOSE else 10
            reasons.append(_tlsh_label(distance))
        for kind in WEIGHTS:
            values = sorted(entry["shared"].get(kind, []))
            if kind == "imports" and values:
                reasons.append(LABELS[kind][0])
            elif values:
                shown = ", ".join(values[:3]) + (f" and {len(values) - 3} more" if len(values) > 3 else "")
                reasons.append(f"{len(values)} shared {LABELS[kind][len(values) > 1]}: {shown}")
        out.append(
            {
                "id": other,
                "filename": row.get("filename") or "?",
                "verdict": row.get("verdict") or "unknown",
                "score": row.get("threat_score") or 0,
                "started_at": row.get("started_at"),
                "tlsh_distance": distance,
                "same_file": bool(entry.get("same_file")),
                "shared": {k: sorted(v) for k, v in entry["shared"].items()},
                "reasons": reasons,
                "rank": rank,
            }
        )
    out.sort(key=lambda r: (-r["rank"], r["tlsh_distance"] if r["tlsh_distance"] is not None else 999, -r["id"]))
    return out[:limit]
