"""
Known-bad network indicators and payload hashes from abuse.ch, downloaded and matched on this machine: nothing
from an analysis is ever sent anywhere.

- Feodo Tracker: botnet command-and-control IPs (Emotet, QakBot, ...). Free, no key.
- ThreatFox: IPs, domains, URLs and payload hashes linked to malware. Needs a free abuse.ch Auth-Key.
- URLhaus: URLs serving malware. Needs the same Auth-Key.

Get a key at https://auth.abuse.ch and put it in [intel].auth_key (or the YEMU_ABUSECH_KEY environment variable).
abuse.ch only serves indicators from roughly the last six months.
"""

import csv
import io
import ipaddress
import json
import logging
import os
import time
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

try:
    import requests
except ImportError:
    requests = None  # type: ignore[assignment]

from yemu import paths

logger = logging.getLogger(__name__)
USER_AGENT = "YEMU threat-intel updater"


class IntelError(RuntimeError):
    pass


# --- normalising indicators ----------------------------------------------------------------------------------------


def norm_ip(value):
    try:
        return str(ipaddress.ip_address(str(value).strip().strip("[]")))
    except ValueError:
        return ""


def norm_domain(value):
    value = str(value or "").strip().lower().rstrip(".")
    return value if value and " " not in value and "/" not in value else ""


def norm_url(value):
    """scheme://host[:port]/path?query with the scheme and host lowercased; "" if it isn't an http(s) URL."""
    try:
        parts = urlsplit(str(value).strip())
    except ValueError:
        return ""
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return ""
    host = parts.hostname.lower()
    default = {"http": 80, "https": 443}[parts.scheme.lower()]
    try:
        port = f":{parts.port}" if parts.port and parts.port != default else ""
    except ValueError:
        return ""
    query = f"?{parts.query}" if parts.query else ""
    return f"{parts.scheme.lower()}://{host}{port}{parts.path or '/'}{query}"


# --- feeds ---------------------------------------------------------------------------------------------------------


def _parse_feodo(data):
    for row in json.loads(data):
        ip = norm_ip(row.get("ip_address"))
        if ip:
            seen = row.get("last_online") or row.get("first_seen") or ""
            yield f"ip:{ip}", {"malware": row.get("malware") or "", "threat": "botnet C2", "seen": str(seen)[:10]}


def _csv_rows(text):
    """abuse.ch CSV: comment lines start with '#', the last of them names the columns."""
    header, body = None, []
    for line in text.splitlines():
        if line.startswith("#"):
            if "," in line:
                header = line.lstrip("# ").strip()
            continue
        if line.strip():
            body.append(line)
    if not header:
        raise IntelError("the feed has no column header")
    columns = [c.strip().strip('"') for c in next(csv.reader([header]))]
    for values in csv.reader(body, skipinitialspace=True):
        yield dict(zip(columns, (v.strip() for v in values), strict=False))  # short rows: missing columns


MAX_CSV_MB = 1024


def _unzip_text(data):
    if data[:2] != b"PK":
        return data.decode("utf-8", "replace")
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        name = next((n for n in z.namelist() if n.endswith(".csv")), None)
        if not name:
            raise IntelError("the archive holds no CSV file")
        if z.getinfo(name).file_size > MAX_CSV_MB << 20:
            raise IntelError(f"the list is larger than {MAX_CSV_MB} MB unpacked")
        return z.read(name).decode("utf-8", "replace")


THREATFOX_TYPES = {"ip:port": "ip", "domain": "domain", "url": "url", "sha256_hash": "sha256", "md5_hash": "md5"}


def _parse_threatfox(data):
    for row in _csv_rows(_unzip_text(data)):
        kind = THREATFOX_TYPES.get(row.get("ioc_type", ""))
        value = row.get("ioc_value", "")
        if kind == "ip":
            value = norm_ip(value.rsplit(":", 1)[0] if value.count(":") == 1 else value)
        elif kind == "domain":
            value = norm_domain(value)
        elif kind == "url":
            value = norm_url(value)
        elif kind in ("sha256", "md5"):
            value = value.lower()
        if kind and value:
            yield (
                f"{kind}:{value}",
                {
                    "malware": row.get("malware_printable") or row.get("fk_malware") or "",
                    "threat": (row.get("threat_type") or "").replace("_", " "),
                    "seen": (row.get("last_seen_utc") or row.get("first_seen_utc") or "")[:10],
                },
            )


def _parse_urlhaus(data):
    for row in _csv_rows(_unzip_text(data)):
        url = norm_url(row.get("url", ""))
        if url:  # only whole URLs: many sit on shared hosts (code hosting, file sharing) that aren't malicious
            yield (
                f"url:{url}",
                {
                    "malware": row.get("tags") or row.get("threat") or "",
                    "threat": (row.get("threat") or "malware download").replace("_", " "),
                    "seen": (row.get("last_online") or row.get("dateadded") or "")[:10],
                },
            )


@dataclass(frozen=True)
class Feed:
    name: str
    url: str  # {key} is replaced by the Auth-Key
    needs_key: bool
    parse: Callable


FEEDS = {
    "feodo": Feed("Feodo Tracker", "https://feodotracker.abuse.ch/downloads/ipblocklist.json", False, _parse_feodo),
    "threatfox": Feed(
        "ThreatFox", "https://threatfox-api.abuse.ch/v2/files/exports/{key}/full.csv.zip", True, _parse_threatfox
    ),
    "urlhaus": Feed("URLhaus", "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv", True, _parse_urlhaus),
}


def auth_key(icfg):
    return os.environ.get("YEMU_ABUSECH_KEY") or icfg.get("auth_key", "")


def _feed_file(feed_id):
    return paths.data_dir() / "intel" / f"{feed_id}.json"


def _meta_file(feed_id):
    # the count and time, so status checks don't read a list (tens of MB) just to show them
    return paths.data_dir() / "intel" / f"{feed_id}.meta.json"


def feed_status(icfg):
    """One dict per configured feed: id, name, updated (epoch or None), count, and why it can't update (or "")."""
    out = []
    for fid in icfg.get("feeds", []):
        feed = FEEDS.get(fid)
        if not feed:
            continue
        info: dict[str, Any] = {"id": fid, "name": feed.name, "updated": None, "count": 0, "blocked": ""}
        if feed.needs_key and not auth_key(icfg):
            info["blocked"] = "needs an abuse.ch Auth-Key"
        try:
            meta = json.loads(_meta_file(fid).read_text(encoding="utf-8"))
            if _feed_file(fid).is_file():
                info.update(updated=float(meta["updated"]), count=int(meta["count"]))
        except (OSError, ValueError, KeyError, TypeError):
            pass
        out.append(info)
    return out


def update_due(icfg, now=None):
    if not icfg.get("enabled") or not icfg.get("auto_update"):
        return False
    now = now or time.time()
    stale = icfg.get("update_interval_hours", 24) * 3600
    return any(not f["blocked"] and (not f["updated"] or now - f["updated"] > stale) for f in feed_status(icfg))


def _download(url, max_bytes):
    if requests is None:
        raise IntelError("the requests package is not installed")
    try:
        with requests.get(url, stream=True, timeout=(15, 120), headers={"User-Agent": USER_AGENT}) as r:
            if r.status_code in (401, 403):
                raise IntelError("abuse.ch refused the Auth-Key")
            r.raise_for_status()
            chunks, size = [], 0
            for chunk in r.iter_content(1 << 16):
                size += len(chunk)
                if size > max_bytes:
                    raise IntelError(f"the download is larger than {max_bytes >> 20} MB")
                chunks.append(chunk)
            return b"".join(chunks)
    except requests.RequestException as e:
        # never show the URL: it carries the Auth-Key
        raise IntelError(f"download failed ({type(e).__name__})") from None


def update(icfg, progress=None):
    """Download every configured feed that can be; returns {"updated": [(name, count)], "failed": [(name, why)]}."""
    result: dict[str, list] = {"updated": [], "failed": []}
    key = auth_key(icfg)
    for status in feed_status(icfg):
        feed = FEEDS[status["id"]]
        if status["blocked"]:
            result["failed"].append((feed.name, status["blocked"]))
            continue
        if progress:
            progress(f"Downloading {feed.name}...")
        try:
            data = _download(feed.url.format(key=key), icfg.get("max_download_mb", 200) << 20)
            indicators = dict(feed.parse(data))
            if not indicators:
                raise IntelError("the feed was empty")
        except (IntelError, ValueError, zipfile.BadZipFile, csv.Error) as e:
            result["failed"].append((feed.name, str(e)))
            continue
        now = time.time()
        for path, content in (
            (_feed_file(status["id"]), {"updated": now, "indicators": indicators}),
            (_meta_file(status["id"]), {"updated": now, "count": len(indicators)}),
        ):
            path.parent.mkdir(parents=True, exist_ok=True)
            partial = path.with_suffix(f".{os.getpid()}.part")
            partial.write_text(json.dumps(content), encoding="utf-8")
            os.replace(partial, path)
        result["updated"].append((feed.name, len(indicators)))
    return result


# --- matching ------------------------------------------------------------------------------------------------------


class IntelIndex:
    """The downloaded lists. They are read one at a time when matching, and only the hits are kept: all of them
    loaded at once take about 150 MB."""

    def __init__(self, icfg):
        status = feed_status(icfg)
        self.feeds = [(f["name"], _feed_file(f["id"])) for f in status if f["count"]]
        self.count = sum(f["count"] for f in status)

    def __len__(self):
        return self.count

    def _find(self, keys):
        found: dict[str, list[dict]] = {}
        for name, path in self.feeds:
            try:
                indicators = json.loads(path.read_text(encoding="utf-8")).get("indicators", {})
            except (OSError, ValueError):
                continue
            for key in keys:
                if key in indicators:
                    found.setdefault(key, []).append({**indicators[key], "source": name})
            del indicators
        return found

    @staticmethod
    def _key(value):
        value = str(value).strip()
        if ip := norm_ip(value):
            return f"ip:{ip}"
        if url := norm_url(value):
            return f"url:{url}"
        if len(value) in (32, 64) and all(c in "0123456789abcdefABCDEF" for c in value):
            return f"{'sha256' if len(value) == 64 else 'md5'}:{value.lower()}"
        domain = norm_domain(value)
        return f"domain:{domain}" if domain else ""

    def lookup_many(self, values):
        """{value: matches} for bare IPs, domains, URLs or hashes, as typed; the lists are read once."""
        keys = {value: self._key(value) for value in values}
        found = self._find({k for k in keys.values() if k})
        return {value: found.get(key, []) for value, key in keys.items()}

    def lookup(self, value):
        return self.lookup_many([value])[value]

    def match_run(self, events, fakenet_rows=(), sha256="", ignore_ips=(), dropped=None, embedded=None, fetched=None):
        """Indicators of one analysis that are on a list: [{"indicator", "kind", "seen_as", "malware", ...}].
        fetched: the redirect chain of a sample fetched from a URL ([{url, ip}], yemu/core/url_fetch.py)."""
        observed: dict[str, str] = {}  # indicator key -> how the sample used it

        def see(key, how):
            observed.setdefault(key, how)

        chain = [hop for hop in fetched or [] if hop.get("url")]
        for i, hop in enumerate(chain):  # where the sample came from: first, before what it did
            if not (url := norm_url(hop["url"])):
                continue
            how = (
                "is the URL that was analyzed" if i == 0
                else "delivered the sample" if i == len(chain) - 1
                else "is a step the URL redirected through"
            )  # fmt: skip
            see(f"url:{url}", f"{how} ({url})" if i else how)
            host = norm_domain(urlsplit(url).hostname)
            if host and not norm_ip(host):
                see(f"domain:{host}", f"served a step of the URL's redirect chain ({host})")
            if ip := norm_ip(hop.get("ip") or ""):
                see(f"ip:{ip}", f"served a step of the URL's redirect chain ({ip})")

        ignore = {norm_ip(ip) for ip in ignore_ips}
        for ev in events:
            if ev.get("type") == "network" and ev.get("action") == "connect":
                ip = norm_ip(ev.get("dst_ip", ""))
                if ip and ip not in ignore:
                    see(f"ip:{ip}", f"connected to {ip}:{ev.get('dst_port', '?')}")
        for row in fakenet_rows:
            kind = row.get("kind") or row.get("action")
            if kind == "dns" and (name := norm_domain(row.get("query"))):
                see(f"domain:{name}", f"looked up {name}")
            host = norm_domain((row.get("host") or "").split(":")[0]) if kind == "http" else ""
            if host:
                scheme = "https" if row.get("tls") else "http"
                see(f"domain:{host}", f"sent an {scheme.upper()} request to {host}")
                if url := norm_url(f"{scheme}://{row['host']}{row.get('path') or '/'}"):
                    see(f"url:{url}", f"requested {url}")
            if kind == "tls" and (sni := norm_domain(row.get("sni"))):
                see(f"domain:{sni}", f"opened a TLS connection to {sni}")
            ip = norm_ip(row.get("dst_ip", ""))
            if ip and ip not in ignore:
                see(f"ip:{ip}", f"connected to {ip}:{row.get('dst_port', '?')}")
        if sha256:
            see(f"sha256:{sha256.lower()}", "is the sample itself")
        for digest, path in (dropped or {}).items():  # programs the run dropped (disk diff)
            see(f"sha256:{digest.lower()}", f"dropped {path}")
        # written in the sample's file (static analysis); what it did with them, seen above, wins
        for raw in (embedded or {}).get("urls", []):
            if not (url := norm_url(raw)):
                continue
            see(f"url:{url}", f"contains the URL {url}")
            host = norm_domain(urlsplit(url).hostname)
            if host and not norm_ip(host):
                see(f"domain:{host}", f"contains the domain {host}")
        for raw in (embedded or {}).get("ips", []):
            if (ip := norm_ip(raw)) and ip not in ignore:
                see(f"ip:{ip}", f"contains the address {ip}")

        found = self._find(observed)
        matches = []
        for key, how in observed.items():
            for info in found.get(key, []):
                kind, _, value = key.partition(":")
                matches.append({"indicator": value, "kind": kind, "seen_as": how, **info})
        return matches


def _dropped(match, own):
    """A listed file the sample dropped, unless the sample's own publisher signed it (own: those files' SHA-256s)."""
    return match.get("seen_as", "").startswith("dropped ") and match.get("indicator") not in own


def hash_findings(matches, signer="", own=()):
    """Scoring flags for listed hashes. A validly signed sample is listed when a campaign ships a real tool with
    its payload (ClickFix ships the real PuTTY): reported, scored as intel_signed rather than as known malware. The
    signature covers the sample only, so a listed file it dropped counts as known malware, unless the same publisher
    signed that file too (own): then it is only reported."""
    hashes = [m for m in matches if m["kind"] in ("sha256", "md5")]
    dropped = any(_dropped(m, own) for m in hashes)
    itself = any(not m.get("seen_as", "").startswith("dropped ") for m in hashes)
    return {
        "intel_sample": dropped or (itself and not signer),
        "intel_signed": itself and bool(signer) and not dropped,
    }


def describe(match, signer="", own=()):
    """One line for the report's "Why this verdict". signer: who validly signed the sample, if anyone."""
    what = match["malware"] or match["threat"] or "malware"
    threat = f" ({match['threat']})" if match.get("threat") and match["malware"] else ""
    seen = f", last seen {match['seen']}" if match.get("seen") else ""
    if match["kind"] in ("sha256", "md5") and _dropped(match, own):
        return f"The sample {match['seen_as']}, known malware: {what}{threat} ({match['source']}{seen})"
    if match["kind"] in ("sha256", "md5") and signer:
        which = "a file it installed" if match.get("seen_as", "").startswith("dropped ") else "the sample"
        return (
            f"{match['source']} lists {which} as {what}{threat}{seen}, but it is validly signed by {signer}: "
            "campaigns ship real tools like this one alongside their payload"
        )
    if match["kind"] in ("sha256", "md5"):
        return f"The sample is known malware: {what}{threat} ({match['source']}{seen})"
    return f"The sample {match['seen_as']}, a known {what} indicator{threat} ({match['source']}{seen})"


def age_text(updated):
    if not updated:
        return "never"
    return datetime.fromtimestamp(updated, timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M")
