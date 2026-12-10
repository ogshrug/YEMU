"""
Optional online lookups of the sample's SHA-256 on VirusTotal and MalwareBazaar. Both are off by default: turned on,
the hash (never the file) leaves this machine. A hit comes back in threat_intel's match format, so it is scored and
explained like a hash on an abuse.ch list. The answers come from the internet: every field is checked and cut short.
"""

import os
import re
from datetime import datetime, timezone

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None  # type: ignore[assignment,unused-ignore]

VT_URL = "https://www.virustotal.com/api/v3/files/{}"
VT_LINK = "https://www.virustotal.com/gui/file/{}"
MB_URL = "https://mb-api.abuse.ch/api/v1/"
MB_LINK = "https://bazaar.abuse.ch/sample/{}/"
SHA256 = re.compile(r"^[0-9a-f]{64}$")
MAX_TEXT = 120


class EnrichmentError(Exception):
    """A lookup that could not be made (no key, refused key, quota, network); never fails the analysis."""


def virustotal_key(ecfg):
    return os.environ.get("YEMU_VIRUSTOTAL_KEY") or ecfg.get("virustotal_key", "")


def _text(value):
    return value.strip()[:MAX_TEXT] if isinstance(value, str) else ""


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _list(value) -> list:
    return value if isinstance(value, list) else []


def _count(value):
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 10_000 else 0


def _get(url, timeout, **kwargs):
    if requests is None:
        raise EnrichmentError("the requests package is not installed")
    try:
        return requests.request(url=url, timeout=timeout, **kwargs)
    except requests.RequestException as e:
        raise EnrichmentError(f"could not reach {url.split('/')[2]}: {type(e).__name__}") from None


def virustotal(sha256, key, timeout=20):
    """{"source", "found", "malicious", "engines", "label", "names", "seen", "link"}."""
    if not key:
        raise EnrichmentError("VirusTotal needs an API key ([enrichment].virustotal_key)")
    r = _get(VT_URL.format(sha256), timeout, method="GET", headers={"x-apikey": key})
    if r.status_code == 404:
        return {"source": "VirusTotal", "found": False, "link": VT_LINK.format(sha256)}
    if r.status_code in (401, 403):
        raise EnrichmentError("VirusTotal refused the API key")
    if r.status_code == 429:
        raise EnrichmentError("VirusTotal's quota for this API key is used up")
    if r.status_code != 200:
        raise EnrichmentError(f"VirusTotal answered HTTP {r.status_code}")
    try:
        attributes = r.json()["data"]["attributes"]
        assert isinstance(attributes, dict)
    except (ValueError, KeyError, TypeError, AssertionError):
        raise EnrichmentError("VirusTotal's answer was not the expected JSON") from None
    stats = _dict(attributes.get("last_analysis_stats"))
    label = _text(_dict(attributes.get("popular_threat_classification")).get("suggested_threat_label"))
    names = _list(attributes.get("names"))
    when = attributes.get("last_analysis_date")
    return {
        "source": "VirusTotal",
        "found": True,
        "malicious": _count(stats.get("malicious")),
        "engines": sum(_count(v) for v in stats.values()),
        "label": label,
        "names": [_text(n) for n in names[:5] if _text(n)],
        "seen": _date(when),
        "link": VT_LINK.format(sha256),
    }


def malwarebazaar(sha256, key, timeout=20):
    """{"source", "found", "signature", "tags", "seen", "link"}; MalwareBazaar only holds malware."""
    if not key:
        raise EnrichmentError("MalwareBazaar needs the abuse.ch Auth-Key ([intel].auth_key)")
    r = _get(MB_URL, timeout, method="POST", data={"query": "get_info", "hash": sha256}, headers={"Auth-Key": key})
    if r.status_code in (401, 403):
        raise EnrichmentError("MalwareBazaar refused the Auth-Key")
    if r.status_code != 200:
        raise EnrichmentError(f"MalwareBazaar answered HTTP {r.status_code}")
    try:
        answer = r.json()
        status = answer["query_status"]
    except (ValueError, KeyError, TypeError):
        raise EnrichmentError("MalwareBazaar's answer was not the expected JSON") from None
    if status in ("hash_not_found", "no_results"):
        return {"source": "MalwareBazaar", "found": False, "link": MB_LINK.format(sha256)}
    if status != "ok" or not isinstance(answer.get("data"), list) or not answer["data"]:
        raise EnrichmentError(f"MalwareBazaar: {_text(status) or 'unexpected answer'}")
    entry = _dict(answer["data"][0])
    tags = _list(entry.get("tags"))
    return {
        "source": "MalwareBazaar",
        "found": True,
        "signature": _text(entry.get("signature")),
        "tags": [_text(t) for t in tags[:10] if _text(t)],
        "seen": _text(entry.get("last_seen")) or _text(entry.get("first_seen")),
        "link": MB_LINK.format(sha256),
    }


def _date(epoch):
    if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch <= 0:
        return ""
    try:
        return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%d")
    except (OverflowError, OSError, ValueError):
        return ""


def lookup(sha256, ecfg, abusech_key=""):
    """The enabled lookups of one hash: (results, problems). Network errors and refused keys are problems, not
    exceptions, so a lookup can never cost the analysis."""
    sha256 = (sha256 or "").lower()
    if not SHA256.match(sha256):
        return [], []
    results, problems = [], []
    timeout = ecfg.get("timeout", 20)
    for enabled, fn, key in (
        (ecfg.get("malwarebazaar"), malwarebazaar, abusech_key),
        (ecfg.get("virustotal"), virustotal, virustotal_key(ecfg)),
    ):
        if not enabled:
            continue
        try:
            results.append(fn(sha256, key, timeout))
        except EnrichmentError as e:
            problems.append(str(e))
    return results, problems


def as_matches(results, sha256, min_detections):
    """The results that say the sample is malware, as threat_intel matches (scored as a listed hash)."""
    matches = []
    for r in results:
        if not r.get("found"):
            continue
        if r["source"] == "MalwareBazaar":
            what, threat = r["signature"], ", ".join(r["tags"][:3])
        elif r["malicious"] >= min_detections:
            what, threat = r["label"], f"{r['malicious']}/{r['engines']} engines"
        else:
            continue
        matches.append(
            {"indicator": sha256, "kind": "sha256", "seen_as": "is the sample itself", "source": r["source"],
             "malware": what, "threat": threat, "seen": r["seen"]}
        )  # fmt: skip
    return matches


def describe(result, min_detections):
    """One line for a result that isn't a match (not found, or too few detections)."""
    if not result.get("found"):
        return f"{result['source']} has never seen the sample"
    if result["source"] == "VirusTotal":
        return (
            f"VirusTotal: {result['malicious']} of {result['engines']} engines flag the sample "
            f"(fewer than the {min_detections} needed to count it as known malware)"
        )
    return f"{result['source']} lists the sample"
