"""
Scoring calibration: a corpus of labelled analysis traces, scored against the [scoring] weights.

A case is one JSON file: the behaviour events of a real (or hand-written) run, its YARA matches, the threat
intelligence hits, and the verdict(s) it should get. `yemu calibrate export` writes one from a stored analysis;
`yemu calibrate run` scores a folder of them and lists the misses; `--search` tries other weights.
"""

import itertools
import json
from pathlib import Path

from yemu.core import heuristics
from yemu.core.threat_scorer import ThreatScorer, builtin_rules, rule_scores

VERDICTS = ("clean", "suspicious", "malicious")
# only what heuristics.analyse reads, so a case stays small and holds no more of the guest than needed
EVENT_FIELDS = (
    "type", "action", "path", "raw", "result", "source", "pid", "ppid", "process_name", "cmdline",
    "dst_ip", "dst_port", "exe_path", "created", "mode", "query", "sni", "host", "first_bytes",
)  # fmt: skip
SCORED_TYPES = ("file", "process", "network", "registry")


def _yara(matches):
    """(rule, score, source) for each match. Memory matches stored before 0.9.8 lost their score (a parser bug),
    so a missing one is taken from the same rule's other matches, then from YEMU's built-in rules."""
    known = dict(builtin_rules())
    for m in matches:
        score = (m.get("meta") or {}).get("score")
        if score is not None:
            known[m["rule"]] = int(score)
    rows = {(m["rule"], known.get(m["rule"]), m.get("source", "static")) for m in matches}
    return sorted(rows, key=lambda t: (t[0], t[2]))


def _compact(event):
    out = {k: event[k] for k in EVENT_FIELDS if event.get(k) not in (None, "", [])}
    if "raw" in out:
        out["raw"] = str(out["raw"])[:240]
    return out


def case_from_analysis(details, events, expect, name, note=""):
    """A corpus case from get_analysis_details + get_analysis_events rows."""
    if isinstance(expect, str):
        expect = [expect]
    if not expect or any(v not in VERDICTS for v in expect):
        raise ValueError(f"expect must be one or more of {', '.join(VERDICTS)}")
    scoring = details.get("scoring") or {}
    if isinstance(scoring, str):
        scoring = json.loads(scoring)
    findings = scoring.get("findings") or {}
    yara = details.get("yara_matches") or []
    if isinstance(yara, str):
        yara = json.loads(yara)
    behaviour = []
    for row in events:
        ev = row.get("details")
        if isinstance(ev, str):
            try:
                ev = json.loads(ev)
            except ValueError:
                continue
        if isinstance(ev, dict) and row.get("event_type") in SCORED_TYPES and ev.get("source") not in ("pcap",):
            behaviour.append(_compact({"type": row["event_type"], **ev}))
    windows = any(e.get("source") == "procmon" for e in behaviour) or str(details.get("guest_os", "")).startswith("win")
    filename = details.get("filename") or ""
    sigma = (findings.get("sigma") or {}).get("matches") or []
    suricata = findings.get("suricata") or {}
    alerts = (suricata.get("alerts") or []) + (suricata.get("decrypted_alerts") or [])
    signatures = {
        "sigma": [{"title": m.get("title", ""), "level": m.get("level", "")} for m in sigma],
        "suricata": [{"signature": a.get("signature", ""), "severity": a.get("severity")} for a in alerts],
    }
    return {
        "name": name,
        "expect": expect,
        "note": note,
        "sample": filename,
        "kind": "windows" if windows else "deb" if filename.endswith(".deb") else "",
        "yara": _yara(yara),
        "intel": {
            "network": int(findings.get("intel_network", 0)),
            "sample": bool(findings.get("intel_sample")),
            "signed": bool(findings.get("intel_signed")),
        },
        **({"signer": findings["signer"]} if findings.get("signer") else {}),
        **{k: v for k, v in signatures.items() if v},  # only what matched, so other cases stay as they were
        "events": behaviour,
    }


def save_case(case, directory):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{case['name']}.json"
    # one event per line, so a re-recorded trace diffs readably
    head = json.dumps({k: v for k, v in case.items() if k != "events"}, indent=1, sort_keys=True)
    events = ",\n".join("  " + json.dumps(e, sort_keys=True) for e in case["events"])
    path.write_text(f'{head[:-2]},\n "events": [\n{events}\n ]\n}}\n', encoding="utf-8")
    return path


def load_corpus(directory):
    cases = []
    for path in sorted(Path(directory).glob("*.json")):
        case = json.loads(path.read_text(encoding="utf-8"))
        case.setdefault("name", path.stem)
        cases.append(case)
    return cases


def _findings(case):
    rows = [e for e in case["events"] if e.get("source") == "fakenet"]
    names, irc = heuristics.contacted(rows), heuristics.irc_logins(rows)
    found = heuristics.analyse(case["events"], kind=case.get("kind", ""), names=names, irc=irc)
    # YEMU's own rules are rated as they are now, as a new scan of the sample would rate them
    current = builtin_rules()
    matches = [
        {"rule": rule, "meta": {"score": current.get(rule, score)} if score is not None or rule in current else {},
         "source": source}
        for rule, score, source in case["yara"]
    ]  # fmt: skip
    found["yara_scores"] = list(rule_scores(matches, case.get("signer")).values())
    found["intel_network"] = case["intel"]["network"]
    found["intel_sample"] = case["intel"]["sample"]
    found["signer"] = case.get("signer", "")
    found["intel_signed"] = case["intel"].get("signed", False)
    # the Sigma rules and Suricata alerts recorded with the case (sigma.py and suricata.py need the run, not a trace)
    found["sigma"] = {"matches": case.get("sigma", [])}
    found["suricata"] = {"alerts": case.get("suricata", [])}
    return found


def evaluate(cases, weights=None, findings=None):
    """[{name, expect, score, verdict, ok, margin, reasons}] for each case under these weights."""
    scorer = ThreatScorer(weights)
    w = scorer.weights
    results = []
    for i, case in enumerate(cases):
        found = findings[i] if findings else _findings(case)
        score = scorer.compute(found)
        verdict = scorer.get_verdict(score)
        # how far inside the band of the nearest accepted verdict the score is (negative: outside all of them)
        margin = max(_margin(score, v, w) for v in case["expect"])
        results.append(
            {
                "name": case["name"],
                "expect": case["expect"],
                "score": score,
                "verdict": verdict,
                "ok": verdict in case["expect"],
                "margin": margin,
                "reasons": found.get("reasons", []),
            }
        )
    return results


def _margin(score, verdict, w):
    if verdict == "clean":
        return w["suspicious_threshold"] - 1 - score
    if verdict == "malicious":
        return score - w["malicious_threshold"]
    return min(score - w["suspicious_threshold"], w["malicious_threshold"] - 1 - score)


def summary(results):
    """(misses, confusion {expected-label: {verdict: n}})."""
    confusion: dict[str, dict[str, int]] = {}
    for r in results:
        row = confusion.setdefault("/".join(r["expect"]), {v: 0 for v in VERDICTS})
        row[r["verdict"]] += 1
    return [r for r in results if not r["ok"]], confusion


# yara_match is not searched: the corpus has behaviour, not malware-family YARA hits, so a search would trade a
# confident family rule's weight for a point on a benign case. It is set by policy (a rule rated 90 gives 65)
SEARCH_GRID = {
    "network_c2": (10, 15, 20, 30),
    "file_persistence": (10, 20, 30),
    "suspicious_syscall_each": (5, 10),
    "suspicious_syscall": (20, 30, 40),
    "behaviour_chain": (30, 40, 45, 50),
    "behaviour_chain_strong": (50, 60, 70),
    "threat_intel_network": (40, 50, 60),
}


def search(cases, base=None, grid=None):
    """Tries every combination in grid (on top of base); the best first: fewest misses, then the widest
    smallest margin, then the closest to base. Returns [(misses, min_margin, weights)], best five."""
    base = {**ThreatScorer.DEFAULT_WEIGHTS, **(base or {})}
    grid = grid or SEARCH_GRID
    findings = [_findings(c) for c in cases]  # the events don't change between weight sets
    keys = list(grid)
    ranked = []
    for values in itertools.product(*(grid[k] for k in keys)):
        weights = {**base, **dict(zip(keys, values, strict=True))}
        results = evaluate(cases, weights, findings)
        misses = sum(not r["ok"] for r in results)
        min_margin = min((r["margin"] for r in results), default=0)
        distance = sum(abs(weights[k] - base[k]) for k in keys)
        ranked.append((misses, -min_margin, distance, weights))
    ranked.sort(key=lambda t: t[:3])
    return [(m, -neg, w) for m, neg, _, w in ranked[:5]]
