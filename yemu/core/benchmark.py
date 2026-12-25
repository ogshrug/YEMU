"""
Detection benchmark: run a labelled set of real files through the full pipeline and measure the verdicts.

`yemu benchmark <manifest.json>` reads a manifest that lists each file's SHA-256, the verdict(s) it should get and
its family or tag, runs them in turn on the configured VM, and writes results.json (one record per file, saved after
each run so a long benchmark can be stopped and resumed) and results.md (the table and the summary).

    {
      "samples_dir": "samples",            # optional; relative to the manifest
      "vm": "ubuntu-clean", "snapshot": "clean-baseline", "wait": 120,   # optional defaults for every entry
      "samples": [
        {"sha256": "...", "expect": "malicious", "family": "Mirai", "tags": ["botnet"]},
        {"sha256": "...", "file": "7z-installer.exe", "expect": "clean", "family": "benign", "vm": "win11"}
      ]
    }

An entry without "file" is looked up in samples_dir as <sha256>.zip, <sha256>.7z or <sha256> (MalwareBazaar names its
downloads <sha256>.zip). Zip and 7z files are unpacked as `yemu analyze` does, and the file that runs must have the
listed SHA-256, so a wrong or swapped file is reported, not scored. Manifests and results that name real samples stay
out of the repository: the default output folder is <data>/benchmark/<manifest name>.
"""

import hashlib
import json
import os
import statistics
import time
from pathlib import Path

from yemu.core import archives
from yemu.core.calibration import VERDICTS

DEFAULT_WAIT = 120  # seconds a sample runs when the manifest gives no wait; not the config's, which may be short
MIN_WAIT = 60  # shorter runs end before many samples have done anything
DONE = ("completed", "manual")  # statuses with a verdict; failed, timeout and interrupted runs are retried
_HEX = set("0123456789abcdef")


class ManifestError(ValueError):
    pass


def _expect(value, where):
    got = [value] if isinstance(value, str) else value
    if not isinstance(got, list) or not got or any(v not in VERDICTS for v in got):
        raise ManifestError(f"{where}: expect must be one of {', '.join(VERDICTS)} or a list of them")
    return list(dict.fromkeys(got))


def conditions(manifest, cfg):
    """What the runs are measured with: {"version", "wait": [shortest, longest], "engines": {name: working?}}."""
    from yemu import __version__
    from yemu.core import capa_scan, memory_forensics, sigma, suricata

    waits = [e["wait"] or DEFAULT_WAIT for e in manifest["samples"]]
    scfg = cfg["suricata"]
    return {
        "version": __version__,
        "wait": [min(waits), max(waits)],
        "engines": {
            "capa": bool(cfg["analysis"].get("capa", True) and capa_scan.version() and capa_scan.rules_ready()),
            "memory forensics": bool(cfg["memory"]["enabled"] and memory_forensics.volatility_command(cfg["memory"])),
            "Suricata": bool(scfg["enabled"] and suricata.binary(scfg) and suricata.rules_status(scfg)),
            "Sigma": bool(cfg["sigma"]["enabled"] and sigma.status()),
        },
    }


def warnings(cond):
    """Why a benchmark run under these conditions would understate YEMU."""
    out = []
    if cond["wait"][0] < MIN_WAIT:
        out.append(f"some samples run for only {cond['wait'][0]} s; many do nothing that soon (set wait to 120)")
    if missing := [name for name, ok in cond["engines"].items() if not ok]:
        out.append(f"off or not installed: {', '.join(missing)} (see `yemu doctor`)")
    return out


def _problems(details):
    """The engines that failed during a finished run, from its stored findings."""
    findings = _json(details.get("scoring"), {}).get("findings") or {}
    out = ["capa"] if findings.get("capa_error") else []
    out += ["memory forensics"] if (findings.get("memory") or {}).get("errors") else []
    return out + (["Suricata"] if (findings.get("suricata") or {}).get("errors") else [])


def load_manifest(path):
    """The manifest with every entry checked and its defaults filled in. Raises ManifestError."""
    path = Path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise ManifestError(f"{path}: {e}") from None
    if not isinstance(data, dict) or not isinstance(data.get("samples"), list) or not data["samples"]:
        raise ManifestError(f'{path}: needs a "samples" list')
    base = path.parent
    samples_dir = base / str(data.get("samples_dir", "."))
    entries, seen = [], set()
    for i, raw in enumerate(data["samples"], 1):
        where = f"{path.name} entry {i}"
        if not isinstance(raw, dict):
            raise ManifestError(f"{where}: not an object")
        sha256 = str(raw.get("sha256", "")).strip().lower()
        if len(sha256) != 64 or not set(sha256) <= _HEX:
            raise ManifestError(f"{where}: sha256 must be 64 hex digits")
        if sha256 in seen:
            raise ManifestError(f"{where}: {sha256} is listed twice")
        seen.add(sha256)
        tags = raw.get("tags", [])
        wait = raw.get("wait", data.get("wait"))
        if wait is not None and (not isinstance(wait, int) or not 5 <= wait <= 86400):
            raise ManifestError(f"{where}: wait must be 5 to 86400 seconds")
        entries.append(
            {
                "sha256": sha256,
                "file": str(samples_dir / raw["file"]) if raw.get("file") else None,
                "expect": _expect(raw.get("expect"), where),
                "family": str(raw.get("family") or (tags[0] if tags else "") or "unknown"),
                "tags": [str(t) for t in tags] if isinstance(tags, list) else [],
                "password": raw.get("password"),
                "member": raw.get("member"),
                "vm": raw.get("vm", data.get("vm")),
                "snapshot": raw.get("snapshot", data.get("snapshot")),
                "wait": wait,
            }
        )
    return {"name": path.stem, "samples_dir": str(samples_dir), "samples": entries}


def find_file(entry, samples_dir):
    if entry["file"]:
        return entry["file"] if os.path.isfile(entry["file"]) else None
    for name in (f"{entry['sha256']}.zip", f"{entry['sha256']}.7z", entry["sha256"]):
        candidate = os.path.join(samples_dir, name)
        if os.path.isfile(candidate):
            return candidate
    return None


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def _prepare(entry, found, cfg):
    """(path to run, origin, unpacked path or None). Raises archives.ArchiveError or ValueError."""
    if not archives.wants_unpack(found):
        if (got := _sha256(found)) != entry["sha256"]:
            raise ValueError(f"SHA-256 mismatch: the file is {got}")
        return found, None, None
    listing = archives.list_members(found, cfg, entry["password"])
    if listing["encrypted"] and not listing["password"]:
        raise archives.ArchiveError("none of the passwords opened it; set password in the manifest")
    member = archives.pick(listing, entry["member"])
    path = archives.extract(found, member, listing["password"], cfg)
    if (got := _sha256(path)) != entry["sha256"]:
        archives.discard(path)
        raise ValueError(f"SHA-256 mismatch: {member} is {got}")
    return str(path), archives.origin(found, member, listing), path


def outcome(record):
    """'ok', 'false_positive', 'false_negative', 'wrong' (malicious expected, suspicious given) or 'failed'."""
    if record["status"] not in DONE:
        return "failed"
    if record["verdict"] in record["expect"]:
        return "ok"
    if "clean" in record["expect"]:
        return "false_positive"
    return "false_negative" if record["verdict"] == "clean" else "wrong"


def load_results(out_dir):
    try:
        data = json.loads((Path(out_dir) / "results.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [r for r in data.get("results", []) if isinstance(r, dict) and "sha256" in r]


def load_conditions(out_dir):
    try:
        data = json.loads((Path(out_dir) / "results.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data.get("conditions")


def save_results(out_dir, manifest, results, cond=None):
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    tmp = out_dir / "results.json.tmp"
    data = {"manifest": manifest["name"], "conditions": cond, "results": results}
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.replace(tmp, out_dir / "results.json")
    (out_dir / "results.md").write_text(table(results, summarise(results), cond), encoding="utf-8")


async def run(manifest, db, backend, cfg, out_dir, notify=print, fresh=False, orchestrator_factory=None):
    """Run every entry not already done in out_dir; returns the summary. notify(text) gets one line per step."""
    if orchestrator_factory is None:
        from yemu.core.orchestrator import Orchestrator

        def orchestrator_factory(db, backend, cfg):
            return Orchestrator(db, vm_manager=backend, ui_callback=lambda *_a: None, config=cfg)

    cond = conditions(manifest, cfg)
    for problem in warnings(cond):
        notify(f"Warning: {problem}")
    old = [] if fresh else load_results(out_dir)
    wanted = {e["sha256"] for e in manifest["samples"]}
    kept = {r["sha256"]: r for r in old if r["sha256"] in wanted and r.get("status") in DONE}
    if kept:
        notify(f"{len(kept)} already done in {out_dir} (use --fresh to run them again)")
        if load_conditions(out_dir) != cond:
            notify(
                "Warning: those ran with other settings, engines or an unknown YEMU version; use --fresh to redo them"
            )
            cond = {**cond, "mixed": True}
    results = [kept[e["sha256"]] for e in manifest["samples"] if e["sha256"] in kept]
    todo = [e for e in manifest["samples"] if e["sha256"] not in kept]
    for n, entry in enumerate(todo, 1):
        label = f"[{n}/{len(todo)}] {entry['sha256'][:12]} ({entry['family']})"
        record = {k: entry[k] for k in ("sha256", "expect", "family", "tags")}
        record.update(analysis_id=None, status="failed", verdict=None, score=None, seconds=None, error=None)
        found = find_file(entry, manifest["samples_dir"])
        unpacked = None
        started = time.monotonic()
        try:
            if not found:
                raise FileNotFoundError(f"no file for it in {manifest['samples_dir']}")
            path, origin, unpacked = _prepare(entry, found, cfg)
            orch = orchestrator_factory(db, backend, cfg)
            aid = await orch.run_analysis(
                path,
                guest_os=entry["vm"] or cfg["vm"]["default_vm"],
                snapshot_name=entry["snapshot"] or cfg["vm"]["default_snapshot"],
                execution_wait=entry["wait"] or DEFAULT_WAIT,
                run_pcap=True,  # Suricata reads the capture
                origin=origin,
            )
            details = await db.get_analysis_details(aid) if aid else None
            if not details:
                raise RuntimeError("the analysis did not start")
            record.update(
                analysis_id=aid,
                status=details.get("status") or "failed",
                verdict=details.get("verdict"),
                score=details.get("threat_score") or 0,
                error=details.get("error"),
                engine_errors=_problems(details),
            )
        except (OSError, ValueError, RuntimeError, archives.ArchiveError) as e:
            record["error"] = str(e)
        finally:
            if unpacked:
                archives.discard(unpacked)
        record["seconds"] = round(time.monotonic() - started, 1)
        result = outcome(record)
        shown = record["verdict"] or record["status"]
        notify(f"{label}: {shown} ({result.replace('_', ' ')})" + (f": {record['error']}" if record["error"] else ""))
        results.append(record)
        save_results(out_dir, manifest, results, cond)
    return summarise(results)


def _json(value, default):
    try:
        out = json.loads(value) if isinstance(value, str) else value
    except ValueError:
        return default
    return out if isinstance(out, type(default)) else default


async def rescore(manifest, db, cfg, out_dir, notify=print):
    """The finished runs in out_dir scored again from their stored findings with the current [scoring] weights,
    written to out_dir/rescored; nothing is run. Returns the summary."""
    from yemu.core.threat_scorer import ThreatScorer, rule_scores

    scorer = ThreatScorer(cfg["scoring"])
    results = []
    for old in load_results(out_dir):
        record = dict(old)
        details = await db.get_analysis_details(old["analysis_id"]) if old.get("analysis_id") else None
        if details and old["status"] in DONE:
            findings = _json(details.get("scoring"), {}).get("findings") or {}
            yara = _json(details.get("yara_matches"), [])
            record["score"] = scorer.compute({**findings, "yara_scores": list(rule_scores(yara).values())})
            record["verdict"] = scorer.get_verdict(record["score"])
            if record["verdict"] != old["verdict"]:
                record["was"] = old["verdict"]
                notify(f"{old['sha256'][:12]} ({old['family']}): {old['verdict']} -> {record['verdict']}")
        results.append(record)
    save_results(Path(out_dir) / "rescored", manifest, results, load_conditions(out_dir))
    return summarise(results)


def summarise(results):
    by = {k: [r for r in results if outcome(r) == k] for k in ("ok", "false_positive", "false_negative", "wrong")}
    failed = [r for r in results if outcome(r) == "failed"]
    scored = len(results) - len(failed)
    times = [r["seconds"] for r in results if outcome(r) != "failed" and r.get("seconds") is not None]
    malicious = [r for r in results if "clean" not in r["expect"] and outcome(r) != "failed"]
    benign = [r for r in results if "clean" in r["expect"] and outcome(r) != "failed"]
    misses: dict[str, int] = {}
    for r in by["false_negative"] + by["wrong"] + by["false_positive"]:
        misses[r["family"]] = misses.get(r["family"], 0) + 1
    return {
        "total": len(results),
        "scored": scored,
        "correct": len(by["ok"]),
        "accuracy": round(len(by["ok"]) / scored, 3) if scored else None,
        "detection_rate": round(sum(outcome(r) == "ok" for r in malicious) / len(malicious), 3) if malicious else None,
        "false_positive_rate": round(len(by["false_positive"]) / len(benign), 3) if benign else None,
        "false_positives": by["false_positive"],
        "false_negatives": by["false_negative"],
        "wrong": by["wrong"],
        "failed": failed,
        "average_seconds": round(statistics.mean(times), 1) if times else None,
        "misses_by_family": dict(sorted(misses.items(), key=lambda kv: (-kv[1], kv[0]))),
    }


def pct(value):
    return "n/a" if value is None else f"{value:.1%}"


def _conditions_lines(cond, results):
    if not cond:
        return ["- Conditions: not recorded"]
    low, high = cond["wait"]
    off = [name for name, ok in cond["engines"].items() if not ok]
    lines = [
        f"- YEMU {cond['version']}; samples ran for up to {low if low == high else f'{low} to {high}'} s",
        f"- Engines: {', '.join(name for name, ok in cond['engines'].items() if ok) or 'none'}"
        + (f"; **not used: {', '.join(off)}**" if off else ""),
    ]
    failed: dict[str, int] = {}
    for r in results:
        for name in r.get("engine_errors") or []:
            failed[name] = failed.get(name, 0) + 1
    if failed:
        lines.append(f"- Engines that failed: {', '.join(f'{name} in {n} run(s)' for name, n in failed.items())}")
    if cond.get("mixed"):
        lines.append("- **Some results are from an earlier run under other conditions**")
    return lines


def table(results, summary, cond=None):
    lines = [
        "# YEMU detection benchmark",
        "",
        f"- Files: {summary['total']} ({summary['scored']} with a verdict, "
        f"{len(summary['failed'])} failed or timed out)",
        f"- Verdict accuracy: {pct(summary['accuracy'])} ({summary['correct']}/{summary['scored']})",
        f"- Malware detected: {pct(summary['detection_rate'])}",
        f"- False-positive rate on benign files: {pct(summary['false_positive_rate'])}",
        f"- Average time to verdict: {summary['average_seconds'] or 'n/a'} s",
        *_conditions_lines(cond, results),
        "",
        "| SHA-256 | Family | Expected | Verdict | Score | Status | Result | Seconds | Analysis |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for r in results:
        lines.append(
            f"| `{r['sha256'][:16]}` | {r['family']} | {'/'.join(r['expect'])} | {r['verdict'] or ''}"
            f"{' (was ' + r['was'] + ')' if r.get('was') else ''} | "
            f"{'' if r['score'] is None else r['score']} | {r['status']} | {outcome(r).replace('_', ' ')} | "
            f"{'' if r['seconds'] is None else r['seconds']} | "
            f"{'#' + str(r['analysis_id']) if r['analysis_id'] else ''} |"
        )
    for title, key in (
        ("False positives", "false_positives"),
        ("False negatives", "false_negatives"),
        ("Malware called suspicious", "wrong"),
        ("Failed or timed out", "failed"),
    ):
        if summary[key]:
            lines += ["", f"## {title}", ""]
            lines += [
                f"- `{r['sha256']}` {r['family']}" + (f": {r['error']}" if r.get("error") else "") for r in summary[key]
            ]
    if summary["misses_by_family"]:
        lines += ["", "## Misses by family or tag", ""]
        lines += [f"- {family}: {n}" for family, n in summary["misses_by_family"].items()]
    return "\n".join(lines) + "\n"
