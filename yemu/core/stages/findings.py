"""Scoring: similar samples, threat intel, lookups, capa, and the final score and verdict."""

import asyncio
import json
import os
from typing import Any

from yemu import paths
from yemu.core import (
    capa_scan,
    enrichment,
    heuristics,
    interactive,
    online,
    process_dumps,
    sigma,
    similarity,
    static_info,
    suricata,
)
from yemu.core.stages.common import Stage, fake_ips


class Findings(Stage):
    async def _similar(self, run):
        """Index the run for similar-sample search and name the closest earlier analysis."""
        try:
            await similarity.index(self.db, run.analysis_id)
            found = await similarity.similar(self.db, run.analysis_id, limit=1)
        except Exception as e:  # noqa: BLE001  (a convenience: never fails the analysis)
            self.logger.warning("Similar-sample search failed: %s", e)
            return
        if found:
            top = found[0]
            self._notify_ui(f"Similar to analysis #{top['id']} ({top['filename']}): {'; '.join(top['reasons'][:2])}.")

    async def _threat_intel(self, run, findings):
        """Adds abuse.ch matches (downloaded lists, checked locally) to the findings."""
        icfg = self.config["intel"]
        if not icfg["enabled"]:
            return
        from yemu.core import threat_intel

        try:
            index = await asyncio.to_thread(threat_intel.IntelIndex, icfg)
            if not len(index):
                return
            matches = await asyncio.to_thread(
                index.match_run,
                interactive.scored(run.events),
                run.fakenet_rows,
                sha256=run.sha256,
                ignore_ips=fake_ips(self.config["fakenet"]),
                dropped={d["sha256"]: d["path"] for d in run.dropped},
                embedded=run.static_info.get("indicators"),
                fetched=(run.source_url or {}).get("chain"),
            )
        except Exception as e:  # a broken list must never cost the verdict
            self._notify_ui(f"Threat intelligence check failed: {e}", "WARN")
            return
        own = {d["sha256"] for d in run.dropped if d.get("signer")}  # the same publisher signed these
        findings["intel_matches"] = matches
        findings["intel_network"] = sum(m["kind"] not in ("sha256", "md5") for m in matches)
        findings.update(threat_intel.hash_findings(matches, run.signer, own))
        for m in matches:
            text = threat_intel.describe(m, run.signer, own)
            findings["reasons"].append({"kind": "intel", "text": text})
            self._notify_ui(f"Threat intelligence: {text}", "WARN")

    async def _add_lookups(self, run, findings):
        """[enrichment]'s online lookups: a hit is scored like a hash on an abuse.ch list; the rest is reported."""
        if run.lookup_task is None:
            return
        from yemu.core import threat_intel

        try:
            results, problems = await run.lookup_task
        except Exception as e:
            self._notify_ui(f"Online hash lookup failed: {e}", "WARN")
            return
        for problem in problems:
            self._notify_ui(f"Online hash lookup: {problem}", "WARN")
        least = self.config["enrichment"]["virustotal_min_detections"]
        matches = enrichment.as_matches(results, run.sha256, least)
        findings["lookups"] = results
        for result in results:
            if not any(m["source"] == result["source"] for m in matches):
                text = enrichment.describe(result, least)
                findings["reasons"].append({"kind": "lookup", "text": text})
                self._notify_ui(f"Online hash lookup: {text}")
        if not matches:
            return
        own = {d["sha256"] for d in run.dropped if d.get("signer")}  # the same publisher signed these
        findings["intel_matches"] = findings.get("intel_matches", []) + matches
        findings.update(threat_intel.hash_findings(findings["intel_matches"], run.signer, own))
        for m in matches:
            text = threat_intel.describe(m, run.signer, own)
            findings["reasons"].append({"kind": "intel", "text": text})
            self._notify_ui(f"Online hash lookup: {text}", "WARN")

    async def _add_tlsh(self, run):
        """The sample's similarity hash, for the report and for finding similar samples."""
        try:
            fuzzy = await run.tlsh_task
        except (OSError, ValueError) as e:
            self._notify_ui(f"Could not compute the TLSH: {e}", "WARN")
            return
        if fuzzy:
            run.static_info["tlsh"] = fuzzy
            await self.db.set_tlsh(run.sha256, fuzzy)

    async def _add_capa(self, run, findings):
        """capa's result for the report; not scored (ordinary programs have many of the same capabilities)."""
        if run.capa_task is None:
            return
        if not run.capa_task.done():
            self._notify_ui("Waiting for capa to finish...")
        try:
            result = await run.capa_task
        except Exception as e:
            self._notify_ui(f"capa failed: {e}", "WARN")
            return
        if result and result.get("error"):
            findings["capa_error"] = result["error"]
        elif result:
            findings["capa"] = {**result, "techniques": capa_scan.techniques(result)}

    async def _score_and_save(self, run, status):
        from yemu.core.threat_scorer import ThreatScorer, rule_scores, signature_reasons

        yara_matches = run.static_matches + run.memory_matches + run.dropped_matches
        verdict, score = None, 0
        findings: dict[str, Any] = {"reasons": []}
        try:
            self._notify_ui("Computing threat score...")
            # requests don't say who made them: in an interactive session it may have been the analyst
            rows = [] if any(e.get("manual") for e in run.events) else run.fakenet_rows or []
            findings = await asyncio.to_thread(
                heuristics.analyse,
                interactive.scored(run.events),
                kind=run.kind,
                fake_ips=fake_ips(self.config["fakenet"]),
                names=heuristics.contacted(rows),
                irc=heuristics.irc_logins(rows),
            )
            heuristics.add_disguise(findings, run.processes)
            if code := heuristics.install_failed(run.events, run.guest_sample):
                text = f"Windows Installer gave up on the package (error {code}), so little of it could be observed."
                findings["reasons"].append({"kind": "note", "text": text})
                self._notify_ui(text, "WARN")
            await self._add_tlsh(run)
            if run.signer:
                findings["signer"] = run.signer
                text = f"Validly signed by {run.signer}: what ordinary installers do counts for less."
                findings["reasons"].append({"kind": "signed", "text": text})
            static_info.add_findings(findings, run.static_info)
            heuristics.add_self_copy(findings, run.dropped, run.sha256, run.guest_sample)
            heuristics.add_shared_payload(findings, heuristics.contacted(rows))
            online.add_findings(findings, run)
            if run.origin:
                findings["archive"] = run.origin
            if run.source_url:
                findings["url"] = run.source_url
                page = run.source_url.get("page") or {}
                if page.get("forms_with_password"):
                    findings["reasons"].append(
                        {"kind": "url", "text": "The page asks for a password (a possible phishing page)."}
                    )
            if run.screens:
                findings["screenshots"] = run.screens
            await self._add_memory(run, findings)
            if run.dumps.get("regions"):
                findings["process_dumps"] = run.dumps["regions"]
                found, reasons = process_dumps.findings(run.dumps)
                if found and not findings.get("memory_injected"):  # Volatility may have said so already
                    findings.update(found)
                    findings["reasons"] += reasons
            await self._add_configs(run, findings)
            await self._threat_intel(run, findings)
            pcap = paths.captures_dir() / f"{run.analysis_id}.pcap"
            if not run.pcap_too_big and (
                found := await suricata.scan(
                    self.config["suricata"], pcap, run.fakenet_rows, self._parse, self._notify_ui
                )
            ):
                findings["suricata"] = found
            if found := await sigma.scan(
                self.config["sigma"], run.events, run.windows, run.fakenet_rows, self._parse, self._notify_ui
            ):
                findings["sigma"] = found
            await self._add_capa(run, findings)  # last of the slow ones: capa is still running while they do
            heuristics.add_evasion(findings)
            findings["reasons"] += signature_reasons(findings)
            if run.interaction and (
                run.interaction.steps or run.interaction.plan["files"] or run.interaction.plan["links"]
            ):
                findings["interaction"] = run.interaction.report()
            await self._add_lookups(run, findings)
            scorer = ThreatScorer(self.config["scoring"])
            score = scorer.compute({**findings, "yara_scores": list(rule_scores(yara_matches, run.signer).values())})
            verdict = scorer.get_verdict(score)
            if status != "completed":
                self._notify_ui(f"Verdict is based on partial results (analysis {status}).", "WARN")
            self._notify_ui(
                f"Analysis complete. Verdict: {verdict} (Score: {score})", "CRITICAL" if score >= 70 else "INFO"
            )
            await self.db.update_analysis(
                run.analysis_id,
                threat_score=score,
                verdict=verdict,
                yara_matches=yara_matches,
                scoring={"weights": scorer.weights, "findings": findings, "timings": self._timings(run)},
            )
        except Exception as e:
            self._notify_ui(f"Threat scoring failed: {e}", "WARN")

        try:
            self._notify_ui("Saving report...")
            report = {
                "filename": os.path.basename(run.sample_path),
                "sha256": run.sha256,
                "md5": run.md5,
                "score": score,
                "verdict": verdict or "unknown",
                "status": status,
                "yara_matches": yara_matches,
                "findings": findings.get("reasons", []),
                "events_dropped": run.dropped_events,
            }
            path = paths.reports_dir() / f"report_{run.analysis_id}.json"
            path.write_text(json.dumps(report, indent=4), encoding="utf-8")
            self._notify_ui("Report saved successfully.", "INFO")
        except Exception as e:
            self._notify_ui(f"Failed to save report: {e}", "WARN")
        await self._similar(run)
