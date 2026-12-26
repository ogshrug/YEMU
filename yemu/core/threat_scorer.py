import functools
import re
from pathlib import Path

UNRATED_RULE_SCORE = 75  # rules without a `score` meta (YARA Forge rates its rules 0-100)
STRONG_RULE_SCORE = 50  # only rules at least this sure count toward the many-matches bonus
TOOL_RULE = "INDICATOR_TOOL"  # rules for tools that malware and ordinary software both use
SIGMA_LEVELS = ("high", "critical")  # Sigma rules rated lower match ordinary admin and installer work
# ET Open's informational, policy and hunting rules fire on ordinary traffic (an update check, a TLS version)
SURICATA_IGNORED = ("ET INFO ", "ET POLICY ", "ET HUNTING ", "GPL INFO ", "SURICATA ")


# rules about where a script runs from: every installer runs its helper scripts from its temporary folder
SIGMA_INSTALLERS = {"Script Interpreter Execution From Suspicious Folder"}


def sigma_scored(findings):
    """The Sigma matches that count toward the score: rules rated high or critical, minus what a validly signed
    installer does too."""
    sigma = findings.get("sigma") or {}
    return [
        m for m in sigma.get("matches") or []
        if m.get("level") in SIGMA_LEVELS and not (findings.get("signer") and m.get("title") in SIGMA_INSTALLERS)
    ]  # fmt: skip


def suricata_scored(findings):
    """The Suricata alerts that count: severity 1 (ET's highest), outside its informational and policy rules."""
    found = findings.get("suricata") or {}
    alerts = (found.get("alerts") or []) + (found.get("decrypted_alerts") or [])
    return [
        a for a in alerts if a.get("severity") == 1 and not str(a.get("signature", "")).startswith(SURICATA_IGNORED)
    ]


def signature_reasons(findings):
    """'Why this verdict' lines for the Sigma rules and Suricata alerts that were scored."""
    reasons = []
    if rules := sigma_scored(findings):
        names = ", ".join(dict.fromkeys(m["title"] for m in rules[:3])) + (" and more" if len(rules) > 3 else "")
        reasons.append({"kind": "sigma", "text": f"Sigma rules rated high or critical matched: {names}."})
    if alerts := suricata_scored(findings):
        names = ", ".join(dict.fromkeys(a["signature"] for a in alerts[:3])) + (" and more" if len(alerts) > 3 else "")
        reasons.append({"kind": "suricata", "text": f"Suricata alerts of severity 1: {names}."})
    return reasons


@functools.cache
def builtin_rules():
    """{rule: score} for YEMU's own loose string heuristics (yemu/rules/default.yar)."""
    text = (Path(__file__).resolve().parent.parent / "rules" / "default.yar").read_text(encoding="utf-8")
    return {m[1]: int(m[2]) for m in re.finditer(r"rule\s+(\w+)\s*\{.*?score\s*=\s*(\d+)", text, re.S)}


def rule_scores(matches, signer=""):
    """{rule name: confidence 0-100} for YARA matches; a rule hit statically and in memory counts once.
    The built-in rules look for API names and words that every process has in memory (system DLLs are
    mapped into all of them), so their memory matches are shown but not scored.
    signer: who validly signed the sample. A match in a tool that malware uses too (NSIS's UAC plug-in), or in a
    program the same publisher signed, counts as a loose one."""
    best: dict[str, int] = {}
    for m in matches:
        if m.get("source") == "memory" and m["rule"] in builtin_rules():
            continue
        try:
            value = max(0, min(100, int((m.get("meta") or {}).get("score", UNRATED_RULE_SCORE))))
        except (TypeError, ValueError):
            value = UNRATED_RULE_SCORE
        if signer and (TOOL_RULE in m["rule"] or m.get("signer") == signer):
            value = min(value, STRONG_RULE_SCORE)
        best[m["rule"]] = max(best.get(m["rule"], 0), value)
    return best


class ThreatScorer:
    """
    Computes a 0-100 threat score based on findings.
    Weights and verdict thresholds come from the [scoring] config section.
    """

    DEFAULT_WEIGHTS = {
        "yara_match": 80,
        "yara_many_bonus": 10,
        "yara_many_threshold": 3,
        "suspicious_syscall_each": 5,
        "suspicious_syscall": 20,
        "network_c2": 15,
        "file_persistence": 20,
        "behaviour_chain": 45,
        "behaviour_chain_strong": 60,
        "threat_intel_network": 60,
        "threat_intel_sample": 70,
        "threat_intel_signed": 15,
        "static_signal": 15,
        "forged_signature": 35,
        "memory_injection": 35,
        "memory_rootkit": 60,
        "malware_config": 70,
        "sigma_match": 30,
        "suricata_alert": 15,
        "signed_ordinary_max": 25,
        "suspicious_threshold": 30,
        "malicious_threshold": 70,
    }

    def __init__(self, weights=None):
        self.weights = {**self.DEFAULT_WEIGHTS, **(weights or {})}

    def compute(self, findings):
        w = self.weights
        score = 0

        # findings: {"yara_scores": [75, 30], "network_alerts": 1, "persistence_detected": False, "syscall_alerts": 5}
        # (yara_scores: one confidence per matched rule; a bare yara_count counts as fully confident rules)
        yara = findings.get("yara_scores") or [100] * findings.get("yara_count", 0)
        if yara:
            # the surest rule sets the YARA points, by the square of its confidence: loose heuristics (rated 30:
            # 9% of yara_match) add little, a confident malware-family rule (90: 81%) nearly decides alone
            score += round(w["yara_match"] * (max(yara) / 100) ** 2)
            if sum(v >= STRONG_RULE_SCORE for v in yara) > w["yara_many_threshold"]:
                score += w["yara_many_bonus"]

        ordinary = 0  # what installers and updaters do too
        if findings.get("network_alerts", 0) > 0:
            ordinary += w["network_c2"]

        if findings.get("persistence_detected"):
            ordinary += w["file_persistence"]

        if findings.get("syscall_alerts", 0) > 0:
            ordinary += min(w["suspicious_syscall"], findings["syscall_alerts"] * w["suspicious_syscall_each"])
        chains = findings.get("behaviour_chains", 0)
        if findings.get("signer"):
            # a validly signed file: going online, autostart and updating itself aren't enough to make it suspicious.
            # Everything else (families, threat lists, injection, stolen data, other chains) counts in full
            chains -= findings.get("installer_chains", 0)
            most = w["signed_ordinary_max"]
            ordinary = min(ordinary, most - score if score < most else most)  # a loose YARA rule doesn't tip it over
        score += ordinary

        # combinations benign software rarely shows (downloaded and ran a file, a reverse shell, ...)
        score += chains * w["behaviour_chain"]
        score += findings.get("strong_chains", 0) * w["behaviour_chain_strong"]

        # abuse.ch lists: the sample contacted a known-bad indicator, or is itself known malware
        if findings.get("intel_network", 0) > 0:
            score += w["threat_intel_network"]
        if findings.get("intel_sample"):
            score += w["threat_intel_sample"]
        elif findings.get("intel_signed"):
            score += w["threat_intel_signed"]
        # the file itself: code injection imports, an ELF without section headers, ... (at most two count)
        score += min(findings.get("static_signals", 0), 2) * w["static_signal"]
        if findings.get("forged_signature"):
            score += w["forged_signature"]
        # memory forensics: code no file backs in the sample's processes; a hidden process or hooked system call
        if findings.get("memory_injected", 0) > 0:
            score += w["memory_injection"]
        if findings.get("memory_rootkit", 0) > 0:
            score += w["memory_rootkit"]
        # a known family's configuration decoded and checked (its C2s, keys)
        if findings.get("malware_configs", 0) > 0:
            score += w["malware_config"]
        # signatures written by others: once per run, however many rules fire (one behaviour often trips several)
        if sigma_scored(findings):
            score += w["sigma_match"]
        if suricata_scored(findings):
            score += w["suricata_alert"]

        return min(100, score)

    def get_verdict(self, score):
        if score < self.weights["suspicious_threshold"]:
            return "clean"
        if score < self.weights["malicious_threshold"]:
            return "suspicious"
        return "malicious"
