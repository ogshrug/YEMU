UNRATED_RULE_SCORE = 75  # rules without a `score` meta (YARA Forge rates its rules 0-100)
STRONG_RULE_SCORE = 50  # only rules at least this sure count toward the many-matches bonus


def rule_scores(matches):
    """{rule name: confidence 0-100} for YARA matches; a rule hit statically and in memory counts once."""
    best: dict[str, int] = {}
    for m in matches:
        try:
            value = max(0, min(100, int((m.get("meta") or {}).get("score", UNRATED_RULE_SCORE))))
        except (TypeError, ValueError):
            value = UNRATED_RULE_SCORE
        best[m["rule"]] = max(best.get(m["rule"], 0), value)
    return best


class ThreatScorer:
    """
    Computes a 0-100 threat score based on findings.
    Weights and verdict thresholds come from the [scoring] config section.
    """

    DEFAULT_WEIGHTS = {
        "yara_match": 40,
        "yara_many_bonus": 10,
        "yara_many_threshold": 3,
        "suspicious_syscall_each": 5,
        "suspicious_syscall": 20,
        "network_c2": 30,
        "file_persistence": 10,
        "threat_intel_network": 40,
        "threat_intel_sample": 70,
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
            # the surest rule sets the YARA points, so one weak heuristic can't flag a file on its own
            score += round(w["yara_match"] * max(yara) / 100)
            if sum(v >= STRONG_RULE_SCORE for v in yara) > w["yara_many_threshold"]:
                score += w["yara_many_bonus"]

        if findings.get("network_alerts", 0) > 0:
            score += w["network_c2"]

        if findings.get("persistence_detected"):
            score += w["file_persistence"]

        if findings.get("syscall_alerts", 0) > 0:
            score += min(w["suspicious_syscall"], findings["syscall_alerts"] * w["suspicious_syscall_each"])

        # abuse.ch lists: the sample contacted a known-bad indicator, or is itself known malware
        if findings.get("intel_network", 0) > 0:
            score += w["threat_intel_network"]
        if findings.get("intel_sample"):
            score += w["threat_intel_sample"]

        return min(100, score)

    def get_verdict(self, score):
        if score < self.weights["suspicious_threshold"]:
            return "clean"
        if score < self.weights["malicious_threshold"]:
            return "suspicious"
        return "malicious"
