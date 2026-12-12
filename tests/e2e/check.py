"""Check a real detonation of tests/e2e/dropper.sh: `yemu analyze ... --json | python tests/e2e/check.py`."""

import json
import sys

d = json.load(sys.stdin)
findings = json.loads(d["scoring"])["findings"]
rules = [m["rule"] for m in json.loads(d["yara_matches"] or "[]")]
checks = {
    "completed": d["status"] == "completed",
    "malicious": d["verdict"] == "malicious",
    "download then autostart chain": findings.get("behaviour_chains", 0) >= 1,
    "YARA Generic_Dropper": "Generic_Dropper" in rules,
    "autostart persistence": findings["persistence_detected"] is True,
    "connection to the fake internet": findings["network_alerts"] >= 1,
    "suspicious syscalls from strace": findings["syscall_alerts"] >= 1,
}
print(f"verdict {d['verdict']} ({d['threat_score']}), YARA {rules}")
timings = json.loads(d["scoring"]).get("timings", {})
print(f"submitted -> VM ready {timings.get('vm_ready')} s, -> sample started {timings.get('sample_started')} s")
for reason in findings["reasons"]:
    print(f"  {reason['kind']}: {reason['text']}")
for name, ok in checks.items():
    print(("PASS  " if ok else "FAIL  ") + name)
sys.exit(0 if all(checks.values()) else 1)
