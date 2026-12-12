import ast
import inspect
from pathlib import Path

from yemu.core import attack, calibration, export, heuristics, memory_forensics

CORPUS = Path(__file__).parent / "corpus"


def test_every_behaviour_and_chain_finding_carries_attack_ids_or_none():
    cases = calibration.load_corpus(CORPUS)
    assert len(cases) > 20
    seen = 0
    for case in cases:
        for reason in heuristics.analyse(case["events"], kind=case.get("kind", ""))["reasons"]:
            seen += 1
            assert isinstance(reason.get("attack"), list), (case["name"], reason)  # [] is the explicit "none"
            assert set(reason["attack"]) <= set(attack.TECHNIQUES), (case["name"], reason)
    assert seen > 100


def test_every_finding_in_the_code_is_mapped():
    source = inspect.getsource(heuristics)
    calls = [
        n
        for n in ast.walk(ast.parse(source))
        if isinstance(n, ast.Call) and getattr(n.func, "id", "") in ("add", "chain")
    ]
    for call in calls:
        if call.func.id == "add":
            assert len(call.args) == 3, ast.unparse(call)  # kind, text, techniques
        else:
            assert call.args[0].value in attack.CHAINS, ast.unparse(call)
    assert len(calls) > 40
    # every tool, autostart file, key and secret the heuristics know about has an entry
    assert heuristics.SUSPICIOUS_EXEC | heuristics.LOLBINS | {"shell"} <= set(attack.TOOLS)
    for needle in heuristics.PERSISTENCE + heuristics.WIN_PERSISTENCE_KEYS + heuristics.WIN_PERSISTENCE_PATHS:
        assert attack.for_path(needle, attack.PERSISTENCE), needle
    for needle in heuristics.SENSITIVE_READ + heuristics.WIN_SENSITIVE:
        assert attack.for_path(needle, attack.SENSITIVE), needle
    tables = [*attack.CHAINS.values(), *attack.TOOLS.values(), *attack.AUTOSTART_TOOLS.values()]
    tables += [ids for _, ids in attack.PERSISTENCE + attack.SENSITIVE]
    tables += [attack.NETWORK, attack.DELETE, attack.DEFENSE_REGISTRY]
    assert {t for ids in tables for t in ids} <= set(attack.TECHNIQUES)
    assert all(tactic in attack.TACTICS for _, tactic in attack.TECHNIQUES.values())


def test_memory_findings_are_mapped():
    summary = {
        "injected": [{"sample": True, "header": "PE", "process": "x", "pid": 1, "protection": "RWX", "start": "0x1"}],
        "hidden": [{"name": "h", "pid": 2}],
        "hooks": [{"symbol": "s"}],
    }
    _, reasons = memory_forensics.findings(summary)
    assert [r["attack"] for r in reasons] == [["T1055"], ["T1014"], ["T1014"]]


def test_the_matrix_keeps_what_was_seen_apart_from_what_capa_says_is_possible():
    findings = [
        {"kind": "chain", "text": "Downloaded /tmp/x and ran it", "attack": ["T1105", "T1204.002"]},
        {"kind": "intel", "text": "Known bad"},  # not behaviour: no techniques
        {"kind": "suspicious", "text": "Ran nohup", "attack": []},
    ]
    capa = [{"id": "T1105", "name": "Ingress Tool Transfer", "category": "Command and Control",
             "capabilities": ["download URL"]},
            {"id": "T1027", "name": "Obfuscated Files or Information", "category": "Defense Evasion",
             "capabilities": ["encode data using XOR"]}]  # fmt: skip
    rows = {r["id"]: r for r in attack.matrix(findings, capa)}
    assert rows["T1105"]["observed"] == ["Downloaded /tmp/x and ran it"]
    assert rows["T1105"]["possible"] == ["download URL"]
    assert rows["T1027"]["observed"] == [] and rows["T1027"]["name"] == "Obfuscated Files or Information"
    assert rows["T1204.002"]["possible"] == [] and rows["T1204.002"]["tactic"] == "Execution"
    order = [r["tactic"] for r in attack.matrix(findings, capa)]
    assert order == sorted(order, key=attack.TACTICS.index)

    report = {"id": 7, "filename": "x", "verdict": "malicious", "score": 90, "findings": findings, "iocs": [],
              "capa": {"techniques": capa}, "attack": attack.matrix(findings, capa), "yara_matches": []}  # fmt: skip
    stix = export.to_stix(report)
    patterns = {o["external_references"][0]["external_id"]: o for o in stix["objects"] if o["type"] == "attack-pattern"}
    assert patterns["T1105"]["x_yemu_evidence"] == ["observed", "possible"]
    assert patterns["T1204.002"]["x_yemu_evidence"] == ["observed"]
    assert patterns["T1027"]["x_yemu_evidence"] == ["possible"]
    assert "Seen during the run: Downloaded /tmp/x and ran it" in patterns["T1105"]["description"]
    tags = {t["name"] for t in export.to_misp(report)["Event"]["Tag"]}
    assert {'yemu:attack-observed="T1105"', 'yemu:attack-possible="T1105"', 'yemu:attack-possible="T1027"'} <= tags
    assert 'yemu:attack-observed="T1027"' not in tags
    html = export.to_html(report)
    assert "MITRE ATT&amp;CK" in html and "T1204.002 User Execution: Malicious File" in html
