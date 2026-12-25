import os
import shutil

import pytest

from yemu.core.threat_scorer import ThreatScorer
from yemu.core.yara_engine import YaraEngine


def test_threat_scorer():
    scorer = ThreatScorer()

    # Test case 1: Low threat
    score1 = scorer.compute({"yara_count": 0, "network_alerts": 0})
    assert score1 == 0
    assert scorer.get_verdict(score1) == "clean"

    # Test case 2: High threat
    score2 = scorer.compute({"yara_count": 5, "network_alerts": 1, "persistence_detected": True})
    # 80 (fully confident yara) + 10 (many rules) + 15 (network) + 20 (persistence) = 125, capped at 100
    assert score2 == 100
    assert scorer.get_verdict(score2) == "malicious"

    print("ThreatScorer tests passed!")


def test_yara_engine():
    # Create a temporary rules directory
    os.makedirs("test_rules", exist_ok=True)
    with open("test_rules/test.yar", "w") as f:
        f.write('rule test_rule { strings: $a = "encrypt" condition: $a }')

    # Create a temp file to scan
    with open("test_sample.txt", "w") as f:
        f.write("This is a test sample with encrypt and decrypt keywords.")

    engine = YaraEngine(rules_dir="test_rules")
    matches = engine.scan_file("test_sample.txt")

    print(f"Matches: {matches}")
    assert any(m["rule"] == "test_rule" for m in matches)

    os.remove("test_sample.txt")
    shutil.rmtree("test_rules")
    print("YaraEngine tests passed!")


def test_pcap_iocs(tmp_path):
    scapy_all = pytest.importorskip("scapy.all")
    from yemu.core.isolate import run_inline

    pcap = tmp_path / "c.pcap"
    ip = scapy_all.IP(src="10.0.2.15", dst="203.0.113.7")
    scapy_all.wrpcap(
        str(pcap),
        [
            ip / scapy_all.TCP(dport=443) / scapy_all.Raw(b"x" * 100),
            ip / scapy_all.UDP(dport=53) / scapy_all.DNS(rd=1, qd=scapy_all.DNSQR(qname="evil.example")),
        ],
    )
    assert sorted(map(tuple, run_inline("pcap", {"path": str(pcap)}))) == [
        ("domain", "evil.example"),
        ("ip", "203.0.113.7"),
    ]


import sys
from unittest.mock import MagicMock

# Mock libvirt and gi if not present for integration tests
if 'libvirt' not in sys.modules:
    sys.modules['libvirt'] = MagicMock()
if 'gi' not in sys.modules:
    sys.modules['gi'] = MagicMock()
    sys.modules['gi.repository'] = MagicMock()


@pytest.mark.asyncio
async def test_analysis_pipeline_resilience():
    from yemu.core.orchestrator import Orchestrator
    from yemu.storage.db import Database

    class FailingVMManager:
        def __init__(self, ui_callback=None):
            self.ui_callback = ui_callback

        async def verify_environment(self, *args, **kwargs):
            return True, "OK"

        async def revert_to_snapshot(self, *args, **kwargs):
            raise RuntimeError("Snapshot error")

        async def start_vm(self, *args, **kwargs):
            raise RuntimeError("Start error")

        async def inject_file(self, *args, **kwargs):
            raise RuntimeError("Inject error")

        async def run_command(self, *args, **kwargs):
            raise RuntimeError("Command error")

        async def stop_vm(self, *args, **kwargs):
            raise RuntimeError("Stop error")

        async def wait_for_guest_agent(self, *args, **kwargs):
            raise RuntimeError("Agent error")

        def list_vms(self):
            return ["test-vm"]

        def list_snapshots(self, vm):
            return ["test-snap"]

    # Setup temp DB
    db_path = "test_resilience.db"
    if os.path.exists(db_path):
        os.remove(db_path)
    db = Database(db_path)
    await db.connect()

    # Create dummy sample
    sample_path = "test_sample.bin"
    with open(sample_path, "wb") as f:
        f.write(b"dummy")

    vm_manager = FailingVMManager()
    orchestrator = Orchestrator(db, vm_manager=vm_manager)

    # This should NOT raise UnboundLocalError
    try:
        analysis_id = await orchestrator.run_analysis(sample_path, guest_os="test-vm", snapshot_name="test-snap")
        assert analysis_id is not None

        # Check if we can still get details even if it "failed"
        details = await db.get_analysis_details(analysis_id)
        assert details is not None
        assert details['filename'] == "test_sample.bin"
    finally:
        await db.close()
        if os.path.exists(db_path):
            os.remove(db_path)
        if os.path.exists(sample_path):
            os.remove(sample_path)


import pytest

if __name__ == "__main__":
    test_threat_scorer()
    test_yara_engine()


def test_yara_points_follow_rule_confidence():
    from yemu.core.threat_scorer import rule_scores

    weak = {"rule": "Generic_Dropper", "meta": {"score": 25}}
    strong = {"rule": "MAL_Mirai", "meta": {"score": "90"}}
    unrated = {"rule": "X", "meta": {}}
    assert rule_scores([weak, {**weak, "source": "memory"}]) == {"Generic_Dropper": 25}  # static + memory once
    assert rule_scores([unrated, {"rule": "Y", "meta": {"score": "high"}}]) == {"X": 75, "Y": 75}
    scorer = ThreatScorer()
    assert scorer.get_verdict(scorer.compute({"yara_scores": [25]})) == "clean"  # one loose heuristic
    assert scorer.compute({"yara_scores": list(rule_scores([weak, strong]).values())}) == 65  # 80 * 0.9 ** 2
    assert scorer.compute({"yara_scores": [25, 25, 25, 25, 25]}) == 5  # weak rules earn no many-match bonus


def test_failed_exec_is_not_scored():
    from yemu.core import heuristics

    ev = {"type": "process", "action": "execute", "path": "/usr/local/bin/curl", "cmdline": "curl x", "ppid": "1"}
    assert heuristics.analyse([{**ev, "result": "ENOENT"}])["syscall_alerts"] == 0
    assert heuristics.analyse([ev])["syscall_alerts"] == 1


def test_pdf_export_survives_huge_events(tmp_path):
    import json

    from yemu.core.report_generator import PDFGenerator

    # a YARA match with all its strings, and a guest event with a very long description, each used to make
    # one table row taller than a page, which stopped the whole export
    match = {"rule": "Big", "strings": [{"identifier": f"$s{i}", "data": "A" * 500} for i in range(400)]}
    events = [
        {"timestamp": 0.0, "event_type": "yara", "details": json.dumps(match)},
        {"timestamp": 1.0, "event_type": "registry", "details": json.dumps({"value": "B" * 200_000})},
    ]
    out = tmp_path / "r.pdf"
    PDFGenerator(str(out)).generate({"filename": "x", "yara_matches": json.dumps([match])}, events)
    assert out.read_bytes()[:4] == b"%PDF"
