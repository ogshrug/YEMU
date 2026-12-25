import asyncio
import json
import shutil
import struct

import pytest

from yemu import config as yemu_config
from yemu.core import isolate, suricata

# a rule of our own: ET Open's rules change daily, so the test can't count on one of theirs
TEST_RULES = """\
alert http any any -> any any (msg:"YEMU test: stage-two download"; flow:established,to_server; \
http.uri; content:"/yemu-test-stage2"; sid:9900001; rev:1; classtype:trojan-activity;)
"""
HOSTILE = "<script>alert(1)</script>‮"


def eve(*alerts, extra=()):
    rows = [{"event_type": "flow"}, *extra]
    for sid, src, dst, sig in alerts:
        rows.append({
            "event_type": "alert", "timestamp": "2026-12-13T00:00:00.000+0000", "src_ip": src, "src_port": 40000,
            "dest_ip": dst, "dest_port": 80, "proto": "TCP", "app_proto": "http",
            "alert": {"signature_id": sid, "rev": 1, "signature": sig, "category": "A Network Trojan was detected",
                      "severity": 1},
            "http": {"hostname": "x.example", "url": "/a"},
        })  # fmt: skip
    return [json.dumps(r) for r in rows] + ["not json", "[1, 2]"]


def test_eve_alerts_are_read_once_each_and_kept_as_plain_strings():
    lines = eve((1, "10.0.2.15", "203.0.113.1", "ET MALWARE x"), (1, "10.0.2.15", "203.0.113.1", "ET MALWARE x"),
                (2, "10.0.2.15", "203.0.113.1", HOSTILE * 100))  # fmt: skip
    alerts = suricata.parse_eve(lines)
    assert [a["sid"] for a in alerts] == [1, 2]
    assert alerts[0]["src"] == "10.0.2.15:40000" and alerts[0]["dst"] == "203.0.113.1:80"
    assert alerts[0]["hostname"] == "x.example" and alerts[0]["severity"] == 1
    assert len(alerts[1]["signature"]) == 300 and alerts[1]["signature"].startswith("<script>")
    assert len(suricata.parse_eve(eve(*[(i, "a", "b", "s") for i in range(50)]), limit=10)) == 10


def test_the_worker_reads_eve_after_it_locks_down(tmp_path):
    path = tmp_path / "eve.json"
    path.write_text("\n".join(eve((7, "10.0.2.15", "203.0.113.1", "sig"))), encoding="utf-8")
    result, lockdown = isolate.run("suricata_eve", {"path": str(path)}, timeout=60)
    assert [a["sid"] for a in result] == [7]


def _read_pcap(path):
    data = path.read_bytes()
    assert struct.unpack("<I", data[:4])[0] == 0xA1B2C3D4 and struct.unpack("<I", data[20:24])[0] == 1
    packets, at = [], 24
    while at < len(data):
        _, _, size, _ = struct.unpack("<IIII", data[at : at + 16])
        packets.append(data[at + 16 : at + 16 + size])
        at += 16 + size
    return packets


def test_decrypted_https_becomes_a_plain_http_capture(tmp_path):
    rows = [
        {"kind": "http", "tls": True, "method": "POST", "host": "c2.example", "path": "/gate.php",
         "user_agent": "x", "body": "id=1", "dst_ip": "203.0.113.1"},
        {"kind": "http", "tls": True, "method": "GET", "host": "y.example", "path": "/"},
    ]  # fmt: skip
    path = tmp_path / "d.pcap"
    assert suricata.synthetic_pcap(rows, path) == 2
    packets = _read_pcap(path)
    assert len(packets) == 20  # a whole TCP session for each: handshake, request, answer, close
    payloads = [p[54:] for p in packets if len(p) > 54]
    assert payloads[0].startswith(b"POST /gate.php HTTP/1.1\r\nHost: c2.example\r\n")
    assert payloads[0].endswith(b"Content-Length: 4\r\n\r\nid=1")
    assert packets[0][47] == 0x02 and packets[1][47] == 0x12  # SYN, SYN-ACK


def _cfg(tmp_path, **kw):
    cfg = dict(yemu_config.DEFAULTS["suricata"])
    rules = tmp_path / "rules"
    rules.mkdir(exist_ok=True)
    (rules / "suricata.rules").write_text(TEST_RULES, encoding="utf-8")
    return {**cfg, "rules": str(rules), **kw}


def _parse(task, args):
    async def parse(task, args):
        return await asyncio.to_thread(isolate.run_inline, task, args)

    return parse(task, args)


@pytest.mark.asyncio
async def test_a_scan_degrades_with_a_message(tmp_path, monkeypatch):
    notes = []
    notify = lambda m, s="INFO": notes.append((m, s))  # noqa: E731
    monkeypatch.setattr(suricata, "binary", lambda cfg: None)
    assert await suricata.scan(_cfg(tmp_path), None, [], _parse, notify) is None
    assert notes[-1][0].startswith("Suricata isn't installed")
    monkeypatch.setattr(suricata, "binary", lambda cfg: "suricata")
    assert await suricata.scan(_cfg(tmp_path, rules=str(tmp_path / "none")), None, [], _parse, notify) is None
    assert notes[-1] == ("Suricata has no rules yet: run `yemu update suricata` (fetches ET Open).", "WARN")
    assert await suricata.scan(_cfg(tmp_path, enabled=False), None, [], _parse, notify) is None


@pytest.mark.asyncio
async def test_a_scan_checks_the_capture_and_the_decrypted_https_apart(tmp_path, monkeypatch):
    ran = []

    def fake_run(binary, capture, rules, folder, timeout, memory_mb, confine=True):
        ran.append(capture.name)
        sid = 1 if capture.name == "run.pcap" else 2
        (folder / "eve.json").write_text("\n".join(eve((sid, "10.0.2.15", "203.0.113.1", f"sig {sid}"))), "utf-8")
        return folder / "eve.json"

    monkeypatch.setattr(suricata, "binary", lambda cfg: "suricata")
    monkeypatch.setattr(suricata, "run_once", fake_run)
    pcap = tmp_path / "run.pcap"
    pcap.write_bytes(b"\0" * 100)
    rows = [{"kind": "http", "tls": True, "host": "a", "path": "/"}, {"kind": "http", "host": "b", "path": "/"}]
    notes = []
    found = await suricata.scan(_cfg(tmp_path), pcap, rows, _parse, lambda m, s="INFO": notes.append(m))
    assert ran == ["run.pcap", "decrypted-https.pcap"]
    assert [a["sid"] for a in found["alerts"]] == [1] and [a["sid"] for a in found["decrypted_alerts"]] == [2]
    assert found["rules"]["rules"] == 1 and found["rules"]["source"] == "local"
    assert notes[-1] == "Suricata: 2 alert(s)"


@pytest.mark.asyncio
async def test_a_mock_run_reports_the_alerts(tmp_path, monkeypatch):
    from yemu.core.export import to_html
    from yemu.core.orchestrator import Orchestrator
    from yemu.core.report_model import build_report
    from yemu.core.vm_manager import MockVMManager
    from yemu.storage.db import Database

    async def fake_scan(cfg, pcap, decrypted, parse, notify, confine=True):
        alert = suricata.parse_eve(eve((9900001, "10.0.2.15", "203.0.113.1", f"YEMU test {HOSTILE}")))
        return {"alerts": alert, "decrypted_alerts": [], "rules": {"rules": 1, "source": "local"}, "errors": []}

    monkeypatch.setattr(suricata, "scan", fake_scan)
    sample = tmp_path / "s.sh"
    sample.write_text("echo hi\n", encoding="utf-8")
    db = Database(str(tmp_path / "t.db"))
    await db.connect()
    try:
        aid = await Orchestrator(db, vm_manager=MockVMManager()).run_analysis(str(sample), execution_wait=1)
        details, events = await db.get_analysis_details(aid), await db.get_analysis_events(aid)
        report = build_report(details, events)
    finally:
        await db.close()
    assert report["suricata"]["alerts"][0]["sid"] == 9900001
    html = to_html(report)
    assert "Network signatures (Suricata)" in html and "&lt;script&gt;" in html and "<script>alert" not in html
    from yemu.core.report_generator import PDFGenerator

    pdf = tmp_path / "r.pdf"
    PDFGenerator(str(pdf)).generate(details, events)
    assert pdf.stat().st_size > 1000


needs_suricata = pytest.mark.skipif(not shutil.which("suricata"), reason="Suricata isn't installed")


@needs_suricata
@pytest.mark.parametrize("uri,alerts", [("/yemu-test-stage2", [9900001]), ("/index.html", [])])
def test_real_suricata_raises_the_known_alert_and_nothing_on_a_benign_capture(tmp_path, uri, alerts):
    cfg = _cfg(tmp_path)
    pcap = tmp_path / "c.pcap"
    suricata.synthetic_pcap([{"method": "GET", "host": "update.example", "path": uri}], pcap)
    work = tmp_path / "work"
    work.mkdir()
    eve_path = suricata.run_once(suricata.binary(cfg), pcap, cfg["rules"], work, 120, 3072, confine=True)
    with open(eve_path, encoding="utf-8") as f:
        assert [a["sid"] for a in suricata.parse_eve(f)] == alerts


def test_the_rule_updater_starts_on_every_platform(monkeypatch):
    """suricata-update has no .exe on Windows, and its package can't be run with -m."""
    import sys

    monkeypatch.setattr(suricata.programs, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(sys, "platform", "linux")
    assert suricata._update_command() == ["/usr/bin/suricata-update"]
    monkeypatch.setattr(sys, "platform", "win32")
    assert suricata._update_command() == [sys.executable, "-c", suricata.UPDATE]
    monkeypatch.setattr(sys, "frozen", True, raising=False)  # the bundle's own executable isn't a Python
    assert suricata._update_command()[0] == "/usr/bin/python"
    monkeypatch.setattr(suricata.programs, "which", lambda _name: None)
    with pytest.raises(suricata.SuricataError, match="needs Python"):
        suricata._update_command()
