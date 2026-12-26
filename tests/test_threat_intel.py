import hashlib
import io
import json
import zipfile

import pytest

from yemu import config as yemu_config
from yemu.core import threat_intel
from yemu.core.threat_scorer import ThreatScorer

KEY = "secret-key-123"
FEODO = json.dumps(
    [
        {"ip_address": "50.16.16.211", "port": 443, "malware": "QakBot", "last_online": "2026-11-30"},
        {"ip_address": "not an ip", "malware": "x"},
    ]
).encode()
THREATFOX_CSV = (
    "################################################################\n"
    "# ThreatFox IOCs: full data dump (CSV)                         #\n"
    "################################################################\n"
    '# "first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","fk_malware","malware_alias",'
    '"malware_printable","last_seen_utc","confidence_level","reference","tags","anonymous","reporter"\n'
    '"2026-11-01 10:00:00", "1", "198.51.100.9:8443", "ip:port", "botnet_cc", "win.cobalt_strike", "", '
    '"Cobalt Strike", "2026-12-01 10:00:00", "100", "", "", "0", "someone"\n'
    '"2026-11-02 10:00:00", "2", "Evil-C2.Example.", "domain", "botnet_cc", "win.asyncrat", "", '
    '"AsyncRAT", "", "75", "", "", "0", "someone"\n'
    '"2026-11-03 10:00:00", "3", "http://drop.example/stage2.bin", "url", "payload_delivery", "elf.mirai", "", '
    '"Mirai", "", "75", "", "", "0", "someone"\n'
    '"2026-11-04 10:00:00", "4", "{sha}", "sha256_hash", "payload", "elf.xorddos", "", '
    '"XorDDoS", "", "100", "", "", "0", "someone"\n'
)
URLHAUS_CSV = (
    "# URLhaus recent URLs\n"
    "# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n"
    '"1","2026-12-01 08:00:00","https://GitHub.com/someone/evil/raw/main/x.exe","online","2026-12-09",'
    '"malware_download","AgentTesla,exe","https://urlhaus.abuse.ch/url/1/","anon"\n'
)
SAMPLE_SHA = hashlib.sha256(b"#!/bin/sh\necho known-bad\n").hexdigest()


def _zip(name, text):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(name, text)
    return buf.getvalue()


class _Response:
    def __init__(self, body, status=200):
        self.body, self.status_code = body, status

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def raise_for_status(self):
        if self.status_code >= 400:
            raise threat_intel.requests.HTTPError(f"{self.status_code}")

    def iter_content(self, size):
        for i in range(0, len(self.body), size):
            yield self.body[i : i + size]


@pytest.fixture
def feeds(monkeypatch):
    requested = []
    bodies = {
        "feodotracker": FEODO,
        "threatfox": _zip("full.csv", THREATFOX_CSV.replace("{sha}", SAMPLE_SHA)),
        "urlhaus": URLHAUS_CSV.encode(),
    }

    def get(url, **kw):
        requested.append(url)
        return _Response(next(body for name, body in bodies.items() if name in url))

    monkeypatch.setattr(threat_intel.requests, "get", get)
    return requested


def _icfg(**over):
    return {**yemu_config.load()["intel"], "auth_key": KEY, **over}


def test_update_downloads_parses_and_indexes_every_feed(feeds):
    result = threat_intel.update(_icfg())
    assert dict(result["updated"]) == {"Feodo Tracker": 1, "ThreatFox": 4, "URLhaus": 1}
    assert not result["failed"]
    assert any(KEY in url for url in feeds)  # the key goes in the URL, as abuse.ch's exports want
    index = threat_intel.IntelIndex(_icfg())
    assert index.lookup("50.16.16.211")[0]["malware"] == "QakBot"
    assert index.lookup("198.51.100.9")[0]["malware"] == "Cobalt Strike"  # ip:port listed, matched by IP
    assert index.lookup("evil-c2.example")[0]["threat"] == "botnet cc"
    assert index.lookup(SAMPLE_SHA.upper())[0]["malware"] == "XorDDoS"
    assert index.lookup("https://github.com/someone/evil/raw/main/x.exe")[0]["source"] == "URLhaus"
    assert index.lookup("github.com") == []  # URLhaus URLs never list their (often shared) host
    status = {f["id"]: f for f in threat_intel.feed_status(_icfg())}
    assert status["threatfox"]["count"] == 4 and status["threatfox"]["updated"]


def test_keyed_feeds_wait_for_a_key(feeds, monkeypatch):
    monkeypatch.delenv("YEMU_ABUSECH_KEY", raising=False)
    result = threat_intel.update(_icfg(auth_key=""))
    assert [name for name, _ in result["updated"]] == ["Feodo Tracker"]
    assert {name for name, _ in result["failed"]} == {"ThreatFox", "URLhaus"}
    assert all("feodotracker" in url for url in feeds)
    assert threat_intel.update_due(_icfg(auth_key="")) is False  # the keyless feed is fresh; the rest can't update
    monkeypatch.setenv("YEMU_ABUSECH_KEY", "from-env")
    assert threat_intel.auth_key(_icfg(auth_key="")) == "from-env"


def test_failures_never_reveal_the_key(monkeypatch):
    def refuse(url, **kw):
        return _Response(b"", status=401)

    monkeypatch.setattr(threat_intel.requests, "get", refuse)
    result = threat_intel.update(_icfg(feeds=["threatfox"]))
    assert result["failed"] == [("ThreatFox", "abuse.ch refused the Auth-Key")]

    def broken(url, **kw):
        raise threat_intel.requests.ConnectionError(f"could not reach {url}")

    monkeypatch.setattr(threat_intel.requests, "get", broken)
    result = threat_intel.update(_icfg(feeds=["threatfox"]))
    assert KEY not in json.dumps(result) and "ConnectionError" in result["failed"][0][1]


def test_oversized_and_empty_downloads_are_refused(monkeypatch):
    monkeypatch.setattr(threat_intel.requests, "get", lambda url, **kw: _Response(b"[" + b" " * (2 << 20) + b"]"))
    assert "larger than 1 MB" in threat_intel.update(_icfg(feeds=["feodo"], max_download_mb=1))["failed"][0][1]
    monkeypatch.setattr(threat_intel.requests, "get", lambda url, **kw: _Response(b"[]"))
    assert threat_intel.update(_icfg(feeds=["feodo"]))["failed"] == [("Feodo Tracker", "the feed was empty")]


def test_a_run_matches_what_the_sample_contacted(feeds):
    threat_intel.update(_icfg())
    index = threat_intel.IntelIndex(_icfg())
    events = [
        {"type": "network", "action": "connect", "dst_ip": "50.16.16.211", "dst_port": 443},
        {"type": "network", "action": "connect", "dst_ip": "203.0.113.1", "dst_port": 80},  # the fake internet
    ]
    fakenet = [
        {"kind": "dns", "query": "EVIL-C2.example", "answer": "203.0.113.1"},
        {"kind": "http", "dst_ip": "203.0.113.1", "dst_port": 80, "host": "drop.example", "path": "/stage2.bin"},
        {"kind": "tls", "dst_ip": "198.51.100.9", "dst_port": 8443, "sni": ""},
        {"kind": "http", "host": "github.com", "path": "/"},  # a listed host, but not a listed URL
    ]
    matches = index.match_run(events, fakenet, sha256=SAMPLE_SHA, ignore_ips={"203.0.113.1"})
    found = {(m["kind"], m["indicator"]) for m in matches}
    assert found == {
        ("ip", "50.16.16.211"),
        ("domain", "evil-c2.example"),
        ("url", "http://drop.example/stage2.bin"),
        ("ip", "198.51.100.9"),
        ("sha256", SAMPLE_SHA),
    }
    text = {m["kind"]: threat_intel.describe(m) for m in matches}
    assert text["sha256"].startswith("The sample is known malware: XorDDoS")
    assert "looked up evil-c2.example, a known AsyncRAT indicator" in text["domain"]
    signed = next(m for m in matches if m["kind"] == "sha256")
    assert threat_intel.describe(signed, "Simon Tatham").startswith("ThreatFox lists the sample as XorDDoS")


def test_scoring_and_config():
    scorer = ThreatScorer(yemu_config.load()["scoring"])
    assert scorer.get_verdict(scorer.compute({"intel_sample": True})) == "malicious"
    assert scorer.get_verdict(scorer.compute({"intel_network": 1})) == "suspicious"
    # a real, validly signed tool that a campaign shipped (ClickFix and PuTTY) is reported, not called malware
    assert scorer.get_verdict(scorer.compute({"intel_signed": True})) == "clean"
    cfg = yemu_config.load()
    assert cfg["intel"]["feeds"] == ["feodo", "threatfox", "urlhaus"] and cfg["intel"]["enabled"]
    path = yemu_config.save({**cfg, "intel": {**cfg["intel"], "feeds": ["feodo", "nope"]}})
    with pytest.raises(yemu_config.ConfigError, match="unknown feeds"):
        yemu_config.load(path)


@pytest.mark.asyncio
async def test_a_listed_sample_is_malicious_end_to_end(tmp_path, feeds):
    from yemu.core.orchestrator import Orchestrator
    from yemu.core.vm_manager import MockVMManager
    from yemu.storage.db import Database

    threat_intel.update(_icfg())
    cfg = yemu_config.load()
    cfg["analysis"].update(execution_wait=0)
    cfg["intel"]["auth_key"] = KEY
    sample = tmp_path / "known.sh"
    sample.write_bytes(b"#!/bin/sh\necho known-bad\n")
    db = Database(str(tmp_path / "t.db"))
    await db.connect()
    try:
        aid = await Orchestrator(db, vm_manager=MockVMManager(), config=cfg).run_analysis(
            str(sample), guest_os="mock-ubuntu"
        )
        details = await db.get_analysis_details(aid)
    finally:
        await db.close()
    assert details["verdict"] == "malicious"
    reasons = json.loads(details["scoring"])["findings"]["reasons"]
    assert any(r["kind"] == "intel" and "XorDDoS" in r["text"] for r in reasons)


def test_status_reads_only_the_small_metadata(feeds, monkeypatch):
    from pathlib import Path

    threat_intel.update(_icfg())
    read = []
    real = Path.read_text

    def spy(self, *a, **kw):
        read.append(self.name)
        return real(self, *a, **kw)

    monkeypatch.setattr(Path, "read_text", spy)
    status = threat_intel.feed_status(_icfg())
    assert [f["count"] for f in status] == [1, 4, 1]
    assert sorted(read) == ["feodo.meta.json", "threatfox.meta.json", "urlhaus.meta.json"]
    read.clear()
    # a lookup reads each list once, whatever the number of values
    found = threat_intel.IntelIndex(_icfg()).lookup_many(["50.16.16.211", "evil-c2.example", "nothing.example"])
    assert [len(v) for v in found.values()] == [1, 1, 0]
    assert sorted(n for n in read if not n.endswith(".meta.json")) == ["feodo.json", "threatfox.json", "urlhaus.json"]


def test_signer_name():
    from yemu.core.windows_guest import signer_name

    assert signer_name("CN=Simon Tatham, O=Simon Tatham, S=Cambridgeshire, C=GB\r\n") == "Simon Tatham"
    assert signer_name('CN="Contoso, Ltd", O=Contoso') == "Contoso, Ltd"
    assert signer_name("O=Org, CN=Last") == "Last"
    assert signer_name("") == ""


def test_a_signature_excuses_a_dropped_file_only_when_it_has_the_same_one():
    itself = {"kind": "sha256", "seen_as": "is the sample itself"}
    dropped = {"kind": "sha256", "seen_as": "dropped /tmp/.x"}
    host = {"kind": "domain", "seen_as": "looked up evil.example"}
    hf = threat_intel.hash_findings
    assert hf([itself]) == {"intel_sample": True, "intel_signed": False}
    assert hf([itself], "Simon Tatham") == {"intel_sample": False, "intel_signed": True}
    assert hf([dropped], "Simon Tatham") == {"intel_sample": True, "intel_signed": False}
    mine, other = {**dropped, "indicator": "ab"}, {**dropped, "indicator": "cd"}
    assert hf([mine], "voidtools", {"ab"}) == {"intel_sample": False, "intel_signed": False}
    assert hf([mine, other], "voidtools", {"ab"}) == {"intel_sample": True, "intel_signed": False}
    match = {**mine, "malware": "ClearFake", "threat": "", "source": "ThreatFox"}
    assert "a file it installed as ClearFake, but it is validly signed" in threat_intel.describe(match, "v", {"ab"})
    assert "known malware: ClearFake" in threat_intel.describe(match, "v")
    assert hf([itself, dropped], "Simon Tatham") == {"intel_sample": True, "intel_signed": False}
    assert hf([host], "Simon Tatham") == {"intel_sample": False, "intel_signed": False}


def test_indicators_written_in_the_sample_are_looked_up(feeds):
    threat_intel.update(_icfg())
    index = threat_intel.IntelIndex(_icfg())
    found = index.match_run(
        [{"type": "network", "action": "connect", "dst_ip": "50.16.16.211", "dst_port": 443}],
        embedded={"urls": ["http://evil-c2.example/gate.php", "not a url"], "ips": ["50.16.16.211"]},
    )
    seen = {(m["kind"], m["indicator"]): m["seen_as"] for m in found}
    assert seen[("domain", "evil-c2.example")] == "contains the domain evil-c2.example"
    assert seen[("ip", "50.16.16.211")] == "connected to 50.16.16.211:443"  # what it did wins over what it holds


def test_a_fetched_urls_redirect_chain_is_matched(feeds):
    threat_intel.update(_icfg())
    index = threat_intel.IntelIndex(_icfg())
    chain = [
        {"url": "http://evil-c2.example/start", "ip": "203.0.113.5"},
        {"url": "http://hop.example/r", "ip": "50.16.16.211"},
        {"url": "https://github.com/someone/evil/raw/main/x.exe", "ip": "140.82.112.3"},
    ]
    seen = {m["indicator"]: m["seen_as"] for m in index.match_run([], fetched=chain)}
    assert seen["evil-c2.example"] == "served a step of the URL's redirect chain (evil-c2.example)"
    assert seen["50.16.16.211"] == "served a step of the URL's redirect chain (50.16.16.211)"
    assert seen["https://github.com/someone/evil/raw/main/x.exe"].startswith("delivered the sample")
