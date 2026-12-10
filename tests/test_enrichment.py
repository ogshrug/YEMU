import pytest

from yemu import config as yemu_config
from yemu.core import enrichment

SHA = "a" * 64


class Response:
    def __init__(self, status, body=None):
        self.status_code = status
        self.body = body

    def json(self):
        if isinstance(self.body, Exception):
            raise self.body
        return self.body


VT_HIT = {
    "data": {
        "attributes": {
            "last_analysis_stats": {"malicious": 51, "suspicious": 2, "undetected": 17, "harmless": 0},
            "popular_threat_classification": {"suggested_threat_label": "trojan.mirai/gafgyt"},
            "names": ["bot.x86", 7, "x" * 500],
            "last_analysis_date": 1796900000,
        }
    }
}
MB_HIT = {
    "query_status": "ok",
    "data": [{"signature": "Mirai", "tags": ["elf", "mirai", None], "first_seen": "2026-11-02 10:00:00"}],
}


@pytest.fixture
def network(monkeypatch):
    """requests.request answers from a table; anything else fails the test (tests never use the network)."""
    calls, answers = [], {}

    def request(method, url, timeout, **kwargs):
        calls.append((method, url, kwargs))
        host = url.split("/")[2]
        if host not in answers:
            raise AssertionError(f"unexpected request to {url}")
        answer = answers[host]
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(enrichment.requests, "request", request)
    return calls, answers


def test_virustotal_hit_and_miss(network):
    calls, answers = network
    answers["www.virustotal.com"] = Response(200, VT_HIT)
    hit = enrichment.virustotal(SHA, "k")
    assert hit["found"] and (hit["malicious"], hit["engines"], hit["label"]) == (51, 70, "trojan.mirai/gafgyt")
    assert hit["names"] == ["bot.x86", "x" * enrichment.MAX_TEXT]  # not a string: dropped; long: cut
    assert hit["seen"] == "2026-12-10"
    assert calls[0][2]["headers"] == {"x-apikey": "k"} and calls[0][1].endswith(SHA)
    answers["www.virustotal.com"] = Response(404)
    assert enrichment.virustotal(SHA, "k") == {
        "source": "VirusTotal", "found": False, "link": enrichment.VT_LINK.format(SHA),
    }  # fmt: skip


@pytest.mark.parametrize(
    ("answer", "problem"),
    [
        (Response(401), "refused the API key"),
        (Response(429), "quota"),
        (Response(500), "HTTP 500"),
        (Response(200, ValueError("not json")), "not the expected JSON"),
        (Response(200, {"data": []}), "not the expected JSON"),
    ],
)
def test_virustotal_problems(network, answer, problem):
    network[1]["www.virustotal.com"] = answer
    with pytest.raises(enrichment.EnrichmentError, match=problem):
        enrichment.virustotal(SHA, "k")


def test_malwarebazaar_hit_miss_and_problems(network):
    calls, answers = network
    answers["mb-api.abuse.ch"] = Response(200, MB_HIT)
    hit = enrichment.malwarebazaar(SHA, "abuse")
    assert (hit["signature"], hit["tags"], hit["seen"]) == ("Mirai", ["elf", "mirai"], "2026-11-02 10:00:00")
    assert calls[0][0] == "POST" and calls[0][2]["data"] == {"query": "get_info", "hash": SHA}
    assert calls[0][2]["headers"] == {"Auth-Key": "abuse"}
    answers["mb-api.abuse.ch"] = Response(200, {"query_status": "hash_not_found"})
    assert not enrichment.malwarebazaar(SHA, "abuse")["found"]
    answers["mb-api.abuse.ch"] = Response(200, {"query_status": "illegal_hash"})
    with pytest.raises(enrichment.EnrichmentError, match="illegal_hash"):
        enrichment.malwarebazaar(SHA, "abuse")
    answers["mb-api.abuse.ch"] = Response(401)
    with pytest.raises(enrichment.EnrichmentError, match="refused the Auth-Key"):
        enrichment.malwarebazaar(SHA, "abuse")


def test_lookup_only_asks_what_is_enabled_and_never_raises(network, monkeypatch):
    calls, answers = network
    monkeypatch.delenv("YEMU_VIRUSTOTAL_KEY", raising=False)
    off = yemu_config.DEFAULTS["enrichment"]
    assert enrichment.lookup(SHA, off, "abuse") == ([], [])  # the default: nothing leaves the machine
    assert calls == []
    both = {**off, "malwarebazaar": True, "virustotal": True}
    assert enrichment.lookup("not a hash", both, "abuse") == ([], [])
    assert calls == []
    results, problems = enrichment.lookup(SHA.upper(), both, "")  # no keys
    assert results == [] and len(problems) == 2 and calls == []
    import requests

    answers["mb-api.abuse.ch"] = requests.ConnectionError("down")
    answers["www.virustotal.com"] = Response(200, VT_HIT)
    monkeypatch.setenv("YEMU_VIRUSTOTAL_KEY", "from-env")
    results, problems = enrichment.lookup(SHA, both, "abuse")
    assert [r["source"] for r in results] == ["VirusTotal"]
    assert problems == ["could not reach mb-api.abuse.ch: ConnectionError"]
    assert calls[-1][2]["headers"] == {"x-apikey": "from-env"}


def test_only_real_detections_count_as_known_malware():
    vt = {"source": "VirusTotal", "found": True, "malicious": 4, "engines": 70, "label": "", "seen": ""}
    mb = {"source": "MalwareBazaar", "found": True, "signature": "Mirai", "tags": ["elf"], "seen": "2026-11-02"}
    miss = {"source": "MalwareBazaar", "found": False}
    assert enrichment.as_matches([vt, miss], SHA, 5) == []
    assert "4 of 70 engines" in enrichment.describe(vt, 5) and "never seen" in enrichment.describe(miss, 5)
    matches = enrichment.as_matches([{**vt, "malicious": 5}, mb], SHA, 5)
    assert [(m["source"], m["malware"], m["threat"]) for m in matches] == [
        ("VirusTotal", "", "5/70 engines"),
        ("MalwareBazaar", "Mirai", "elf"),
    ]
    assert all(m["kind"] == "sha256" and m["seen_as"] == "is the sample itself" for m in matches)


def test_the_api_key_is_never_printed():
    cfg = yemu_config.load()
    cfg["enrichment"]["virustotal_key"] = "secret"
    assert yemu_config.redacted(cfg)["enrichment"]["virustotal_key"] == "***"
    assert cfg["enrichment"]["virustotal_key"] == "secret"


def test_enrichment_settings_are_checked(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text("[enrichment]\nvirustotal_min_detections = 0\n", encoding="utf-8")
    with pytest.raises(yemu_config.ConfigError, match="virustotal_min_detections"):
        yemu_config.load(path)


async def _analyse(tmp_path, enrichment_cfg):
    from yemu.core import report_model
    from yemu.core.orchestrator import Orchestrator
    from yemu.core.vm_manager import MockVMManager
    from yemu.storage.db import Database

    sample = tmp_path / "sample.sh"
    sample.write_bytes(b"#!/bin/sh\necho hi\n")
    cfg = yemu_config.load()
    cfg["analysis"].update(execution_wait=0, disk_diff=False)
    cfg["intel"].update(enabled=False, auth_key="abuse")  # the lists are off; the key still serves MalwareBazaar
    cfg["enrichment"].update(enrichment_cfg)
    db = Database(str(tmp_path / "t.db"))
    await db.connect()
    messages = []
    try:
        orch = Orchestrator(
            db, vm_manager=MockVMManager(), ui_callback=lambda m, s="INFO": messages.append(m), config=cfg
        )
        aid = await orch.run_analysis(str(sample), guest_os="mock-ubuntu")
        details = await db.get_analysis_details(aid)
        events = await db.get_analysis_events(aid)
    finally:
        await db.close()
    return report_model.build_report(details, events), messages


@pytest.mark.asyncio
async def test_a_known_sample_is_scored_as_known_malware(tmp_path, network):
    calls, answers = network
    answers["www.virustotal.com"] = Response(200, VT_HIT)
    answers["mb-api.abuse.ch"] = Response(200, {"query_status": "hash_not_found"})
    on = {"virustotal": True, "virustotal_key": "k", "malwarebazaar": True}
    with_lookups, messages = await _analyse(tmp_path, on)
    assert {c[1].split("/")[2] for c in calls} == {"www.virustotal.com", "mb-api.abuse.ch"}
    texts = [f["text"] for f in with_lookups["findings"]]
    assert any(t.startswith("The sample is known malware: trojan.mirai/gafgyt (51/70 engines)") for t in texts)
    assert "MalwareBazaar has never seen the sample" in texts
    assert any(m.startswith("Online hash lookup: The sample is known malware") for m in messages)

    (tmp_path / "again").mkdir()
    without, _ = await _analyse(tmp_path / "again", {})
    weight = yemu_config.DEFAULTS["scoring"]["threat_intel_sample"]
    assert with_lookups["score"] == min(100, without["score"] + weight) > without["score"]


@pytest.mark.asyncio
async def test_a_failed_lookup_never_fails_the_analysis(tmp_path, network):
    import requests

    network[1]["www.virustotal.com"] = requests.Timeout("slow")
    report, messages = await _analyse(tmp_path, {"virustotal": True, "virustotal_key": "k"})
    assert report["status"] == "completed"
    assert "Online hash lookup: could not reach www.virustotal.com: Timeout" in messages


@pytest.mark.asyncio
async def test_by_default_nothing_is_looked_up(tmp_path, network):
    report, _ = await _analyse(tmp_path, {})
    assert network[0] == [] and report["status"] == "completed"
