import json
from datetime import datetime

import pytest
import pytest_asyncio

from yemu import cli
from yemu.core import search, similarity
from yemu.storage.db import MIGRATIONS, Database

RUN_KEY = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater"


def _events(domain, path):
    return [
        ("network", 1.0, "WARN", {"action": "dns", "query": domain, "pid": 10}),
        ("network", 2.0, "WARN", {"action": "http", "host": domain, "path": "/gate.php", "dst_ip": "203.0.113.9",
                                  "dst_port": 80, "pid": 10}),
        ("network", 3.0, "INFO", {"action": "connect", "dst_ip": "198.51.100.7", "dst_port": 4444, "pid": 10}),
        ("process", 0.5, "INFO", {"action": "execute", "pid": 10, "ppid": 1, "process_name": "loader.exe",
                                  "exe_path": r"C:\yemu-1\loader.exe", "cmdline": r"loader.exe --install /quiet"}),
        ("file", 1.5, "WARN", {"action": "dropped", "path": path, "sha256": "AB" * 32, "pid": 10}),
        ("registry", 1.6, "WARN", {"action": "set", "path": RUN_KEY, "data": path, "pid": 10}),
    ]  # fmt: skip


async def _analysis(db, sha, name, events, verdict="malicious", rule="Evil_Loader"):
    sample = await db.add_sample(sha, "c" * 32, name, "PE32", 100)
    aid = await db.create_analysis(sample, datetime.now())
    scoring = {"findings": {"reasons": [{"kind": "persistence", "text": "Run key", "attack": ["T1547.001"]}]}}
    await db.update_analysis(
        aid, finished_at=datetime.now(), threat_score=90, verdict=verdict, status="completed",
        yara_matches=[{"rule": rule}], scoring=scoring,
    )  # fmt: skip
    await db.add_events(aid, events)
    return aid


@pytest_asyncio.fixture
async def db(tmp_path):
    d = Database(tmp_path / "y.db")
    await d.connect()
    yield d
    await d.close()


@pytest.mark.asyncio
async def test_a_domain_seen_in_two_analyses_returns_both(db):
    first = await _analysis(db, "a" * 64, "loader.exe", _events("c2.evil.example", r"C:\Users\a\AppData\x.exe"))
    other = await _analysis(db, "b" * 64, "notepad.exe", [], "clean", "Nothing")
    second = await _analysis(db, "d" * 64, "loader2.exe", _events("evil.example", r"C:\ProgramData\y.exe"))
    # saved before search existed: indexed by the first search
    kind, found = await search.search(db, "evil.example")
    assert kind == "domain" and [r["id"] for r in found] == [second, first]
    assert ("domain", "c2.evil.example") in found[1]["matches"]  # a subdomain counts
    assert other not in [r["id"] for r in found]
    assert (await search.search(db, "nothere.example"))[1] == []


@pytest.mark.asyncio
async def test_every_kind_of_value_is_found(db):
    aid = await _analysis(db, "a" * 64, "loader.exe", _events("c2.example", r"C:\Users\a\AppData\x.exe"))
    for query, kind in [
        ("a" * 64, "hash"),  # the sample
        ("AB" * 32, "hash"),  # a dropped file, in any case
        ("c" * 32, "hash"),  # MD5
        ("198.51.100.7", "ip"),
        ("203.0.113.9", "ip"),
        (r"AppData\x.exe", None),  # a piece of a path
        (r"CurrentVersion\Run", None),  # a registry key
        ("--install", None),  # a command line
        ("T1547", "attack"),  # a technique finds its sub-techniques
        ("t1547.001", "attack"),
        ("Evil_Loader", None),
        ("yara:evil_", "yara"),
        ("url:gate.php", "url"),
        ("filename:loader", "filename"),
    ]:
        got_kind, found = await search.search(db, query)
        assert got_kind == kind and [r["id"] for r in found] == [aid], query
    assert (await search.search(db, "T1055"))[1] == []
    assert (await search.search(db, "b" * 64))[1] == []


@pytest.mark.asyncio
async def test_file_names_that_look_like_domains_are_found(db):
    aid = await _analysis(db, "a" * 64, "invoice.sh", _events("c2.example", "/home/analyst/report.pdf"))
    for query in ("invoice.sh", "report.pdf"):  # .sh and .pdf could be top-level domains
        kind, found = await search.search(db, query)
        assert kind == "domain" and [r["id"] for r in found] == [aid], query


@pytest.mark.asyncio
async def test_like_wildcards_in_a_query_are_literal(db):
    await _analysis(db, "a" * 64, "loader.exe", _events("c2.example", r"C:\Users\a\x.exe"))
    assert (await search.search(db, "%"))[1] == [] and (await search.search(db, "a_b"))[1] == []
    assert (await search.search(db, "x"))[1] == []  # too short to search


@pytest.mark.asyncio
async def test_saving_an_analysis_indexes_it_once(db):
    aid = await _analysis(db, "a" * 64, "loader.exe", _events("c2.example", r"C:\x.exe"))
    await similarity.index(db, aid)  # what the orchestrator runs after each analysis
    assert await db.unsearchable_analyses() == []
    assert (await search.search(db, "c2.example"))[1][0]["id"] == aid


def test_the_search_table_is_its_own_migration():
    version, statements = MIGRATIONS[-1]
    assert version == 4 and "search_terms" in statements[0]


def test_queries_are_read_by_what_they_look_like():
    assert search.parse("0" * 40)[0] == "hash"
    assert search.parse("evil.exe")[0] is None  # a file name, not a domain
    assert search.parse("2001:db8::1")[0] == "ip"
    assert search.parse("registry:HKLM\\Software")[0] == "registry"
    assert search.parse("nokind:value")[0] is None  # not a kind: searched as it is


def test_cli_search(tmp_path, monkeypatch, capsys):
    import asyncio

    async def seed():
        d = Database()
        await d.connect()
        try:
            return await _analysis(d, "a" * 64, "loader.exe", _events("c2.example", r"C:\x.exe"))
        finally:
            await d.close()

    aid = asyncio.run(seed())
    assert cli.main(["search", "c2.example"]) == 0
    out = capsys.readouterr().out
    assert f"#{aid}" in out and "domain: c2.example" in out and "1 analysis contain" in out
    assert cli.main(["search", "--json", "T1547"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["id"] == aid
    assert cli.main(["search", "nothing.example"]) == 1
