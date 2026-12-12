import json
import random
from datetime import datetime

import pytest

from yemu import cli
from yemu.core import similarity, tlsh_hash
from yemu.storage.db import Database

# made with the py-tlsh module (Trend Micro's C++ code), so the pure-Python port is checked even without it
DATA = random.Random(7).randbytes(4096)
CHANGED = DATA[:100] + b"x" * 40 + DATA[140:]
DATA_TLSH = "T156816EC7ECB9AF02AC4AC46D68DC1FE548A7C8D03768D53096BE050817E007BCD9E96C"
CHANGED_TLSH = "T1B7815EC7ACB9AF029C4AC46DE8DC1FE54867C8D03668D63056BE050817E046BCD5F96C"


def test_pure_python_tlsh_matches_the_reference():
    assert tlsh_hash._pure(DATA) == DATA_TLSH
    assert tlsh_hash._pure(CHANGED) == CHANGED_TLSH
    assert tlsh_hash.diff(DATA_TLSH, CHANGED_TLSH) == 14
    assert tlsh_hash.diff(DATA_TLSH, DATA_TLSH) == 0


def test_tlsh_needs_enough_varied_data():
    assert tlsh_hash._pure(b"x" * 49) is None
    assert tlsh_hash._pure(b"A" * 5000) is None  # one repeated byte: no spread over the buckets
    with pytest.raises(ValueError):
        tlsh_hash.diff("T1ABCD", DATA_TLSH)


def test_native_and_pure_tlsh_agree():
    native = pytest.importorskip("tlsh")
    rng = random.Random(3)
    for size in (50, 200, 5000, 70000):
        data = rng.randbytes(size)
        expected = native.hash(data)
        assert tlsh_hash._pure(data) == (None if expected == "TNULL" else expected)


def _report(**extra):
    return {
        "yara_matches": [{"rule": "Evil_Loader"}],
        "iocs": [
            {"type": "domain", "value": "C2.Example", "source": "fakenet"},
            {"type": "url", "value": "https://c2.example/gate.php", "source": "fakenet"},
            {"type": "domain", "value": "ntp.ubuntu.com", "source": "fakenet"},  # the guest OS's own
            {"type": "domain", "value": "pcap-only.example", "source": "pcap"},
            {"type": "ip:port", "value": "198.51.100.7:4444", "source": "strace"},
        ],
        "static": {
            "indicators": {"urls": ["http://drop.example/x"], "registry": ["HKLM\\Software\\X"]},
            "imports": {"functions": [f"Func{i}" for i in range(10)]},
        },
        "events": [{"details": {"action": "dropped", "sha256": "ab" * 32}}],
        **extra,
    }


def test_features_leave_out_background_and_pcap_only_traffic():
    found = similarity.features(_report())
    kinds = {k for k, _ in found}
    assert ("yara", "Evil_Loader") in found and ("domain", "c2.example") in found
    assert ("url", "https://c2.example/gate.php") in found and ("ip", "198.51.100.7") in found
    assert ("embedded", "http://drop.example/x") in found and ("dropped", "ab" * 32) in found
    assert "imports" in kinds
    assert not any("ubuntu" in v or "pcap-only" in v for _, v in found)
    # a few imports are what every small program has
    assert "imports" not in {k for k, _ in similarity.features(_report(static={"imports": {"functions": ["a"]}}))}


async def _analysis(db, sha, name, tlsh=None, verdict="malicious"):
    sample = await db.add_sample(sha, "md5", name, "PE32", 100)
    await db.set_tlsh(sha, tlsh)
    aid = await db.create_analysis(sample, datetime.now())
    await db.update_analysis(aid, finished_at=datetime.now(), threat_score=80, verdict=verdict, status="completed")
    return aid


@pytest.mark.asyncio
async def test_similar_ranks_by_tlsh_and_shared_features(tmp_path):
    db = Database(tmp_path / "y.db")
    await db.connect()
    try:
        first = await _analysis(db, "a" * 64, "loader.exe", DATA_TLSH)
        await db.set_features(first, {("yara", "Evil_Loader"), ("domain", "c2.example"), (similarity.INDEXED, "")})
        unrelated = await _analysis(db, "b" * 64, "notepad.exe", None, "clean")
        await db.set_features(unrelated, {("domain", "other.example"), (similarity.INDEXED, "")})
        shares = await _analysis(db, "c" * 64, "dropper.exe")
        await db.set_features(shares, {("domain", "c2.example"), (similarity.INDEXED, "")})
        again = await _analysis(db, "a" * 64, "loader.exe", DATA_TLSH)  # the same file, run again
        await db.set_features(again, {(similarity.INDEXED, "")})
        new = await _analysis(db, "d" * 64, "loader-v2.exe", CHANGED_TLSH)
        await db.set_features(new, {("yara", "Evil_Loader"), ("domain", "c2.example"), (similarity.INDEXED, "")})

        found = await similarity.similar(db, new)
        # the close TLSH first (compared with each sample's latest run), then shared YARA rule + domain, then domain
        assert [r["id"] for r in found] == [again, first, shares]
        top = found[0]
        assert top["tlsh_distance"] == 14 and "TLSH distance 14 (very close)" in top["reasons"]
        assert found[1]["shared"] == {"domain": ["c2.example"], "yara": ["Evil_Loader"]}
        assert found[2]["shared"] == {"domain": ["c2.example"]} and found[2]["tlsh_distance"] is None
        assert unrelated not in [r["id"] for r in found]

        same = await similarity.similar(db, again)
        assert same[0]["id"] == first and same[0]["same_file"] and same[0]["reasons"][0] == "the same file (SHA-256)"
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_values_most_analyses_share_are_ignored(tmp_path):
    db = Database(tmp_path / "y.db")
    await db.connect()
    try:
        ids = []
        for i in range(5):
            aid = await _analysis(db, f"{i}" * 64, f"s{i}.bin")
            await db.set_features(aid, {("domain", "everyone.example"), (similarity.INDEXED, "")})
            ids.append(aid)
        await db.set_features(ids[0], {("domain", "everyone.example"), ("yara", "Rare"), (similarity.INDEXED, "")})
        await db.set_features(ids[1], {("domain", "everyone.example"), ("yara", "Rare"), (similarity.INDEXED, "")})
        found = await similarity.similar(db, ids[0])
        assert [(r["id"], r["shared"]) for r in found] == [(ids[1], {"yara": ["Rare"]})]
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_older_analyses_are_indexed_when_first_compared(tmp_path):
    db = Database(tmp_path / "y.db")
    await db.connect()
    try:
        old = await _analysis(db, "e" * 64, "old.bin")
        await db.update_analysis(old, yara_matches=[{"rule": "Shared_Rule"}])
        new = await _analysis(db, "f" * 64, "new.bin")
        await db.update_analysis(new, yara_matches=[{"rule": "Shared_Rule"}])
        assert set(await db.unindexed_analyses()) == {old, new}
        found = await similarity.similar(db, new)
        assert [r["id"] for r in found] == [old] and found[0]["reasons"] == ["1 shared YARA rule: Shared_Rule"]
        assert await db.unindexed_analyses() == []
    finally:
        await db.close()


def test_cli_similar(tmp_path, capsys):
    import asyncio

    from yemu import paths

    async def setup():
        db = Database(paths.db_path())
        await db.connect()
        a = await _analysis(db, "1" * 64, "one.exe", DATA_TLSH)
        b = await _analysis(db, "2" * 64, "two.exe", CHANGED_TLSH)
        await db.close()
        return a, b

    a, b = asyncio.run(setup())
    assert cli.main(["similar", str(b)]) == 0
    out = capsys.readouterr().out
    assert f"#{a}" in out and "one.exe" in out and "TLSH distance 14" in out
    assert cli.main(["similar", str(b), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["tlsh_distance"] == 14
    assert cli.main(["similar", "999"]) == 1
