import pytest

yara = pytest.importorskip("yara")

from yemu.core import yara_engine  # noqa: E402
from yemu.core.yara_engine import YaraEngine  # noqa: E402

GOOD_RULE = 'rule good_marker { strings: $a = "YEMU_GOOD_MARKER" condition: $a }\n'
BROKEN_RULE = 'rule broken_marker { strings: $a = "YEMU_BROKEN" condition: $b }\n'


def _count_compiles(monkeypatch):
    calls = []
    real = yara.compile

    def counting(*args, **kwargs):
        calls.append(kwargs)
        return real(*args, **kwargs)

    monkeypatch.setattr(yara_engine.yara, "compile", counting)
    return calls


def test_valid_rules_compile_once(tmp_path, monkeypatch):
    (tmp_path / "good.yar").write_text(GOOD_RULE, encoding="utf-8")
    calls = _count_compiles(monkeypatch)
    engine = YaraEngine(rules_dir=tmp_path)
    assert len(calls) == 1 and set(calls[0]["filepaths"]) == {"builtin", "ns_0"}
    assert engine.rules is not None


def test_broken_rule_file_is_skipped(tmp_path):
    (tmp_path / "a_broken.yar").write_text(BROKEN_RULE, encoding="utf-8")
    (tmp_path / "good.yar").write_text(GOOD_RULE, encoding="utf-8")
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"xx YEMU_GOOD_MARKER YEMU_BROKEN xx")
    rules = {m["rule"] for m in YaraEngine(rules_dir=tmp_path).scan_file(str(sample))}
    assert "good_marker" in rules and "broken_marker" not in rules


def test_compiled_rules_are_cached_until_a_rule_file_changes(tmp_path):
    import os

    from yemu import paths
    from yemu.core.yara_engine import YaraEngine

    rules = tmp_path / "rules"
    rules.mkdir()
    rule = rules / "a.yar"
    rule.write_text('rule a { strings: $s = "AAAA" condition: $s }', encoding="utf-8")
    YaraEngine(rules_dir=rules, builtin_rules=None)
    (cached,) = paths.cache_dir().glob("rules-*.yarc")
    engine = YaraEngine(rules_dir=rules, builtin_rules=None)  # loads from the cache
    assert list(paths.cache_dir().glob("rules-*.yarc")) == [cached]
    target = tmp_path / "t.bin"
    target.write_bytes(b"xxAAAAxx")
    assert [m["rule"] for m in engine.scan_file(str(target))] == ["a"]

    rule.write_text('rule b { strings: $s = "AAAA" condition: $s }', encoding="utf-8")
    os.utime(rule, ns=(1, 1))  # a different mtime, as an edit or a sync would give
    engine = YaraEngine(rules_dir=rules, builtin_rules=None)
    assert [m["rule"] for m in engine.scan_file(str(target))] == ["b"]
    assert len(list(paths.cache_dir().glob("rules-*.yarc"))) == 1  # the stale entry was replaced


def test_the_built_in_rules_know_a_mining_program(tmp_path):
    words = b"\0stratum+tcp://\0RandomX\0hashrate\0mining.submit\0"
    found = {}
    for name, data in (
        ("miner", b"\x7fELF" + words),
        ("notes.txt", words),
        ("wallet", b"\x7fELF\0RandomX\0hashrate\0"),
    ):
        (tmp_path / name).write_bytes(data)
        found[name] = "Crypto_Miner" in {m["rule"] for m in YaraEngine(rules_dir=None).scan_file(str(tmp_path / name))}
    assert found == {"miner": True, "notes.txt": False, "wallet": False}
