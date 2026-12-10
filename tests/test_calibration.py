import json
from pathlib import Path

import pytest

from yemu import config as yemu_config
from yemu.core import calibration, heuristics
from yemu.core.threat_scorer import ThreatScorer
from yemu.core.yara_engine import YaraEngine

CORPUS = Path(__file__).parent / "corpus"


def test_every_corpus_case_gets_its_expected_verdict():
    """The calibration corpus: real traces of benign tools and of malware imitations, from the analysis VMs.
    A change to the heuristics or the default weights must keep every case in its expected verdict."""
    cases = calibration.load_corpus(CORPUS)
    assert len(cases) >= 10
    assert {"clean", "malicious"} <= {v for c in cases for v in c["expect"]}
    results = calibration.evaluate(cases, yemu_config.load()["scoring"])
    misses = [f"{r['name']}: {r['score']} {r['verdict']}, expected {r['expect']}" for r in results if not r["ok"]]
    assert not misses, misses


def test_yara_cli_numeric_meta_is_kept():
    # yara 4.x prints `score =25` for numbers; losing it made every memory match count as an unrated rule (75)
    out = 'Generic_Dropper [description="Detects, droppers",score =25,ok=true] 6804\n0x10:$h1: http://\n'
    (match,) = YaraEngine.__new__(YaraEngine).parse_yara_cli_output(out)
    assert match["meta"] == {"description": "Detects, droppers", "score": "25", "ok": "true"}
    assert match["pid"] == "6804" and match["strings"][0]["data"] == "http://"


def _exec(path, **kw):
    return {"type": "process", "action": "execute", "path": path, "ppid": "1", "cmdline": path, **kw}


def _connect(name, ip="203.0.113.1", pid="7"):
    return {"type": "network", "action": "connect", "dst_ip": ip, "dst_port": 80, "process_name": name, "pid": pid}


def _create(path, pid="7"):
    return {
        "type": "file",
        "action": "write",
        "path": path,
        "pid": pid,
        "raw": f'openat(AT_FDCWD, "{path}", O_WRONLY|O_CREAT)',
    }


@pytest.mark.parametrize(
    "events,chain",
    [
        ([_exec("/tmp/s.sh"), _connect("curl"), _create("/tmp/x"), _exec("/tmp/x")], "Downloaded /tmp/x and ran it"),
        (
            [_exec("/tmp/s.sh"), _connect("curl"), _create("/tmp/x"),
             {"type": "file", "action": "chmod", "path": "/tmp/x", "mode": "0755"}],
            "Downloaded /tmp/x and made it executable",
        ),
        ([_exec("/tmp/s.sh"), _create("/dev/shm/p"), _exec("/dev/shm/p")], "Dropped and ran a hidden or in-memory"),
        ([_exec("/tmp/s.sh"), _create("/tmp/.x"), _exec("/tmp/.x")], "Dropped and ran a hidden or in-memory"),
        ([_exec("/tmp/s.sh"), _connect("bash")], "A shell (bash) connected to 203.0.113.1:80"),
        (
            [_exec("/tmp/s.sh"), {"type": "file", "action": "read", "path": "/home/a/.ssh/id_rsa"}, _connect("curl")],
            "Read sensitive files, then connected",
        ),
        ([_exec("/tmp/s.sh"), {"type": "file", "action": "delete", "path": "/tmp/s.sh"}], "Deleted itself"),
        (
            [_exec("/tmp/s.sh"), _connect("curl"), _create("/tmp/x"), _create("/home/a/.config/autostart/u.desktop")],
            "Downloaded a file, then set up autostart",
        ),
    ],
)  # fmt: skip
def test_behaviour_chains(events, chain):
    found = heuristics.analyse(events)
    chains = [r["text"] for r in found["reasons"] if r["kind"] == "chain"]
    assert found["behaviour_chains"] + found["strong_chains"] == 1 and chains[0].startswith(chain), chains


def test_benign_patterns_make_no_chain():
    events = [
        _exec("/tmp/install.sh"),
        _create("/home/a/.local/bin/jot"),  # written before going online, then run: an installer, not a download
        {"type": "file", "action": "chmod", "path": "/home/a/.local/bin/jot", "mode": "0755"},
        _exec("/home/a/.local/bin/jot"),
        _connect("curl"),
        _create("/home/a/.local/share/icons/jot.png"),  # downloaded but never made executable or run
        _create("/home/a/.local/bin/agent", pid="1"),  # written by the installer itself after curl went online
        _exec("/home/a/.local/bin/agent"),
        _exec("/usr/bin/curl"),
        _exec("/usr/bin/curl"),  # the same tool twice counts once
    ]
    found = heuristics.analyse(events)
    assert found["behaviour_chains"] == 0
    assert found["syscall_alerts"] == 1  # curl, once


def test_export_round_trip_and_cli(tmp_path, capsys):
    from yemu.cli import main

    details = {
        "filename": "s.sh",
        "guest_os": "ubuntu-clean",
        "yara_matches": json.dumps(
            [
                {"rule": "Generic_Dropper", "meta": {"score": 25}},
                {"rule": "Suspicious_API", "meta": {}, "source": "memory"},  # lost its score before 0.9.8
            ]
        ),
        "scoring": json.dumps({"findings": {"intel_network": 1, "intel_sample": False}}),
    }
    events = [
        {"event_type": "process", "details": json.dumps(_exec("/tmp/s.sh"))},
        {"event_type": "network", "details": json.dumps({**_connect("bash"), "source": "strace"})},
        {"event_type": "network", "details": json.dumps({"type": "ip", "value": "1.2.3.4", "source": "pcap"})},
        {"event_type": "yara", "details": json.dumps({"rule": "x"})},
    ]
    case = calibration.case_from_analysis(details, events, "malicious", "reverse-shell")
    assert [e["type"] for e in case["events"]] == ["process", "network"]  # PCAP IOCs and YARA rows are not behaviour
    assert case["yara"] == [("Generic_Dropper", 25, "static"), ("Suspicious_API", 50, "memory")]
    path = calibration.save_case(case, tmp_path)
    (loaded,) = calibration.load_corpus(tmp_path)
    assert loaded["events"] == case["events"] and loaded["intel"] == {"network": 1, "sample": False, "signed": False}
    assert path.read_text(encoding="utf-8").count("\n") > len(case["events"])  # one event per line

    (result,) = calibration.evaluate([loaded])
    assert result["ok"] and result["verdict"] == "malicious" and result["margin"] >= 0
    with pytest.raises(ValueError):
        calibration.case_from_analysis(details, events, "evil", "x")

    assert main(["calibrate", "run", str(tmp_path), "--search"]) == 0
    out = capsys.readouterr().out
    assert "1/1 cases get the expected verdict" in out and "Best weight sets" in out
    cfg = yemu_config.load()
    no_behaviour = {"behaviour_chain": 0, "network_c2": 0, "threat_intel_network": 0}
    yemu_config.save({**cfg, "scoring": {**cfg["scoring"], **no_behaviour}})
    assert main(["calibrate", "run", str(tmp_path), "-v"]) == 1
    assert "MISS reverse-shell" in capsys.readouterr().out


def test_search_prefers_fewer_misses_then_wider_margins():
    clean = {"name": "c", "expect": ["clean"], "kind": "", "yara": [], "intel": {"network": 0, "sample": False},
             "events": [_exec("/tmp/u.sh"), _connect("curl"), _exec("/usr/bin/curl")]}  # fmt: skip
    best = calibration.search([clean], grid={"network_c2": (10, 30), "suspicious_syscall_each": (5,)})
    misses, margin, weights = best[0]
    assert misses == 0 and weights["network_c2"] == 10 and margin == ThreatScorer().weights["suspicious_threshold"] - 16


def test_weights_left_at_old_defaults_are_upgraded_once(tmp_path):
    from yemu import config as yemu_config

    path = tmp_path / "config.toml"
    # written by an older YEMU: network_c2 still at its old default, behaviour_chain changed by the user
    path.write_text("[scoring]\nnetwork_c2 = 30\nbehaviour_chain = 35\n", encoding="utf-8")
    cfg = yemu_config.load(path)["scoring"]
    assert cfg["network_c2"] == 15 and cfg["behaviour_chain"] == 35 and cfg["weights_version"] == 2
    # once stamped with the current version, a value set on purpose stays, even an old default
    path.write_text("[scoring]\nweights_version = 2\nnetwork_c2 = 30\n", encoding="utf-8")
    assert yemu_config.load(path)["scoring"]["network_c2"] == 30
