import asyncio
import hashlib
import json
import shutil
import zipfile
from pathlib import Path

import pytest

from yemu import cli, paths
from yemu.core import benchmark

CORPUS = Path(__file__).parent / "corpus"
FIXTURE = CORPUS / "benchmark" / "mock-manifest.json"


def _sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _manifest(tmp_path, samples, **extra):
    path = tmp_path / "set.json"
    path.write_text(json.dumps({"samples": samples, **extra}), encoding="utf-8")
    return path


def test_the_fixture_runs_on_the_mock_backend_and_resumes(capsys):
    assert cli.main(["benchmark", str(FIXTURE), "--backend", "mock"]) == 0
    out = capsys.readouterr().out
    assert "[4/4]" in out and "Accuracy" in out
    folder = paths.data_dir() / "benchmark" / "mock-manifest"
    results = json.loads((folder / "results.json").read_text(encoding="utf-8"))["results"]
    assert [r["sha256"] for r in results] == [e["sha256"] for e in json.loads(FIXTURE.read_text())["samples"]]
    assert all(r["status"] == "completed" and r["analysis_id"] and r["seconds"] is not None for r in results)
    table = (folder / "results.md").read_text(encoding="utf-8")
    assert "| SHA-256 | Family |" in table and "Average time to verdict" in table

    assert cli.main(["benchmark", str(FIXTURE), "--backend", "mock"]) == 0
    out = capsys.readouterr().out
    assert "4 already done" in out and "[1/" not in out
    assert cli.main(["benchmark", str(FIXTURE), "--backend", "mock", "--fresh"]) == 0
    assert "[4/4]" in capsys.readouterr().out


def test_rescore_uses_the_current_weights_and_runs_nothing(monkeypatch, capsys):
    from yemu import config as yemu_config

    assert cli.main(["benchmark", str(FIXTURE), "--backend", "mock"]) == 0
    folder = paths.data_dir() / "benchmark" / "mock-manifest"
    before = benchmark.load_results(folder)
    cfg = yemu_config.load()
    cfg["scoring"].update(suspicious_threshold=0, malicious_threshold=101)  # every run is suspicious now
    yemu_config.save(cfg)
    monkeypatch.setattr(benchmark, "run", None)  # nothing may be detonated
    capsys.readouterr()
    assert cli.main(["benchmark", str(FIXTURE), "--rescore"]) == 0
    was = before[0]["verdict"]
    assert was != "suspicious" and f"{was} -> suspicious" in capsys.readouterr().out
    after = benchmark.load_results(folder / "rescored")
    assert [r["analysis_id"] for r in after] == [r["analysis_id"] for r in before]
    assert all(r["verdict"] == "suspicious" and r["was"] == b["verdict"] for r, b in zip(after, before, strict=True))
    assert f"suspicious (was {was})" in (folder / "rescored" / "results.md").read_text(encoding="utf-8")
    assert benchmark.load_results(folder) == before  # the original results are kept


def test_rescore_needs_results(tmp_path, capsys):
    assert cli.main(["benchmark", str(FIXTURE), "--rescore", "--out", str(tmp_path / "none")]) == 2
    assert "Nothing to score again" in capsys.readouterr().err


def test_a_wrong_or_missing_file_is_reported_not_scored(tmp_path, capsys):
    sample = tmp_path / "a.sh"
    shutil.copy(CORPUS / "samples" / "benign-backup.sh", sample)
    manifest = _manifest(
        tmp_path,
        [
            {"sha256": "0" * 64, "file": "a.sh", "expect": "clean"},
            {"sha256": "1" * 64, "expect": "malicious", "family": "Mirai"},
        ],
    )
    assert cli.main(["benchmark", str(manifest), "--backend", "mock", "--out", str(tmp_path / "out")]) == 4
    out = capsys.readouterr().out
    assert "SHA-256 mismatch" in out and "no file for it" in out
    results = benchmark.load_results(tmp_path / "out")
    assert [benchmark.outcome(r) for r in results] == ["failed", "failed"]
    assert all(r["analysis_id"] is None for r in results)


def test_a_zip_named_by_its_hash_is_found_and_unpacked(tmp_path, capsys):
    source = CORPUS / "samples" / "benign-sysinfo.sh"
    sha = _sha(source)
    (tmp_path / "samples").mkdir()
    with zipfile.ZipFile(tmp_path / "samples" / f"{sha}.zip", "w") as zf:
        zf.write(source, "sysinfo.sh")
    manifest = _manifest(tmp_path, [{"sha256": sha.upper(), "expect": "clean"}], samples_dir="samples")
    assert cli.main(["benchmark", str(manifest), "--backend", "mock", "--out", str(tmp_path / "out")]) == 0
    (result,) = benchmark.load_results(tmp_path / "out")
    assert result["status"] == "completed" and result["family"] == "unknown"
    assert not any((paths.data_dir() / "unpacked").glob("*/*"))  # the unpacked copy is deleted


@pytest.mark.parametrize(
    "samples, message",
    [
        ([{"sha256": "abc", "expect": "clean"}], "64 hex digits"),
        ([{"sha256": "a" * 64, "expect": "bad"}], "expect must be"),
        ([{"sha256": "a" * 64, "expect": "clean"}] * 2, "listed twice"),
        ([{"sha256": "a" * 64, "expect": "clean", "wait": 1}], "wait must be"),
        ([], 'needs a "samples" list'),
    ],
)
def test_a_bad_manifest_is_refused(tmp_path, capsys, samples, message):
    assert cli.main(["benchmark", str(_manifest(tmp_path, samples)), "--backend", "mock"]) == 2
    assert message in capsys.readouterr().err


def _record(expect, verdict, family="x", status="completed", seconds=10.0):
    return {
        "sha256": "a" * 64,
        "expect": expect,
        "family": family,
        "tags": [],
        "status": status,
        "verdict": verdict,
        "score": 0,
        "seconds": seconds,
        "analysis_id": 1,
        "error": None,
    }


def test_the_summary_sorts_misses_and_ignores_failed_runs():
    results = [
        _record(["malicious"], "malicious", "Mirai", seconds=100),
        _record(["malicious"], "clean", "AgentTesla", seconds=200),
        _record(["malicious"], "suspicious", "AgentTesla"),
        _record(["clean"], "malicious", "benign"),
        _record(["clean"], "clean", "benign"),
        _record(["malicious"], None, "Lumma", status="timeout", seconds=900),
    ]
    assert [benchmark.outcome(r) for r in results] == [
        "ok", "false_negative", "wrong", "false_positive", "ok", "failed",
    ]  # fmt: skip
    s = benchmark.summarise(results)
    assert (s["total"], s["scored"], s["correct"], s["accuracy"]) == (6, 5, 2, 0.4)
    assert s["detection_rate"] == round(1 / 3, 3) and s["false_positive_rate"] == 0.5
    assert s["misses_by_family"] == {"AgentTesla": 2, "benign": 1}
    assert s["average_seconds"] == 66.0  # the timed-out run is left out
    table = benchmark.table(results, s)
    for heading in ("## False positives", "## False negatives", "## Malware called suspicious", "## Failed or timed"):
        assert heading in table


def test_a_run_captures_traffic_and_does_not_use_the_configs_short_wait(tmp_path):
    from yemu import config as yemu_config

    sample = tmp_path / "a.sh"
    shutil.copy(CORPUS / "samples" / "benign-backup.sh", sample)
    manifest = benchmark.load_manifest(
        _manifest(tmp_path, [{"sha256": _sha(sample), "file": "a.sh", "expect": "clean"}])
    )
    cfg = yemu_config.load()
    cfg["analysis"]["execution_wait"] = 5
    asked = {}

    class Orchestrator:
        async def run_analysis(self, path, **kwargs):
            asked.update(kwargs)
            return 1

    class Db:
        async def get_analysis_details(self, _id):
            findings = {"capa_error": "too slow", "memory": {"errors": {"processes": "no module"}}}
            return {"status": "completed", "verdict": "clean", "threat_score": 0,
                    "scoring": json.dumps({"findings": findings})}  # fmt: skip

    asyncio.run(
        benchmark.run(manifest, Db(), None, cfg, tmp_path / "out", orchestrator_factory=lambda *_a: Orchestrator())
    )
    assert asked["execution_wait"] == benchmark.DEFAULT_WAIT and asked["run_pcap"] is True
    record = benchmark.load_results(tmp_path / "out")[0]
    assert record["engine_errors"] == ["capa", "memory forensics"]
    text = (tmp_path / "out" / "results.md").read_text(encoding="utf-8")
    assert "samples ran for up to 120 s" in text and "memory forensics in 1 run(s)" in text


def test_warnings_name_a_short_wait_and_missing_engines(monkeypatch):
    from yemu import config as yemu_config
    from yemu.core import suricata

    monkeypatch.setattr(suricata, "binary", lambda _cfg: None)
    cond = benchmark.conditions({"samples": [{"wait": 5}, {"wait": None}]}, yemu_config.load())
    assert cond["wait"] == [5, 120] and cond["engines"]["Suricata"] is False
    short, missing = benchmark.warnings(cond)
    assert "only 5 s" in short and "Suricata" in missing
    assert benchmark.warnings({"wait": [120, 120], "engines": {"Suricata": True}}) == []


def test_resuming_under_other_conditions_is_said(capsys):
    assert cli.main(["benchmark", str(FIXTURE), "--backend", "mock"]) == 0
    folder = paths.data_dir() / "benchmark" / "mock-manifest"
    data = json.loads((folder / "results.json").read_text(encoding="utf-8"))
    data["conditions"]["version"] = "0.0.1"
    data["results"].pop()
    (folder / "results.json").write_text(json.dumps(data), encoding="utf-8")
    capsys.readouterr()
    assert cli.main(["benchmark", str(FIXTURE), "--backend", "mock"]) == 0
    assert "those ran with other settings" in capsys.readouterr().out
    assert "from an earlier run" in (folder / "results.md").read_text(encoding="utf-8")
