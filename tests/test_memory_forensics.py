import json
import lzma
import subprocess
import sys

import pytest

from yemu import config as yemu_config
from yemu.core import isolate, memory_forensics
from yemu.core.memory_forensics import findings, isf_url, linux_symbols, summarise
from yemu.core.threat_scorer import ThreatScorer

BANNER = (
    "Linux version 7.0.0-38-generic (buildd@lcy02-amd64-070) (x86_64-linux-gnu-gcc (Ubuntu 15.2.0-16ubuntu1) 15.2.0, "
    "GNU ld (GNU Binutils for Ubuntu) 2.46) #38-Ubuntu SMP PREEMPT_DYNAMIC Fri Sep  4 09:10:14 UTC 2026"
)
ISF = "https://github.com/Abyss-W4tcher/volatility3-symbols/releases/download/isf-Ubuntu-amd64-7.0.0/Ubuntu_7.0.0-38-generic_7.0.0-38.38_amd64.json.xz"  # noqa: E501
INDEX = {
    BANNER + " (Ubuntu 7.0.0-38.38-generic 7.0.14)": [ISF],  # Ubuntu's banner carries its version signature
    "Linux version 6.8.0-31-generic (other)": ["https://github.com/x/y/releases/download/a/b.json.xz"],
    "Linux version 9.9.9 (elsewhere)": ["https://evil.example/isf.json.xz"],
}


class Response:
    def __init__(self, url, body, status=200):
        self.url, self.body, self.status_code, self.history = url, body, status, []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def raise_for_status(self):
        if self.status_code >= 400:
            raise memory_forensics.requests.HTTPError(str(self.status_code))

    def iter_content(self, size):
        yield self.body


def test_the_proc_version_banner_finds_the_ubuntu_isf():
    assert isf_url(BANNER, INDEX) == ISF
    assert isf_url("Linux version 9.9.9 (elsewhere)", INDEX) is None  # only from GitHub
    assert isf_url("Linux version 5.0", INDEX) is None


def test_linux_symbols_are_downloaded_once_per_kernel(monkeypatch):
    calls = []
    isf = lzma.compress(json.dumps({"metadata": {}}).encode())

    def get(url, **kw):
        calls.append(url)
        return Response(url, json.dumps(INDEX).encode() if url.endswith("banners_plain.json") else isf)

    monkeypatch.setattr(memory_forensics.requests, "get", get)
    path, problem = linux_symbols(BANNER, {"symbols_index": ""})
    assert not problem and path.name == "Ubuntu_7.0.0-38-generic_7.0.0-38.38_amd64.json.xz"
    assert path.read_bytes() == isf and len(calls) == 2
    again, _ = linux_symbols(BANNER, {"symbols_index": ""})  # known kernel: no download, not even the index
    assert again == path and len(calls) == 2

    path, problem = linux_symbols("Linux version 5.1.0-1-unknown (x)", {"symbols_index": ""})
    assert path is None and "no symbols for the guest's kernel 5.1.0-1-unknown" in problem
    assert linux_symbols("", {})[0] is None


def test_a_download_redirected_off_github_is_refused(monkeypatch):
    def get(url, **kw):
        r = Response("https://evil.example/x", b"{}")
        r.history = [Response(url, b"")]
        return r

    monkeypatch.setattr(memory_forensics.requests, "get", get)
    path, problem = linux_symbols(BANNER, {"symbols_index": ""})
    assert path is None and "redirected off GitHub" in problem


LINUX = {
    "rows": {
        "processes": [
            {"PID": 1, "PPID": 0, "TID": 1, "COMM": "systemd"},
            {"PID": 900, "PPID": 1, "TID": 900, "COMM": "python3"},
        ],
        "scan": [
            {"PID": 1, "TID": 1, "COMM": "systemd", "EXIT_STATE": "TASK_RUNNING"},
            {"PID": 900, "TID": 901, "COMM": "python3", "EXIT_STATE": "TASK_RUNNING"},  # a thread
            {"PID": 950, "TID": 950, "COMM": "kworkerd", "EXIT_STATE": "TASK_RUNNING"},  # unlinked: hidden
            {"PID": 960, "TID": 960, "COMM": "sh", "EXIT_STATE": "EXIT_DEAD"},  # exited
        ],
        "injected": [
            {"PID": 900, "Process": "python3", "Start": 0x7F0000000000, "End": 0x7F0000001000,
             "Protection": "rwx", "Path": "Anonymous Mapping", "Hexdump": "48 31 c0 48 ff c0 c3 90  H1.H...."},
            {"PID": 1, "Process": "systemd", "Start": 0x1000, "End": 0x2000, "Protection": "rwx", "Hexdump": ""},
        ],
        "sockets": [
            {"PID": 900, "Process Name": "python3", "Family": "AF_INET", "Type": "STREAM",
             "Source Addr": "10.0.2.15", "Source Port": "40000", "Destination Addr": "203.0.113.1",
             "Destination Port": "443", "State": "ESTABLISHED"},
            {"PID": 1, "Process Name": "systemd", "Family": "AF_UNIX"},
        ],
        "syscalls": [
            {"Table Name": "64bit", "Index": 0, "Handler Address": 1, "Handler Symbol": "__x64_sys_read"},
            {"Table Name": "64bit", "Index": 59, "Handler Address": 0xFFFFFFFFC0001000, "Handler Symbol": None},
        ],
    },
    "errors": {},
    "seconds": {"processes": 15.0},
}  # fmt: skip


def test_linux_summary_finds_hidden_processes_injected_code_and_hooks():
    s = summarise("linux", LINUX, {"900"})
    assert s["process_count"] == 2 and [p["sample"] for p in s["processes"]] == [False, True]
    assert s["hidden"] == [{"pid": 950, "name": "kworkerd", "sample": False}]
    first = s["injected"][0]  # the sample's own region first
    assert first["pid"] == 900 and first["sample"] and first["start"] == "0x7f0000000000" and not first["header"]
    assert [x["remote"] for x in s["sockets"]] == ["203.0.113.1:443"]  # only internet sockets
    assert s["hooks"] == [{"table": "64bit", "index": 59, "handler": "0xffffffffc0001000"}]
    found, reasons = findings(s)
    assert found == {"memory_injected": 1, "memory_rootkit": 2}
    texts = " ".join(r["text"] for r in reasons)
    assert "python3 (PID 900) holds code in rwx memory" in texts
    assert "kworkerd (950)" in texts and "1 system call(s) point outside the kernel" in texts
    score = ThreatScorer().compute(found)
    assert score == 35 + 60


def test_a_nameless_leftover_is_shown_but_is_no_rootkit():
    leftover = {"PID": 1024, "TID": 1024, "COMM": "", "EXIT_STATE": "TASK_RUNNING"}  # from a real Ubuntu dump
    listed = [{"PID": 1, "PPID": 0, "COMM": "systemd"}]
    s = summarise("linux", {"rows": {"processes": listed, "scan": [leftover]}}, [])
    assert s["hidden"] == [{"pid": 1024, "name": "", "sample": False}]
    found, reasons = findings(s)
    assert not found.get("memory_rootkit") and not reasons


def test_powershell_jit_code_alone_is_not_scored():
    # PowerShell's .NET JIT leaves executable private memory in every run
    raw = {"rows": {"processes": [{"PID": 5472, "PPID": 1, "ImageFileName": "powershell.exe"}], "injected": [
        {"PID": 5472, "Process": "powershell.exe", "Start VPN": 0x22363A40000, "End VPN": 0x22363A4FFFF,
         "Protection": "PAGE_EXECUTE_READWRITE", "Hexdump": "00 00 00 00"}]}}  # fmt: skip
    s = summarise("windows", raw, ["5472"])
    assert s["injected"][0]["sample"] and findings(s) == ({}, [])
    linux = summarise("linux", {"rows": {"injected": [{"PID": 9, "Process": "node", "Hexdump": "90 90"}]}}, ["9"])
    assert findings(linux) == ({}, [])


def test_injected_code_outside_the_sample_is_shown_but_not_scored():
    s = summarise("linux", LINUX, {"4242"})
    found, _ = findings({**s, "hidden": [], "hooks": []})
    assert found == {} and len(s["injected"]) == 2


def test_windows_summary_and_a_pe_in_injected_memory():
    raw = {
        "rows": {
            "processes": [{"PID": 4, "PPID": 0, "ImageFileName": "System"},
                          {"PID": 700, "PPID": 600, "ImageFileName": "evil.exe"}],
            "scan": [{"PID": 4, "ImageFileName": "System", "ExitTime": None},
                     {"PID": 800, "ImageFileName": "old.exe", "ExitTime": "2026-12-12T10:00:00"}],
            "injected": [{"PID": 700, "Process": "evil.exe", "Start VPN": 0x400000, "End VPN": 0x40FFFF,
                          "Protection": "PAGE_EXECUTE_READWRITE", "Hexdump": "4d 5a 90 00 03 00  MZ...."}],
            "sockets": [{"PID": 700, "Owner": "evil.exe", "Proto": "TCPv4", "LocalAddr": "10.0.2.15",
                         "LocalPort": 49700, "ForeignAddr": "45.33.32.156", "ForeignPort": 4444,
                         "State": "SYN_SENT"}],
        }
    }  # fmt: skip
    raw["rows"]["injected"].append(
        {"PID": 700, "Process": "evil.exe", "Start VPN": 0x22360000, "End VPN": 0x22360FFF,
         "Protection": "PAGE_EXECUTE_READWRITE", "Hexdump": "49 8b c4 48 89 58 08  I..H.X."}
    )  # fmt: skip
    s = summarise("windows", raw, ["700"])
    assert s["hidden"] == []  # exited, not hidden
    assert s["injected"][0]["header"] == "MZ" and s["injected"][0]["scored"]
    assert not s["injected"][1]["scored"]  # JIT-like code without a PE in it: shown, not scored
    assert s["sockets"][0]["public"] and s["sockets"][0]["remote"] == "45.33.32.156:4444"
    found, reasons = findings(s)
    assert found == {"memory_injected": 1} and "a whole MZ executable" in reasons[0]["text"]


def test_memory_config_is_validated(tmp_path):
    cfg = tmp_path / "config.toml"
    cfg.write_text("[memory]\ntimeout = 5\n", encoding="utf-8")
    with pytest.raises(yemu_config.ConfigError, match=r"\[memory\].timeout"):
        yemu_config.load(cfg)
    cfg.write_text('[memory]\nsymbols_index = "http://x/banners.json"\n', encoding="utf-8")
    with pytest.raises(yemu_config.ConfigError, match="https"):
        yemu_config.load(cfg)


@pytest.mark.volatility
def test_volatility_command_prefers_the_setting(tmp_path):
    vol = tmp_path / ("vol.exe" if sys.platform == "win32" else "vol")
    vol.write_text("", encoding="utf-8")
    assert memory_forensics.volatility_command({"volatility": str(vol)}) == [str(vol)]
    assert memory_forensics.volatility_command({"volatility": str(tmp_path / "missing")}) is None


def test_a_program_runs_confined_and_its_output_comes_back(tmp_path):
    out = isolate.run_program(
        [sys.executable, "-c", "import json; print(json.dumps([1, 2]))"], workdir=tmp_path, timeout=60
    )
    assert json.loads(out["stdout"]) == [1, 2] and out["code"] == 0
    assert "memory" in out["lockdown"]
    with pytest.raises(isolate.ParserError):
        isolate.run_program([sys.executable, "-c", "import time; time.sleep(60)"], workdir=tmp_path, timeout=3)


@pytest.mark.volatility
@pytest.mark.asyncio
async def test_memory_forensics_reach_the_report(tmp_path, monkeypatch):
    from yemu.core import report_model
    from yemu.core.orchestrator import Orchestrator
    from yemu.core.vm_manager import MockVMManager
    from yemu.storage.db import Database

    seen = {}

    def analyse(command, dump, kind, isf, mcfg, confine=True, progress=None):
        seen.update(command=command, dump=dump, kind=kind, size=dump.stat().st_size)
        return LINUX

    monkeypatch.setattr(memory_forensics, "volatility_command", lambda mcfg: ["vol"])
    monkeypatch.setattr(memory_forensics, "linux_symbols", lambda banner, mcfg: (None, ""))
    monkeypatch.setattr(memory_forensics, "analyse", analyse)
    sample = tmp_path / "sample.sh"
    sample.write_bytes(b"#!/bin/sh\necho hi\n")
    cfg = yemu_config.load()
    cfg["analysis"]["execution_wait"] = 0
    db = Database(str(tmp_path / "t.db"))
    await db.connect()
    messages = []
    try:
        orch = Orchestrator(
            db, vm_manager=MockVMManager(), ui_callback=lambda m, s="INFO": messages.append(m), config=cfg
        )
        aid = await orch.run_analysis(str(sample), guest_os="mock-ubuntu")
        report = report_model.build_report(await db.get_analysis_details(aid), await db.get_analysis_events(aid))
    finally:
        await db.close()
    assert seen["kind"] == "linux" and seen["size"] > 0
    assert not seen["dump"].parent.exists()  # the dump is deleted once read ([memory].keep_dump off)
    assert report["memory"]["hidden"][0]["pid"] == 950 and report["memory"]["hooks"]
    assert any(m.startswith("Dumping guest memory") for m in messages)
    assert any("Memory forensics: 2 processes" in m for m in messages)
    assert any("outside the kernel" in f["text"] for f in report["findings"])
    assert report["score"] >= 60


def test_a_read_only_dump_is_still_deleted(tmp_path):
    import os
    import stat

    folder = tmp_path / "7-memory"
    (folder / "work").mkdir(parents=True)
    dump = folder / memory_forensics.DUMP_NAME
    dump.write_bytes(b"\0" * 4096)
    os.chmod(dump, stat.S_IREAD)  # what QEMU's dump-guest-memory creates; read-only attribute on Windows
    memory_forensics.remove(folder)
    assert not folder.exists()
    memory_forensics.remove(folder)  # gone already: no error


def _dump(aid, age_days, size=1000, kind="memory"):
    import os
    import stat
    import time

    from yemu import paths

    folder = paths.captures_dir() / f"{aid}-{kind}"
    folder.mkdir(parents=True, exist_ok=True)
    dump = folder / memory_forensics.DUMP_NAME
    dump.write_bytes(b"\0" * size)
    os.chmod(dump, stat.S_IREAD)
    then = time.time() - age_days * 86400
    os.utime(dump, (then, then))
    os.utime(folder, (then, then))
    return folder


def test_cleanup_deletes_old_dumps_and_leaves_new_ones():
    old, recent, busy = _dump(1, 10), _dump(2, 3), _dump(3, 0)
    assert memory_forensics.dump_usage() == (3, 3000)
    assert memory_forensics.auto_cleanup({"cleanup": "manual", "cleanup_days": 7}) == (0, 0)
    assert memory_forensics.auto_cleanup({"cleanup": "auto", "cleanup_days": 7}) == (1, 1000)
    assert not old.exists() and recent.exists()
    assert memory_forensics.cleanup(None) == (1, 1000)  # all, except one a run may still be using
    assert busy.exists() and not recent.exists()


def test_process_dumps_are_cleaned_up_too():
    from yemu import paths

    regions = _dump(6, 10, kind="dumps")
    other = paths.captures_dir() / "6-diskdiff.tsv"
    other.write_text("kept", encoding="utf-8")
    assert memory_forensics.auto_cleanup({"cleanup": "auto", "cleanup_days": 7}) == (1, 1000)
    assert not regions.exists() and other.exists()  # the run's other captures stay


def test_the_cli_cleans_up(capsys):
    from yemu import cli

    _dump(4, 30)
    _dump(5, 2)
    assert cli.main(["cleanup", "--older-than", "10"]) == 0
    out = capsys.readouterr().out
    assert "Deleted 1 of 2 (memory dumps older than 10 days)" in out and "Automatic cleanup is on" in out
    cli.main(["cleanup", "--all"])
    assert memory_forensics.dump_usage()[0] == 0


@pytest.mark.parametrize("line", ['cleanup = "sometimes"', "cleanup_days = 0"])
def test_a_bad_cleanup_setting_is_refused(line):
    from yemu import config as yemu_config

    cfg = yemu_config.load()
    path = yemu_config.save(cfg)
    text = path.read_text(encoding="utf-8")
    key = line.split(" =")[0]
    old = next(row for row in text.splitlines() if row.startswith(f"{key} ="))
    path.write_text(text.replace(old, line), encoding="utf-8")
    with pytest.raises(yemu_config.ConfigError, match=rf"\[memory\]\.{key}"):
        yemu_config.load()


def test_a_dump_deleted_while_counting_is_left_out(monkeypatch):
    from yemu import paths
    from yemu.core import memory_forensics

    kept, gone = paths.captures_dir() / "1-memory", paths.captures_dir() / "2-memory"
    kept.mkdir(parents=True)
    (kept / "memory.elf").write_bytes(b"x" * 10)
    monkeypatch.setattr(memory_forensics, "dump_folders", lambda: [kept, gone])
    assert memory_forensics.dump_usage() == (1, 10)
    assert memory_forensics.cleanup(busy_seconds=-60) == (1, 10)


@pytest.mark.asyncio
async def test_what_the_analyst_opened_in_a_session_is_not_scored_from_memory():
    import asyncio
    from types import SimpleNamespace

    from yemu.core.orchestrator import Orchestrator

    async def reasons(event):
        raw = asyncio.get_running_loop().create_future()
        raw.set_result({"rows": {"injected": LINUX["rows"]["injected"]}})
        run = SimpleNamespace(memory_task=raw, events=[event], memory_matches=[{"pid": "900"}], windows=None)
        findings = {"reasons": []}
        await Orchestrator._add_memory(SimpleNamespace(_notify_ui=lambda *a: None), run, findings)
        assert findings["memory"]["injected"]  # shown either way
        return findings["reasons"]

    assert await reasons({"pid": "900"})
    assert not await reasons({"pid": "900", "manual": True})


def test_volatility_keeps_the_users_own_packages(tmp_path, monkeypatch):
    """Its private APPDATA would hide what `pip install --user` installed on Windows."""
    import site

    seen = {}

    def run_program(argv, **kw):
        seen.update(kw["env"])
        raise isolate.ParserError("stop here")

    monkeypatch.setattr(isolate, "run_program", run_program)
    with pytest.raises(memory_forensics.ForensicsError):
        memory_forensics.run_plugin(["vol"], tmp_path / "dump", "x", tmp_path, tmp_path, 5, True, True)
    assert seen["PYTHONUSERBASE"] == site.getuserbase()


def test_later_plugins_reuse_what_the_first_worked_out_about_the_symbols(tmp_path, monkeypatch):
    seen = {}

    def run_plugin(command, dump, plugin, workdir, symbols, timeout, network, confine):
        cache = workdir / "cache"
        cache.mkdir(parents=True, exist_ok=True)
        seen[plugin] = sorted(f.name for f in cache.iterdir())
        for name in ("identifier.cache", "valid_isf.hashcache", "something-else"):
            (cache / name).write_text(plugin)
        return []

    monkeypatch.setattr(memory_forensics, "run_plugin", run_plugin)
    mcfg = {"timeout": 900}
    result = memory_forensics.analyse(["vol"], tmp_path / "memory.elf", "linux", None, mcfg, confine=False)
    assert not result["errors"] and len(seen) == len(memory_forensics.PLUGINS["linux"])
    assert seen.pop("linux.pslist.PsList") == []
    assert all(names == ["identifier.cache", "valid_isf.hashcache"] for names in seen.values())


def test_volatility_starts_without_the_slow_schema_check(monkeypatch):
    # jsonschema makes Volatility check the kernel's symbols against a schema: 3 minutes per plugin
    code = memory_forensics.VOLATILITY.replace("from volatility3.cli import main; main()", "import jsonschema")
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert "import of jsonschema halted" in done.stderr


def test_a_program_that_runs_too_long_is_named_not_quoted(tmp_path):
    with pytest.raises(isolate.ParserError) as e:
        isolate.run_program([sys.executable, "-c", "import time; time.sleep(30)"], workdir=tmp_path, timeout=2)
    assert "took longer than 2 s and was stopped" in str(e.value) and "sleep" not in str(e.value)
