import io
import json
import os
import subprocess
import sys
import tarfile
import textwrap

import pytest

from yemu.core import isolate

PROBE = textwrap.dedent(
    """
    import os, subprocess, sys
    from yemu.core import isolate

    def probe(args):
        def run():
            out = {}
            try:
                with open(args["write"], "w") as f:
                    f.write("x")
                out["write"] = "allowed"
            except OSError:
                out["write"] = "blocked"
            try:
                subprocess.run([sys.executable, "-c", "pass"], check=True)
                out["child"] = "allowed"
            except (OSError, subprocess.SubprocessError):
                out["child"] = "blocked"
            try:
                hog = bytearray(args["alloc_mb"] << 20)
                out["memory"] = "allowed" if hog else "allowed"
            except MemoryError:
                out["memory"] = "blocked"
            return out
        return run

    isolate.TASKS["probe"] = probe
    sys.exit(isolate.worker_main(sys.argv[1:]))
    """
)


def _probe(tmp_path, memory_mb=256, alloc_mb=1024):
    target = tmp_path / "probe-target"  # the user's own temp folder: writable before the lockdown
    request, result = tmp_path / "request.json", tmp_path / "result.json"
    request.write_text(
        json.dumps(
            {
                "task": "probe",
                "args": {"write": str(target), "alloc_mb": alloc_mb},
                "memory_mb": memory_mb,
                "cpu_seconds": 60,
            }
        )
    )
    subprocess.run([sys.executable, "-c", PROBE, str(request), str(result)], timeout=120, check=True)
    return json.loads(result.read_text()), target


def test_worker_locks_itself_down_before_parsing(tmp_path):
    reply, target = _probe(tmp_path)
    assert reply["ok"], reply
    assert reply["result"] == {"write": "blocked", "child": "blocked", "memory": "blocked"}
    assert not target.exists()
    expected = {"memory", "no-children"} | ({"low-integrity"} if os.name == "nt" else {"no-new-files"})
    assert expected <= set(reply["lockdown"])


def _strace_archive(path, logs):
    with tarfile.open(path, "w:gz") as t:
        for name, text in logs.items():
            data = text.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))


LINE = '1700000000.000001 execve("/bin/curl", ["curl", "http://x"], 0x0 /* 1 vars */) = 0\n'


def test_isolated_and_inline_parsing_agree(tmp_path):
    archive = tmp_path / "s.tgz"
    _strace_archive(archive, {"strace.42": LINE, "../evil": LINE})
    result, lockdown = isolate.run("strace", {"archive": str(archive)})
    assert result == isolate.run_inline("strace", {"archive": str(archive)})
    assert result["logs"] == 1 and result["events"][0]["path"] == "/bin/curl"
    assert "memory" in lockdown


def test_yara_scan_in_the_worker(tmp_path):
    yara = pytest.importorskip("yara")
    rules = tmp_path / "rules.yarc"
    yara.compile(source='rule Evil { strings: $a = "evil" condition: $a }').save(str(rules))
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"xx evil xx")
    matches, _ = isolate.run("yara_scan", {"rules": str(rules), "target": str(sample)})
    assert [m["rule"] for m in matches] == ["Evil"]
    assert matches[0]["strings"][0]["printable"] == "evil"


def test_worker_failures_become_parser_errors(tmp_path, monkeypatch):
    with pytest.raises(isolate.ParserError, match="FileNotFoundError"):
        isolate.run("pcap", {"path": str(tmp_path / "missing.pcap")})
    # a worker that hangs is stopped at the timeout
    monkeypatch.setattr(isolate, "_worker_command", lambda: [sys.executable, "-c", "import time; time.sleep(30)"])
    with pytest.raises(isolate.ParserError, match="longer than 1 s"):
        isolate.run("pcap", {"path": "x"}, timeout=1)
    # one that dies without writing a result
    monkeypatch.setattr(isolate, "_worker_command", lambda: [sys.executable, "-c", "raise SystemExit(3)"])
    with pytest.raises(isolate.ParserError, match="exit code 3"):
        isolate.run("pcap", {"path": "x"})
    # and anything it writes is read as JSON data only
    monkeypatch.setattr(
        isolate,
        "_worker_command",
        lambda: [sys.executable, "-c", "import sys; open(sys.argv[2], 'w').write('[1, 2]')"],
    )
    with pytest.raises(isolate.ParserError):
        isolate.run("pcap", {"path": "x"})


HOLDER = textwrap.dedent(
    """
    import subprocess, sys, time
    # like a venv's python.exe on Windows: the real worker is a child, and it holds the result file open
    child = subprocess.Popen([sys.executable, "-c", HOLD, sys.argv[2], PIDS])
    time.sleep(60)
    """
)
HOLD = "import os, sys, time; f = open(sys.argv[1], 'a'); "
HOLD += "open(sys.argv[2], 'w').write(str(os.getpid())); time.sleep(60)"


def _alive(pid):
    if sys.platform == "win32":
        out = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True).stdout
        return str(pid) in out
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def test_a_timed_out_worker_is_stopped_with_everything_it_started(tmp_path, monkeypatch):
    import tempfile
    import time

    pids = tmp_path / "pid"
    script = f"HOLD = {HOLD!r}\nPIDS = {str(pids)!r}\n{HOLDER}"
    monkeypatch.setattr(isolate, "_worker_command", lambda: [sys.executable, "-c", script])
    folders = []
    real_mkdtemp = tempfile.mkdtemp
    monkeypatch.setattr(tempfile, "mkdtemp", lambda *a, **kw: folders.append(real_mkdtemp(*a, **kw)) or folders[-1])
    deadline = time.time() + 30
    with pytest.raises(isolate.ParserError, match="longer than 3 s"):  # not a PermissionError from the cleanup
        isolate.run("pcap", {"path": "x"}, timeout=3)
    assert pids.exists(), "the child never started"
    child = int(pids.read_text())
    while _alive(child) and time.time() < deadline:
        time.sleep(0.2)
    assert not _alive(child)
    assert not os.path.exists(folders[0])


def test_frozen_builds_run_the_console_executable(monkeypatch):
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(
        sys, "executable", os.path.join("opt", "yemu", "yemu-gui.exe" if os.name == "nt" else "yemu-gui")
    )
    cmd = isolate._worker_command()
    assert os.path.basename(cmd[0]) == ("yemu.exe" if os.name == "nt" else "yemu")
    assert cmd[1] == isolate.WORKER_FLAG


def test_pcap_and_procmon_in_the_worker(tmp_path):
    # both parse lazily (scapy dissects layers, csv reads rows): nothing may need a new file after the lockdown
    scapy_all = pytest.importorskip("scapy.all")
    pcap = tmp_path / "c.pcap"
    ip = scapy_all.IP(src="10.0.2.15", dst="203.0.113.7")
    packets = [
        ip / scapy_all.TCP(dport=443) / scapy_all.Raw(b"x" * 100),
        ip / scapy_all.UDP(dport=53) / scapy_all.DNS(rd=1, qd=scapy_all.DNSQR(qname="evil.example")),
    ]
    scapy_all.wrpcap(str(pcap), packets)
    iocs, _ = isolate.run("pcap", {"path": str(pcap)})
    assert iocs == [["domain", "evil.example"], ["ip", "203.0.113.7"]]

    import zipfile

    from tests.test_windows import CSV, SAMPLE

    archive = tmp_path / "procmon.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("log.csv", "﻿" + CSV)
    args = {"zip": str(archive), "sample": SAMPLE, "day": "2026-12-04T00:00:00"}
    events, _ = isolate.run("procmon", args)
    assert events and events == json.loads(json.dumps(isolate.run_inline("procmon", args)))
