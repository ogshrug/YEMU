"""Regression tests for the 2026-12 audit: each one is something a sample, a guest or a server could have used."""

import io
import json
import os
import stat
import subprocess
import sys
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from yemu import config
from yemu.core import archives, behaviour_monitor, ebpf_trace, isolate, programs, updates, url_fetch, yara_sync
from yemu.core.qga import AgentError, GuestAgent
from yemu.core.stages.network import fakenet_rows

EXE = ".exe" if os.name == "nt" else ""


def _program(folder, name):
    folder.mkdir(exist_ok=True)
    path = folder / (name + EXE)
    path.write_bytes(b"")
    path.chmod(0o755)
    return path


def test_programs_are_never_taken_from_the_current_folder(tmp_path, monkeypatch):
    _program(tmp_path / "samples", "vol")
    monkeypatch.chdir(tmp_path / "samples")
    monkeypatch.delenv("NoDefaultCurrentDirectoryInExePath", raising=False)
    for path in ("", ".", os.pathsep, os.pathsep.join([".", "relative"])):
        monkeypatch.setenv("PATH", path)
        assert programs.which("vol") is None
    assert programs.which(os.path.join(".", "vol" + EXE)) is None
    real = _program(tmp_path / "bin", "vol")
    monkeypatch.setenv("PATH", os.pathsep.join([".", str(tmp_path / "bin")]))
    assert programs.which("vol") == str(real)
    assert programs.which(str(real)) == str(real)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows' own tools")
def test_windows_tools_are_started_by_full_path():
    for tool in ("taskkill", "icacls"):
        assert os.path.isfile(programs.system(tool)) and os.path.isabs(programs.system(tool))


def test_no_module_starts_a_program_by_bare_name_on_windows():
    import re

    from yemu import paths

    for f in paths.PACKAGE_DIR.rglob("*.py"):
        text = f.read_text(encoding="utf-8")
        assert not re.search(r"shutil\.which|\[\"(taskkill|icacls)\"", text), f


def test_the_stream_worker_starts_in_an_empty_private_folder(monkeypatch):
    import asyncio

    async def go():
        s = isolate.Stream("ebpf_live")
        await s.feed({"lines": []})
        folder = s.folder
        assert os.path.basename(folder).startswith("yemu-stream-") and os.listdir(folder) == []
        await s.close()
        return folder

    assert not os.path.exists(asyncio.run(go()))


def test_synced_rules_cannot_include_files(tmp_path, monkeypatch):
    pytest.importorskip("yara")
    secret = tmp_path / "other.yar"
    secret.write_text("rule other { condition: true }", encoding="utf-8")
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as z:
        z.writestr("top/good.yar", "rule good { condition: true }")
        z.writestr("top/bad.yar", f'include "{secret.as_posix()}"\nrule bad {{ condition: true }}')
    sync = yara_sync.YaraRuleSync("https://github.com/o/r", rules_dir=str(tmp_path / "rules"))
    monkeypatch.setattr(sync, "latest_version", lambda: "abc")
    monkeypatch.setattr(sync, "_download", lambda *_: data)
    manifest = sync.sync()
    assert manifest["file_count"] == 1
    assert [s["file"] for s in manifest["skipped_files"]] == ["top/bad.yar"]


def test_a_rule_set_is_capped_unpacked(tmp_path, monkeypatch):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as z:
        for i in range(3):
            z.writestr(f"top/{i}.yar", f"rule r{i} {{ condition: true }}")
    sync = yara_sync.YaraRuleSync("https://github.com/o/r", rules_dir=str(tmp_path / "rules"))
    monkeypatch.setattr(sync, "latest_version", lambda: "abc")
    monkeypatch.setattr(sync, "_download", lambda *_: data)
    monkeypatch.setattr(yara_sync, "MAX_SET_BYTES", 60)
    manifest = sync.sync()
    assert manifest["file_count"] == 2 and "unpacked" in manifest["skipped_files"][0]["error"]


def test_an_older_signed_build_is_not_an_update(tmp_path):
    old = "YEMU-0.7.0-windows-x64-setup.exe"
    release = {"version": "0.9.0", "tag": "v0.9.0", "assets": {old: "https://dl/x", "SHA256SUMS.txt": "https://dl/s"}}
    with pytest.raises(updates.UpdateError, match="not version 0.9.0"):
        updates.download_update(release, old, tmp_path)


@pytest.mark.parametrize(
    "address", ["64:ff9b::7f00:1", "64:ff9b::a00:1", "::7f00:1", "::ffff:127.0.0.1", "2002:7f00:1::"]
)
def test_private_ipv4_inside_ipv6_is_refused(address):
    with pytest.raises(url_fetch.FetchError, match="private"):
        url_fetch._addresses(address, 80, False)


def test_a_server_that_drips_is_cut_off(monkeypatch):
    done = threading.Event()

    class Drip(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "100000")
            self.end_headers()
            try:
                while not done.wait(0.1):
                    self.wfile.write(b"x")
            except OSError:
                pass

        def log_message(self, *_):
            pass

    server = HTTPServer(("127.0.0.1", 0), Drip)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(url_fetch, "MAX_FETCH_SECONDS", 1)
    try:
        with pytest.raises(url_fetch.FetchError, match="took longer than 1 s"):
            url_fetch.fetch(f"http://127.0.0.1:{server.server_port}/", {"allow_private": True, "timeout": 5})
    finally:
        done.set()
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("name", ["NUL", "con.exe", "aux.tar.gz", "COM1.dll", "lpt9"])
def test_device_names_get_a_prefix(name):
    assert archives.safe_name(name) == f"_{name}"


def test_ordinary_names_that_start_like_devices_stay():
    for name in ("console.exe", "null.bin", "com10.exe", "auxiliary.dll"):
        assert archives.safe_name(name) == name


def test_a_bad_line_in_the_fakenet_log_costs_that_line_only():
    rows = fakenet_rows(
        ['{"time": 5, "kind": "dns"}\n', '{"time": 6, "ki', "[1]", '{"time": "x", "kind": "tcp"}', "[" * 99999]
    )
    assert [r["kind"] for r in rows] == ["dns", "tcp"] and rows[1]["time"] == 0


def test_crafted_trace_records_do_not_stop_the_parsers():
    huge = "9" * 5000
    lines = [
        json.dumps({"type": "printf", "data": f"R {huge} 1 1 1 1 1 1 :: x"}),
        json.dumps({"type": "lost_events", "data": {"events": "many"}}),
        json.dumps({"type": "printf", "data": "P 7 7 1 0 0 0 0 :: x"}),
    ]
    assert ebpf_trace.to_strace(lines)[1]["roots"] == [7]
    assert behaviour_monitor._unescape(r"a\xzz\9\x41") == b"axzz9A"


def test_hostile_agent_replies_are_agent_errors(tmp_path):
    import asyncio

    async def go(replies, call):
        async def serve(reader, writer):
            token = json.loads(await reader.readline())["arguments"]["id"]
            writer.write(b"\xff" + json.dumps({"return": token}).encode() + b"\n")
            for r in replies:
                await reader.readline()
                writer.write(r + b"\n")
            await reader.read()
            writer.close()

        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        try:
            async with GuestAgent("127.0.0.1", port, timeout=2) as qga:
                await call(qga)
        finally:
            server.close()

    for replies in (
        [b"[1]"],
        [b"nonsense"],
        [b'{"error": 3}'],
        [b'{"return": 3}'],
        [b'{"return": {"pid": 1}}', b'{"return": 4}'],
    ):
        with pytest.raises(AgentError):
            asyncio.run(go(replies, lambda qga: qga.exec("/bin/sh", [])))
    # chunks that never end and never bring anything
    empty = [b'{"return": 1}', b'{"return": {"count": 5, "buf-b64": ""}}', b'{"return": {}}']
    asyncio.run(go(empty, lambda qga: qga.read_file("/x", str(tmp_path / "out"))))


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_the_config_file_is_private(tmp_path):
    path = config.save(config.load(tmp_path / "none.toml"), tmp_path / "config.toml")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_saving_the_config_leaves_the_old_one_when_it_fails(tmp_path, monkeypatch):
    path = tmp_path / "config.toml"
    path.write_text("[ui]\n", encoding="utf-8")

    def fail(*_):
        raise OSError("disk full")

    monkeypatch.setattr(config.os, "replace", fail)
    with pytest.raises(OSError):
        config.save(config.load(tmp_path / "none.toml"), path)
    assert path.read_text(encoding="utf-8") == "[ui]\n" and os.listdir(tmp_path) == ["config.toml"]


def test_harden_keeps_bare_names_out_of_the_current_folder(tmp_path):
    code = (
        "import os; from yemu.core import programs; programs.harden(); "
        "print(os.environ.get('NoDefaultCurrentDirectoryInExePath'))"
    )
    env = {k: v for k, v in os.environ.items() if k != "NoDefaultCurrentDirectoryInExePath"}
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env, check=True).stdout
    assert out.strip() == ("1" if sys.platform == "win32" else "None")


def test_terminal_output_shows_control_characters():
    from yemu.core import terminal

    assert terminal.clean("\x1b]0;title\x07a\tb\n") == "\\x1b]0;title\\x07a\tb\n"
    assert terminal.clean("\r[1/2] a\rb") == "\r[1/2] a\\x0db"
    assert terminal.clean("invoice\u202efdp.exe caf\u00e9") == "invoice\\u202efdp.exe caf\u00e9"


def test_only_terminals_are_wrapped(monkeypatch):
    from yemu.core import terminal

    class Tty(io.StringIO):
        def isatty(self):
            return True

    out, err = Tty(), io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", err)
    terminal.protect()
    terminal.protect()  # wraps once
    print("\x1b[2J")
    assert out.getvalue() == "\\x1b[2J\n" and sys.stderr is err


def test_delete_removes_one_analysis_and_its_files():
    import asyncio
    from datetime import datetime

    from yemu import paths
    from yemu.core import removal
    from yemu.storage.db import Database

    async def go():
        db = Database()
        await db.connect()
        try:
            sample = await db.add_sample("a" * 64, "b" * 32, "x.exe", "PE", 3)
            one = await db.create_analysis(sample, datetime.now())
            two = await db.create_analysis(sample, datetime.now())
            for i in (one, two):
                await db.add_events(i, [("file", 0, "INFO", {"path": "/x"})])
                await db.set_features(i, [("domain", "x.example")])
            with pytest.raises(removal.RemovalError):
                await removal.delete_analysis(db, one)  # still running
            for i in (one, two):
                await db.update_analysis(i, status="completed")
            caps, reports = paths.captures_dir(), paths.reports_dir()
            (caps / f"{one}-dropped").mkdir()
            (caps / f"{one}-dropped" / "f").write_text("x")
            mine = [caps / f"{one}.pcap", reports / f"report_{one}.json"]
            others = [caps / f"{two}.pcap", caps / f"{one}{two}.pcap", caps / f"{one}{two}-strace.tgz"]
            for f in mine + others:
                f.write_text("x")
            assert await removal.delete_analysis(db, one)
            assert not any(f.exists() for f in mine) and not (caps / f"{one}-dropped").exists()
            assert all(f.exists() for f in others)
            assert not await db.get_analysis_details(one) and not await db.get_analysis_events(one)
            assert await db.get_analysis_details(two) and await db.get_analysis_events(two)
            assert not await removal.delete_analysis(db, one)
            assert await removal.delete_analysis(db, two)
            for table in ("samples", "events", "features"):
                assert not await db._rows(f"SELECT * FROM {table}")
        finally:
            await db.close()

    asyncio.run(go())


def test_a_kill_cancels_the_run_only_once():
    from types import SimpleNamespace

    from yemu.core.orchestrator import Orchestrator

    cancelled = []
    task = SimpleNamespace(done=lambda: False, cancel=lambda: cancelled.append(1))
    run = SimpleNamespace(killed=False, finish=SimpleNamespace(set=lambda: None), pipeline_task=task)
    orch = SimpleNamespace(run=run)
    Orchestrator._kill(orch)
    Orchestrator._kill(orch)
    assert cancelled == [1]
