import asyncio
import json
import threading
import time

import pytest
import pytest_asyncio

from yemu import config as yemu_config
from yemu.core import heuristics, isolate
from yemu.core.behaviour_monitor import BehaviourMonitor
from yemu.core.orchestrator import Orchestrator
from yemu.core.vm_manager import MockVMManager
from yemu.core.yara_engine import YaraEngine
from yemu.storage.db import Database


class RecordingMock(MockVMManager):
    """Mock backend that records every guest command and can be told to misbehave."""

    def __init__(self, fail_revert=False, hang_exec=False, listing=None):
        super().__init__()
        self.commands = []
        self.stopped = 0
        self.fail_revert = fail_revert
        self.hang_exec = hang_exec
        self.listing = listing

    async def revert_to_snapshot(self, vm_name, snapshot_name="clean-baseline"):
        if self.fail_revert:
            raise RuntimeError("snapshot missing")
        return True

    async def stop_vm(self, vm_name):
        self.stopped += 1
        return True

    async def run_command(self, vm_name, command, shell="/bin/sh", timeout=60):
        self.commands.append(command)
        if self.hang_exec and "strace -ff" in command:
            await asyncio.sleep(3600)
        if self.listing is not None and command.startswith("ls -1 "):
            return self.listing
        return await super().run_command(vm_name, command, shell, timeout)


@pytest_asyncio.fixture
async def db(tmp_path):
    database = Database(tmp_path / "t.db")
    await database.connect()
    yield database
    await database.close()


def _cfg(**analysis):
    cfg = yemu_config.load()
    cfg["analysis"].update(execution_wait=0, **analysis)
    return cfg


def _sample(tmp_path, data=b"#!/bin/sh\necho hi\n"):
    p = tmp_path / "my sample;$(reboot).sh"
    p.write_bytes(data)
    return str(p)


@pytest.mark.asyncio
async def test_failed_revert_aborts_before_execution(db, tmp_path):
    vm = RecordingMock(fail_revert=True)
    aid = await Orchestrator(db, vm_manager=vm, config=_cfg()).run_analysis(_sample(tmp_path), guest_os="mock-ubuntu")
    details = await db.get_analysis_details(aid)
    assert details["status"] == "failed" and "revert" in details["error"]
    assert not any("strace" in c for c in vm.commands), "sample must not run on an unreverted VM"
    assert vm.stopped >= 1


@pytest.mark.asyncio
async def test_oversized_sample_rejected(db, tmp_path):
    vm = RecordingMock()
    big = _sample(tmp_path, b"x" * (2 * 1024 * 1024))
    assert await Orchestrator(db, vm_manager=vm, config=_cfg(max_sample_mb=1)).run_analysis(big) is None
    assert vm.commands == []


@pytest.mark.asyncio
async def test_timeout_marks_status_and_powers_off(db, tmp_path):
    vm = RecordingMock(hang_exec=True)
    aid = await Orchestrator(db, vm_manager=vm, config=_cfg(timeout=1)).run_analysis(
        _sample(tmp_path), guest_os="mock-ubuntu"
    )
    details = await db.get_analysis_details(aid)
    assert details["status"] == "timeout"
    assert vm.stopped >= 1


@pytest.mark.asyncio
async def test_cpu_stages_run_off_the_event_loop(db, tmp_path, monkeypatch):
    threads = {}

    def record(owner, name):
        original = getattr(owner, name)

        def wrapper(*args, **kwargs):
            threads.setdefault(name, set()).add(threading.get_ident())
            return original(*args, **kwargs)

        monkeypatch.setattr(owner, name, wrapper)

    record(BehaviourMonitor, "parse_strace")
    record(heuristics, "analyse")
    record(isolate, "run_inline")
    record(YaraEngine, "__init__")
    # inline parsing (isolate_parsers off) still runs in a thread; isolated parsing runs in another process
    aid = await Orchestrator(db, vm_manager=RecordingMock(), config=_cfg(isolate_parsers=False)).run_analysis(
        _sample(tmp_path), guest_os="mock-ubuntu", run_pcap=True
    )
    assert (await db.get_analysis_details(aid))["status"] == "completed"
    assert set(threads) == {"parse_strace", "analyse", "run_inline", "__init__"}
    loop_thread = threading.get_ident()
    assert not any(loop_thread in idents for idents in threads.values()), threads


@pytest.mark.asyncio
async def test_timeout_fires_while_strace_parsing_is_busy(db, tmp_path, monkeypatch):
    monkeypatch.setattr(BehaviourMonitor, "parse_strace", lambda self, lines, pid=None: time.sleep(8) or [])
    vm = RecordingMock(listing="strace.1234")  # one log, so the abandoned worker is busy for 8 s, not 16
    start = time.monotonic()
    aid = await Orchestrator(db, vm_manager=vm, config=_cfg(timeout=1, isolate_parsers=False)).run_analysis(
        _sample(tmp_path), guest_os="mock-ubuntu"
    )
    # well under the parse's 8 s, with room for a slow CI runner
    assert time.monotonic() - start < 6
    assert (await db.get_analysis_details(aid))["status"] == "timeout"
    assert vm.stopped >= 1


@pytest.mark.asyncio
async def test_guest_paths_are_quoted_and_listing_is_filtered(db, tmp_path):
    hostile = "strace.1234\nstrace.1;rm -rf /\n$(id)\nstrace.99x"
    vm = RecordingMock(listing=hostile)
    aid = await Orchestrator(db, vm_manager=vm, config=_cfg()).run_analysis(_sample(tmp_path), guest_os="mock-ubuntu")
    scans = [c for c in vm.commands if "yara -C" in c]  # the memory scan only takes PIDs from strace.<pid> names
    assert len(scans) == 1 and scans[0].split(" 2>")[0].endswith(" 1234")
    assert not any("rm -rf" in c or "$(id)" in c for c in vm.commands)
    # the sample's odd file name is sanitised in the guest path
    assert not any("$(reboot)" in c for c in vm.commands)
    assert (await db.get_analysis_details(aid))["status"] == "completed"


@pytest.mark.asyncio
async def test_completed_run_records_scoring_reasons(db, tmp_path):
    aid = await Orchestrator(db, vm_manager=RecordingMock(), config=_cfg()).run_analysis(
        _sample(tmp_path), guest_os="mock-ubuntu"
    )
    details = await db.get_analysis_details(aid)
    assert details["status"] == "completed"
    scoring = json.loads(details["scoring"])
    kinds = {r["kind"] for r in scoring["findings"]["reasons"]}
    assert "persistence" in kinds  # mock writes /etc/cron.d/updater
    assert scoring["findings"]["persistence_detected"] is True


def test_heuristics():
    events = [
        {"type": "file", "action": "open", "path": "/usr/lib/libc.so.6", "raw": "openat(..., O_RDONLY)"},
        {"type": "file", "action": "open", "path": "/etc/shadow", "raw": "openat(..., O_RDONLY)"},
        {"type": "file", "action": "open", "path": "/root/.bashrc", "raw": "openat(..., O_WRONLY|O_APPEND)"},
        {"type": "process", "action": "execute", "path": "/usr/bin/wget", "cmdline": "wget http://x", "ppid": "1"},
        {"type": "network", "action": "connect", "dst_ip": "8.8.8.8", "dst_port": "53", "process_name": "x"},
        {"type": "network", "action": "connect", "dst_ip": "127.0.0.53", "dst_port": "53", "process_name": "x"},
        {"type": "network", "action": "connect", "dst_ip": "192.168.1.5", "dst_port": "80", "process_name": "x"},
    ]
    f = heuristics.analyse(events)
    assert f["network_alerts"] == 1  # only the public address counts
    assert f["persistence_detected"] is True
    assert f["syscall_alerts"] == 2  # shadow, wget (bashrc is persistence, scored on its own); a library open is not
    assert heuristics.analyse([e for e in events[:1]])["syscall_alerts"] == 0


def test_strace_archive_only_yields_plain_strace_logs(tmp_path):
    import io
    import tarfile

    from yemu.core.stages.tracing import _read_strace_archive

    path = tmp_path / "s.tgz"
    with tarfile.open(path, "w:gz") as tar:
        for name in ("strace.20", "strace.3", "../strace.4", "strace.5;rm", "sub/strace.6", "notes"):
            data = f"log {name}".encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        link = tarfile.TarInfo("strace.7")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
        tar.addfile(link)
    assert _read_strace_archive(str(path)) == [("log strace.3", "3"), ("log strace.20", "20")]


class ExposedMock(RecordingMock):
    def __init__(self, reaches_host):
        super().__init__()
        self.nat_reaches_host = reaches_host

    async def find_internet_facing_networks(self, vm_name):
        return ["NAT"]


@pytest.mark.parametrize("reaches_host, allow, runs", [(True, True, False), (False, False, False), (False, True, True)])
@pytest.mark.asyncio
async def test_non_isolated_vm_is_refused(db, tmp_path, reaches_host, allow, runs):
    vm = ExposedMock(reaches_host)
    cfg = _cfg()
    cfg["network"]["allow_internet"] = allow
    aid = await Orchestrator(db, vm_manager=vm, config=cfg).run_analysis(_sample(tmp_path), guest_os="mock-ubuntu")
    ran = any("strace -ff" in c for c in vm.commands)
    assert ran == runs
    if not runs:
        assert (await db.get_analysis_details(aid))["status"] == "failed"


@pytest.mark.asyncio
async def test_busy_vm_is_refused(db, tmp_path):
    from yemu.core.vm_backend import lock_vm

    held = lock_vm("mock-ubuntu")
    assert held is not None and lock_vm("mock-ubuntu") is None
    vm = RecordingMock()
    try:
        assert (
            await Orchestrator(db, vm_manager=vm, config=_cfg()).run_analysis(_sample(tmp_path), "mock-ubuntu") is None
        )
    finally:
        held.close()
    assert not vm.commands
    assert lock_vm("mock-ubuntu") is not None  # released, so the next run can take it


@pytest.mark.asyncio
async def test_cancelled_run_is_marked_interrupted(db, tmp_path):
    vm = RecordingMock(hang_exec=True)
    task = asyncio.create_task(
        Orchestrator(db, vm_manager=vm, config=_cfg()).run_analysis(_sample(tmp_path), guest_os="mock-ubuntu")
    )
    while not any("strace -ff" in c for c in vm.commands):
        await asyncio.sleep(0.01)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    (latest,) = await db.get_recent_analyses(limit=1)
    assert latest["status"] == "interrupted" and vm.stopped >= 1


@pytest.mark.parametrize("as_root", [False, True])
@pytest.mark.asyncio
async def test_sample_runs_as_analyst_unless_configured(db, tmp_path, as_root):
    vm = RecordingMock()
    cfg = _cfg(run_as_root=as_root)
    await Orchestrator(db, vm_manager=vm, config=cfg).run_analysis(_sample(tmp_path), guest_os="mock-ubuntu")
    (launch,) = [c for c in vm.commands if "strace -ff" in c]
    assert ("-u analyst" in launch) is not as_root
    # the analyst's sudo is taken away before anything of the sample's reaches the guest
    (setup,) = [c for c in vm.commands if "mkdir -p -m 700" in c]
    assert ("rm -f /etc/sudoers.d/90-cloud-init-users" in setup) is not as_root


@pytest.mark.asyncio
async def test_parsers_run_in_a_locked_down_worker(db, tmp_path, monkeypatch):
    calls = []
    real = isolate.run

    def spy(task, args, **kw):
        result, lockdown = real(task, args, **kw)
        calls.append((task, lockdown))
        return result, lockdown

    monkeypatch.setattr(isolate, "run", spy)
    aid = await Orchestrator(db, vm_manager=RecordingMock(), config=_cfg()).run_analysis(
        _sample(tmp_path, b"#!/bin/sh\nencrypt decrypt .locked\n"), guest_os="mock-ubuntu", run_pcap=True
    )
    details = await db.get_analysis_details(aid)
    assert details["status"] == "completed"
    assert {task for task, _ in calls} >= {"yara_scan", "strace"}
    assert all("memory" in lockdown for _, lockdown in calls)


def test_no_size_limit_by_default_but_the_guest_must_have_room(tmp_path):
    from yemu import config as yemu_config
    from yemu.core.orchestrator import _Run
    from yemu.core.stages.common import AnalysisAborted, check_guest_space

    assert yemu_config.load()["analysis"]["max_sample_mb"] == 1024
    run = _Run(_sample(tmp_path, b"x"), "vm", "clean-baseline", False, False)
    run.size = 3 << 30
    check_guest_space(run, None)  # the guest didn't say: go ahead (the copy itself fails if it can't fit)
    check_guest_space(run, 4 << 30)
    with pytest.raises(AnalysisAborted, match="bigger disk"):
        check_guest_space(run, 3 << 30)  # fits, but leaves no room for the run's logs


def test_yara_scans_empty_and_mapped_files(tmp_path):
    import yara

    from yemu.core import isolate

    rules = tmp_path / "r.yarc"
    yara.compile(source='rule t { strings: $a = "needle" condition: $a or filesize == 0 }').save(str(rules))
    empty, big = tmp_path / "empty", tmp_path / "big"
    empty.write_bytes(b"")
    big.write_bytes(b"\0" * (8 << 20) + b"needle")
    for target in (empty, big):
        result, _ = isolate.run("yara_scan", {"rules": str(rules), "target": str(target)}, memory_mb=64 + 8)
        assert [m["rule"] for m in result] == ["t"]


@pytest.mark.asyncio
async def test_a_run_with_a_lost_trace_is_not_completed(db, tmp_path):
    class Unreachable(RecordingMock):
        async def pull_file(self, vm_name, guest_path, local_path, max_bytes=None):
            return False

    orch = Orchestrator(db, vm_manager=Unreachable(), config=_cfg())
    aid = await orch.run_analysis(_sample(tmp_path, b"#!/bin/sh\necho hi\n"))
    details = await db.get_analysis_details(aid)
    assert details["status"] == "failed" and "could not be recorded" in details["error"]
