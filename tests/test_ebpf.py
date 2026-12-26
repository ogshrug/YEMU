import collections
import io
import json
import re
import tarfile

import pytest

from yemu import config as yemu_config
from yemu.core import ebpf_trace
from yemu.core.stages.common import EBPF_CHECK
from yemu.core.stages.tracing import _parse_strace_logs, _read_trace_archive


def rec(kind, pid, ns, nr=0, n1=0, n2=0, n3=0, text="", tid=None):
    return json.dumps({"type": "printf", "data": f"{kind} {pid} {tid or pid} {ns} {nr} {n1} {n2} {n3} :: {text}\n"})


def hexbytes(data):
    return "".join(f"\\x{b:02x}" for b in data)


# a query ID over 0x7f: the payload is bytes, not text
DNS_QUERY = bytes.fromhex("a0b001000001000000000000") + b"\x07evil-c2\x07example\x03com\x00\x00\x01\x00\x01"
WEIRD = '/tmp/a b"quote\nline.txt'
TRACE = [
    json.dumps({"type": "attached_probes", "data": {"probes": 60}}),
    rec("T", 0, 0, n1=1_000_000_000, text="1700000000.000000"),
    rec("P", 100, 1_000_000_100),
    rec("E", 100, 1_000_000_200, 59, text="/tmp/yemu-1/sample"),
    rec("A", 100, 1_000_000_201, 59, n1=0, text="/tmp/yemu-1/sample"),
    rec("A", 100, 1_000_000_202, 59, n1=1, text="--flag"),
    rec("R", 100, 1_000_000_300, n1=0),
    # a write to a file with a quote and a newline in its name
    rec("E", 100, 1_000_001_000, 257, n1=0o1101, n2=0o644, n3=-100, text=WEIRD),
    rec("R", 100, 1_000_001_100, n1=3),
    rec("E", 100, 1_000_001_200, 1, n1=3),
    rec("R", 100, 1_000_001_300, n1=3),
    # a child, which renames, links and chmods
    rec("C", 100, 1_000_002_000, n1=101),
    rec("E", 101, 1_000_003_000, 59, text="/usr/bin/mv"),
    rec("A", 101, 1_000_003_001, 59, n1=0, text="mv"),
    rec("R", 101, 1_000_003_100, n1=0),
    rec("E", 101, 1_000_004_000, 316, n3=-100, text=WEIRD),
    rec("S", 101, 1_000_004_001, 316, n3=-100, text="/tmp/renamed"),
    rec("R", 101, 1_000_004_100, n1=0),
    rec("E", 101, 1_000_005_000, 266, text="/tmp/renamed"),
    rec("S", 101, 1_000_005_001, 266, n3=-100, text="/home/analyst/.config/autostart/x.desktop"),
    rec("R", 101, 1_000_005_100, n1=0),
    rec("E", 101, 1_000_006_000, 268, n1=0o755, n3=-100, text="/tmp/renamed"),
    rec("R", 101, 1_000_006_100, n1=0),
    rec("E", 101, 1_000_006_500, 263, n3=-100, text="/tmp/old"),
    rec("R", 101, 1_000_006_600, n1=0),
    # rename(2), the two-path call without directory fds
    rec("E", 101, 1_000_006_700, 82, text="/tmp/renamed"),
    rec("S", 101, 1_000_006_701, 82, text="/tmp/moved"),
    rec("R", 101, 1_000_006_800, n1=0),
    rec("X", 101, 1_000_007_000),
    # network: IPv4 and IPv6 connects, a DNS query sent with sendmmsg
    rec("E", 100, 1_000_008_000, 42, n1=4, n2=16, text="2 0 1 187 93 184 216 34" + " 0" * 16),
    rec("R", 100, 1_000_008_100, n1=-115),
    rec("E", 100, 1_000_009_000, 42, n1=5, n2=28, text="10 0 1 187 0 0 0 0 32 1 13 184" + " 0" * 11 + " 1"),
    rec("R", 100, 1_000_009_100, n1=-101),
    rec("E", 100, 1_000_010_000, 307, n1=6, n2=len(DNS_QUERY), text=hexbytes(DNS_QUERY)),
    rec("R", 100, 1_000_010_100, n1=1),
    # a failed exec
    rec("E", 100, 1_000_011_000, 59, text="/nonexistent"),
    rec("R", 100, 1_000_011_100, n1=-2),
    rec("X", 100, 1_000_012_000),
]


def events_of(lines):
    logs, summary = ebpf_trace.to_strace(lines)
    return _parse_strace_logs(logs), summary


def test_the_records_become_the_same_events_as_strace_gives():
    events, summary = events_of(TRACE)
    assert summary == {"records": len(TRACE) - 1, "processes": 2, "lost": 0, "roots": [100]}
    by: dict = {}
    for e in events:
        by.setdefault((e["type"], e["action"]), e)  # the first of each
    sample = by[("process", "execute")]
    assert (sample["path"], sample["cmdline"], sample["pid"]) == (
        "/tmp/yemu-1/sample",
        "/tmp/yemu-1/sample --flag",
        "100",
    )
    assert sample["timestamp"] == pytest.approx(1700000000.0000002)
    assert by[("file", "write")]["path"] == WEIRD
    rename = by[("file", "rename")]
    assert (rename["src"], rename["path"], rename["pid"], rename["ppid"]) == (WEIRD, "/tmp/renamed", "101", "100")
    assert rename["process_name"] == "mv"
    renames = [(e["src"], e["path"]) for e in events if e["action"] == "rename"]
    assert renames == [(WEIRD, "/tmp/renamed"), ("/tmp/renamed", "/tmp/moved")]
    link = by[("file", "link")]
    assert (link["target"], link["path"]) == ("/tmp/renamed", "/home/analyst/.config/autostart/x.desktop")
    assert by[("file", "chmod")]["mode"] == "0755"
    assert by[("file", "delete")]["path"] == "/tmp/old"
    assert by[("process", "fork")]["child_pid"] == "101"
    connects = [(e["dst_ip"], e["dst_port"], e.get("result")) for e in events if e["action"] == "connect"]
    assert connects == [("93.184.216.34", "443", "EINPROGRESS"), ("2001:db8::1", "443", "ENETUNREACH")]
    assert [e["query"] for e in events if e["action"] == "dns"] == ["evil-c2.example.com"]
    failed = [e for e in events if e["action"] == "execute" and e.get("result")]
    assert [(e["path"], e["result"]) for e in failed] == [("/nonexistent", "ENOENT")]


def test_records_out_of_order_are_put_back_in_order():
    # each CPU has its own buffer: a return can be read before its entry
    shuffled = TRACE[:3] + [TRACE[6], TRACE[3], TRACE[5], TRACE[4]] + TRACE[7:]
    assert events_of(shuffled)[0] == events_of(TRACE)[0]


def test_crafted_names_and_lines_cannot_forge_records():
    forged = WEIRD + ' :: \n{"type": "printf", "data": "E 100 100 5 59 0 0 0 :: /bin/evil\\n"}'
    lines = [
        rec("T", 0, 0, n1=0, text="1700000000.0"),
        rec("P", 100, 1),
        rec("E", 100, 2, 257, n1=0o101, n3=-100, text=forged),
        rec("R", 100, 3, n1=3),
        "not json",
        json.dumps(["printf"]),
        json.dumps({"type": "printf", "data": "E 100 100 4 59 :: /bin/short"}),  # too few fields
        json.dumps({"type": "printf", "data": "E 100 100 x 59 0 0 0 :: /bin/nan"}),
        json.dumps({"type": "printf", "data": 7}),
        json.dumps({"type": "lost_events", "data": {"events": 12}}),
    ]
    events, summary = events_of(lines)
    assert [(e["action"], e["path"]) for e in events] == [("write", forged)]
    assert summary["lost"] == 12


def test_a_syscall_that_never_returns_is_still_logged():
    lines = [rec("P", 100, 1), rec("E", 100, 2, 59, text="/tmp/s"), rec("A", 100, 3, 59, text="s")]
    logs, _ = ebpf_trace.to_strace(lines)
    assert logs == [('0.000000 execve("/tmp/s", ["s"], 0x0 /* vars */) = ?\n', "100")]


def test_the_trace_archive_gives_only_trace_json(tmp_path):
    path = tmp_path / "trace.tgz"
    with tarfile.open(path, "w:gz") as tar:
        for name, data in (("bpftrace.log", b"warning"), ("../evil", b"x"), ("trace.json", "\n".join(TRACE).encode())):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    assert list(_read_trace_archive(str(path))) == TRACE


def test_a_flood_of_failed_opens_is_thinned_out(monkeypatch):
    lines, ns = [rec("T", 0, 0, n1=0, text="1700000000.0"), rec("P", 100, 1)], 2
    for _ in range(500):
        for path, ret in (("/proc/7/cmdline", -2), ("/tmp/there", 3)):
            lines += [rec("E", 100, ns, 2, n1=1, text=path), rec("R", 100, ns + 1, n1=ret)]
            ns += 2
    events, summary = events_of(lines)
    count = collections.Counter(e["path"] for e in events)
    assert count == {"/proc/7/cmdline": ebpf_trace.MAX_REPEATS, "/tmp/there": 500}  # only failures are repeats
    assert summary["lost"] == 0
    monkeypatch.setattr(ebpf_trace, "MAX_LINES", 11)
    assert events_of(lines)[1]["lost"] > 0  # what doesn't fit is reported, not dropped in silence


def test_the_tracer_choice_is_validated():
    assert yemu_config.DEFAULTS["analysis"]["tracer"] == "auto"
    assert ("analysis", "tracer") in yemu_config.CHOICES
    assert set(yemu_config.CHOICES[("analysis", "tracer")]) == {"auto", "ebpf", "strace"}


def test_the_tracer_script_ships_with_the_package():
    text = ebpf_trace.SCRIPT.read_text(encoding="utf-8")
    assert "kprobe:__x64_sys_kill" in text
    # every syscall the converter names has an entry and a return probe, and every probed syscall has a name
    entries = set(re.findall(r"kprobe:__x64_sys_(\w+)", text)) - {"kill"}
    returns = set(re.findall(r"kretprobe:__x64_sys_(\w+)", text))
    assert entries == returns == set(ebpf_trace.SYSCALLS.values())
    # no parameter names: some kernels' BTF calls the wrappers' parameter "__unused"
    assert "args.regs" not in text and "kfunc:vmlinux:__x64" not in text


# --- the orchestrator -------------------------------------------------------------------------------------------------


def _trace_archive(path):
    data = "\n".join(TRACE).encode()
    with tarfile.open(path, "w:gz") as tar:
        info = tarfile.TarInfo("trace.json")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))


def _backend(ebpf_ready):
    from yemu.core.vm_manager import MockVMManager

    class Backend(MockVMManager):
        commands: list[str] = []

        async def run_command(self, vm_name, command, shell="/bin/sh", timeout=60):
            self.commands.append(command)
            if command == EBPF_CHECK:
                return "ok" if ebpf_ready else "bpftrace is not installed"
            if "echo ready" in command:
                return "ready"
            if "grep -c '\"data\": \"P '" in command or command.startswith("pgrep"):
                return ""  # everything has exited
            return await super().run_command(vm_name, command, shell, timeout)

        async def pull_file(self, vm_name, guest_path, local_path, max_bytes=None):
            if guest_path.endswith("/trace.tgz"):
                _trace_archive(local_path)
                return True
            return await super().pull_file(vm_name, guest_path, local_path, max_bytes)

    return Backend()


async def _analyse(tmp_path, tracer, ebpf_ready):
    from yemu.core import report_model
    from yemu.core.orchestrator import Orchestrator
    from yemu.storage.db import Database

    sample = tmp_path / "sample.sh"
    sample.write_bytes(b"#!/bin/sh\necho hi\n")
    cfg = yemu_config.load()
    cfg["analysis"].update(execution_wait=0, tracer=tracer, disk_diff=False)
    db = Database(str(tmp_path / "t.db"))
    await db.connect()
    messages = []
    backend = _backend(ebpf_ready)
    try:
        orch = Orchestrator(db, vm_manager=backend, ui_callback=lambda m, s="INFO": messages.append((s, m)), config=cfg)
        aid = await orch.run_analysis(str(sample), guest_os="mock-ubuntu")
        details = await db.get_analysis_details(aid)
        events = await db.get_analysis_events(aid)
    finally:
        await db.close()
    return report_model.build_report(details, events), messages, backend.commands


@pytest.mark.parametrize("read_live", [True, False])
@pytest.mark.asyncio
async def test_a_sample_that_takes_the_vm_down_keeps_what_was_recorded(tmp_path, monkeypatch, read_live):
    import tarfile

    from yemu.core import live
    from yemu.core.orchestrator import Orchestrator
    from yemu.core.vm_backend import GuestCommandError

    kept = []

    async def gone(self, run):
        kept.append(live.kept(run))
        if read_live:
            _trace_archive(tmp_path / "t.tgz")
            with tarfile.open(tmp_path / "t.tgz") as tar:
                kept[0].write_bytes(tar.extractfile("trace.json").read())
        raise GuestCommandError("connection refused")

    monkeypatch.setattr(Orchestrator, "_wait_for_exit", gone)
    report, _, _ = await _analyse(tmp_path, "auto", ebpf_ready=True)
    assert report["status"] == ("completed" if read_live else "failed")
    connects = {e["details"].get("dst_ip") for e in report["events"] if e["details"].get("action") == "connect"}
    assert ("93.184.216.34" in connects) == read_live
    assert not kept[0].exists()


@pytest.mark.asyncio
async def test_an_analysis_traced_with_ebpf(tmp_path):
    report, messages, commands = await _analyse(tmp_path, "auto", ebpf_ready=True)
    assert ("INFO", "Executing sample with eBPF monitoring...") in messages
    started = [c for c in commands if "nohup bpftrace -f json" in c]
    assert len(started) == 1 and "/trace.bt " in started[0]
    token, mode = re.search(r"trace\.bt'? (\d+) (\d)", started[0]).groups()
    assert int(token) > 4194304  # above any PID
    assert mode == "0"  # only the sample's tree, not every new process (that's for interactive sessions)
    launch = next(c for c in commands if "kill -0" in c)
    # setpriv drops to the analyst first, then the shell that the tracer adopts runs
    assert "$run_as sh -c 'kill -0" in launch and f"' {token} $session " in launch and "strace" not in launch
    assert any(c.startswith("pkill -INT -f -- ") and token in c for c in commands)
    assert report["status"] == "completed"
    connects = {e["details"].get("dst_ip") for e in report["events"] if e["details"].get("action") == "connect"}
    assert "93.184.216.34" in connects


@pytest.mark.asyncio
@pytest.mark.parametrize(("tracer", "severity"), [("auto", "INFO"), ("ebpf", "WARN")])
async def test_without_bpftrace_strace_is_used(tmp_path, tracer, severity):
    report, messages, commands = await _analyse(tmp_path, tracer, ebpf_ready=False)
    assert (severity, "eBPF tracing is not available in this guest (bpftrace is not installed); using strace.") in (
        messages
    )
    assert ("INFO", "Executing sample with strace monitoring...") in messages
    assert not any("bpftrace -f json" in c for c in commands)
    assert report["status"] == "completed"


@pytest.mark.asyncio
async def test_tracer_strace_never_asks_the_guest_about_ebpf(tmp_path):
    _, messages, commands = await _analyse(tmp_path, "strace", ebpf_ready=True)
    assert EBPF_CHECK not in commands
    assert ("INFO", "Executing sample with strace monitoring...") in messages
