import asyncio
import io
import struct

import pytest

from yemu.core import qemu_backend, reboot
from yemu.core.heuristics import analyse
from yemu.core.procmon import parse_procmon_csv
from yemu.core.vm_backend import GuestCommandError

SAMPLE = r"C:\yemu-1a2b3c4d\evil.bat"
HEADER = '"Time of Day","Process Name","PID","Operation","Path","Result","Detail"\n'
RUN_KEY = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\SvcHelper"


def _row(time, proc, pid, op, path, result="SUCCESS", detail=""):
    return ",".join(f'"{v}"' for v in (time, proc, pid, op, path, result, detail)) + "\n"


BEFORE = HEADER + "".join([
    _row("1:02:04 PM", "cmd.exe", "4242", "Process Start", "",
         detail=f"Parent PID: 77, Command line: cmd /c {SAMPLE}"),
    _row("1:02:05 PM", "cmd.exe", "4242", "CreateFile", r"C:\Users\analyst\AppData\Roaming\svchelper.bat",
         detail="Desired Access: Generic Write, Disposition: Create, OpenResult: Created"),
    _row("1:02:06 PM", "cmd.exe", "4242", "RegSetValue", RUN_KEY,
         detail=r"Type: REG_SZ, Length: 80, Data: %APPDATA%\svchelper.bat"),
])  # fmt: skip
# after the restart: PIDs start again from small numbers, and Explorer (not the sample) starts the Run key
AFTER = HEADER + "".join([
    _row("1:05:00 PM", "svchost.exe", "4242", "Process Start", "",
         detail="Parent PID: 600, Command line: svchost -k x"),
    _row("1:05:10 PM", "cmd.exe", "3100", "Process Start", "",
         detail=r'Parent PID: 2900, Command line: C:\WINDOWS\system32\cmd.exe /c '
                r'""C:\Users\analyst\AppData\Roaming\svchelper.bat" "'),
    _row("1:05:11 PM", "cmd.exe", "3100", "CreateFile", r"C:\Users\Public\stage2.txt",
         detail="Desired Access: Generic Write, Disposition: Create, OpenResult: Created"),
])  # fmt: skip


def _before():
    return parse_procmon_csv(io.StringIO(BEFORE), SAMPLE)


def test_the_second_log_follows_what_the_sample_left_behind():
    roots = reboot.roots(_before(), SAMPLE)
    assert roots == ["evil.bat", "svchelper.bat"]
    after = parse_procmon_csv(io.StringIO(AFTER), SAMPLE, roots=roots, after_reboot=True)
    assert {e["pid"] for e in after} == {"r3100"}  # svchost's PID 4242 was the sample's before, not now
    assert all(e["after_reboot"] for e in after) and after[0]["ppid"] == "r2900"
    assert any(e["path"] == r"C:\Users\Public\stage2.txt" for e in after)


def test_a_reused_pid_is_not_the_samples():
    csv = HEADER + "".join([
        _row("1:02:04 PM", "cmd.exe", "4242", "Process Start", "",
             detail=f"Parent PID: 77, Command line: cmd /c {SAMPLE}"),
        _row("1:02:05 PM", "cmd.exe", "4242", "Process Exit", "", detail="Exit Status: 0"),
        # the guest agent got PID 4242 next and started YEMU's own PowerShell
        _row("1:02:09 PM", "qemu-ga.exe", "4242", "Process Create", r"C:\Windows\powershell.exe",
             detail="PID: 6000, Command line: powershell.exe -EncodedCommand AAAA"),
        _row("1:02:09 PM", "qemu-ga.exe", "4242", "CreateFile", r"C:\Users\Public\x.txt",
             detail="Desired Access: Generic Write, Disposition: Create, OpenResult: Created"),
    ])  # fmt: skip
    events = parse_procmon_csv(io.StringIO(csv), SAMPLE)
    assert [(e["process_name"], e["action"]) for e in events] == [("cmd.exe", "execute"), ("cmd.exe", "exit")]


def test_roots_skip_programs_windows_always_has():
    events = [
        {"type": "registry", "action": "set", "path": RUN_KEY, "data": r"rundll32.exe C:\x\payload.dll,Start"},
        {"type": "registry", "action": "set", "path": r"HKCU\Software\Noise", "data": "noise.exe"},
        {"type": "file", "action": "write", "path": r"C:\Users\analyst\AppData\Local\Temp\a.tmp"},
        {"type": "file", "action": "write", "path": r"C:\x\up.vbs", "result": "ACCESS DENIED"},
    ]
    assert reboot.roots(events, SAMPLE) == ["evil.bat", "payload.dll"]


def test_a_program_that_starts_again_after_the_reboot_is_a_strong_finding():
    roots = reboot.roots(_before(), SAMPLE)
    events = _before() + parse_procmon_csv(io.StringIO(AFTER), SAMPLE, roots=roots, after_reboot=True)
    found = analyse(events, kind="windows")
    texts = [r["text"] for r in found["reasons"] if r["kind"] == "chain"]
    assert any(t.startswith("Started again after the reboot:") and "svchelper.bat" in t for t in texts)
    assert found["strong_chains"] >= 1 and found["persistence_detected"]
    # without a restart nothing claims it survived one
    assert not any("after the reboot" in r["text"] for r in analyse(_before(), kind="windows")["reasons"])


def test_only_after_reboot_events_never_count_as_the_launch():
    # the log from before a restart the sample caused can be unreadable: the first process is still scored
    after = parse_procmon_csv(io.StringIO(AFTER), SAMPLE, roots=["svchelper.bat"], after_reboot=True)
    assert any("after the reboot" in r["text"] for r in analyse(after, kind="windows")["reasons"])


def _pcap(path, packets):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for p in packets:
            f.write(struct.pack("<IIII", 0, 0, len(p), len(p)) + p)


def test_captures_from_after_restarts_are_joined_in_order(tmp_path):
    base = tmp_path / "7.pcap"
    _pcap(base, [b"one"])
    _pcap(tmp_path / "7.pcap.part2", [b"three"])
    _pcap(tmp_path / "7.pcap.part1", [b"two"])
    (tmp_path / "7.pcap.partx").write_bytes(b"not ours")
    qemu_backend.join_capture(str(base))
    data = base.read_bytes()
    assert data.count(b"\xd4\xc3\xb2\xa1") == 1  # one global header
    assert data.index(b"one") < data.index(b"two") < data.index(b"three")
    assert sorted(p.name for p in tmp_path.iterdir()) == ["7.pcap", "7.pcap.partx"]
    qemu_backend.join_capture(str(base))  # nothing left to join: unchanged
    assert base.read_bytes() == data


@pytest.mark.asyncio
async def test_a_whpx_restart_keeps_the_relay_port_and_captures_into_a_part(tmp_path, monkeypatch):
    backend = qemu_backend.QemuBackend.__new__(qemu_backend.QemuBackend)
    backend._keep_relay = {}
    backend.logger = __import__("logging").getLogger("test")
    capture = str(tmp_path / "9.pcap")
    _pcap(capture, [b"before"])
    states = [{"capture": capture, "relay_port": 40123, "display": False}]
    started = []

    async def is_running(vm):
        return bool(started)

    async def start_vm(vm, display=False, capture=None, cable=None):
        started.append((capture, backend._keep_relay.get(vm)))
        states.append({"capture": capture, "relay_port": backend._keep_relay.pop(vm, None)})
        return True

    class Agent:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def ping(self):
            return True

    monkeypatch.setattr(backend, "_run_state", lambda vm: states[-1], raising=False)
    monkeypatch.setattr(backend, "_load", lambda vm: {"os_type": "windows"}, raising=False)
    monkeypatch.setattr(backend, "is_running", is_running, raising=False)
    monkeypatch.setattr(backend, "start_vm", start_vm, raising=False)
    monkeypatch.setattr(backend, "_agent", lambda vm, timeout=5: Agent(), raising=False)
    monkeypatch.setattr(backend, "restarts_on_reboot", lambda vm: True, raising=False)
    assert await backend.wait_for_guest_agent("win", timeout=10)
    assert started == [(capture + ".part1", 40123)]


class FakeWindows:
    def __init__(self, boots):
        self.boots, self.calls = list(boots), []

    async def boot_id(self):
        return self.boots.pop(0) if len(self.boots) > 1 else self.boots[0]

    async def stop_procmon(self):
        self.calls.append("stop_procmon")

    async def ps(self, script, timeout=60):
        self.calls.append(script)
        return ""

    async def wait_for_logon(self):
        self.calls.append("logon")

    async def start_procmon(self, backing):
        self.calls.append(("procmon", backing))

    async def restart_fakenet(self, *args):
        self.calls.append(("fakenet", args))
        return "ok"


class FakeRun:
    def __init__(self, boots):
        self.windows, self.guest_os, self.run_gui = FakeWindows(boots), "win", False
        self.boot_id, self.rebooted, self.trace = "100", False, r"C:\yemu-x\trace"
        self.clock_skew, self.guest_now, self.reboot_skew, self.reboot_now = 1.5, "before", 0.0, ""
        self.fakenet_start = (["203.0.113.1"], [80], "fakenet.py", "fakenet.json")


class FakeBackend:
    def __init__(self, up=True):
        self.up = up

    async def wait_for_guest_agent(self, vm, timeout=300):
        return self.up

    def guest_os(self, vm):
        return "windows"


class FakeOrch:
    def __init__(self, backend, reboot_on=True):
        self.vm_manager = backend
        self.config = {"analysis": {"reboot": reboot_on, "reboot_wait": 30}}
        self.notes = []

    def _notify_ui(self, msg, severity="INFO"):
        self.notes.append((msg, severity))

    async def _guest_clock(self, run):
        run.clock_skew, run.guest_now = -3.0, "after"


@pytest.fixture
def no_sleep(monkeypatch):
    real = asyncio.sleep

    async def fast(seconds):
        await real(0)

    monkeypatch.setattr(reboot.asyncio, "sleep", fast)


@pytest.mark.asyncio
async def test_a_restart_picks_monitoring_up_again(no_sleep):
    orch, run = FakeOrch(FakeBackend()), FakeRun(["100", "200"])
    await reboot.restart(orch, run)
    calls = run.windows.calls
    assert calls[0] == "stop_procmon" and calls[1].startswith("shutdown.exe /r")
    assert "logon" in calls and ("procmon", r"C:\yemu-x\trace-after-reboot.pml") in calls
    assert ("fakenet", run.fakenet_start) in calls
    assert run.rebooted and run.boot_id == "200"
    # the first log keeps the clock it was taken with; the second gets the one measured after the restart
    assert (run.clock_skew, run.guest_now) == (1.5, "before") and (run.reboot_skew, run.reboot_now) == (-3.0, "after")


@pytest.mark.asyncio
async def test_a_guest_that_never_comes_back_is_reported(no_sleep, monkeypatch):
    monkeypatch.setattr(reboot, "BACK_TIMEOUT", 0.05)
    orch, run = FakeOrch(FakeBackend(up=False)), FakeRun(["100"])
    await reboot.restart(orch, run)
    assert not run.rebooted and "did not come back" in orch.notes[-1][0]
    assert ("procmon", r"C:\yemu-x\trace-after-reboot.pml") not in run.windows.calls


@pytest.mark.asyncio
async def test_the_same_boot_is_not_a_restart(no_sleep):
    orch, run = FakeOrch(FakeBackend()), FakeRun(["100"])
    assert not await reboot.came_back(orch, run, timeout=0.05)


def test_restarts_are_only_for_automatic_windows_runs():
    orch, run = FakeOrch(FakeBackend()), FakeRun(["100"])
    assert reboot.wanted(orch, run) and reboot.extra_time(orch, run) == reboot.BACK_TIMEOUT + 30
    run.run_gui = True
    assert not reboot.wanted(orch, run) and reboot.extra_time(orch, run) == 0
    assert reboot.extra_time(FakeOrch(FakeBackend(), reboot_on=False), FakeRun(["1"])) == 0


@pytest.mark.asyncio
async def test_a_restart_the_sample_causes_is_followed(no_sleep, monkeypatch):
    from yemu.core.windows_guest import WindowsGuest

    orch, run = FakeOrch(FakeBackend()), FakeRun(["100", "200"])
    run.execution_wait, run.launched = 60, asyncio.get_running_loop().time()
    guest = WindowsGuest(orch, run)
    for name in ("wait_for_logon", "start_procmon", "restart_fakenet"):
        monkeypatch.setattr(guest, name, getattr(run.windows, name))
    run.windows = guest
    ids = iter(["200"])

    async def boot_id():
        return next(ids, "200")

    async def tree_pids():
        raise GuestCommandError("the agent went away")

    monkeypatch.setattr(guest, "boot_id", boot_id)
    monkeypatch.setattr(guest, "tree_pids", tree_pids)
    await guest.wait_for_exit()
    assert run.rebooted and any("The sample restarted Windows" in n for n, _ in orch.notes)
