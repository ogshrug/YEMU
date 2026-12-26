import io
import json
import os
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime

import pytest
import pytest_asyncio

from yemu import config as yemu_config
from yemu.core.heuristics import analyse
from yemu.core.orchestrator import Orchestrator
from yemu.core.procmon import parse_procmon_csv
from yemu.core.qemu_backend import QemuBackend
from yemu.core.vm_backend import POWERSHELL, GuestCommandError, shell_args
from yemu.core.vm_manager import MockVMManager
from yemu.core.vm_provisioner import VMProvisioner
from yemu.core.windows_guest import COMMON_PORTS, WindowsGuest, launch, pe_kind
from yemu.storage.db import Database

SAMPLE = r"C:\yemu-1a2b3c4d\evil.exe"
HEADER = '"Time of Day","Process Name","PID","Operation","Path","Result","Detail"\n'


def _row(time, proc, pid, op, path, result="SUCCESS", detail=""):
    return ",".join(f'"{v}"' for v in (time, proc, pid, op, path, result, detail)) + "\n"


CSV = HEADER + "".join(
    [
        _row("1:02:03.5000000 PM", "svchost.exe", "900", "RegSetValue", r"HKLM\Software\Noise", detail="Data: 1"),
        _row("1:02:04 PM", "evil.exe", "4242", "Process Start", "", detail=f"Parent PID: 77, Command line: {SAMPLE}"),
        _row("1:02:05 PM", "evil.exe", "4242", "CreateFile", r"C:\Users\analyst\AppData\Roaming\drop.exe",
             detail="Desired Access: Generic Write, Disposition: Create, OpenResult: Created"),
        _row("1:02:05 PM", "evil.exe", "4242", "WriteFile", r"C:\Users\analyst\AppData\Roaming\drop.exe"),
        _row("1:02:06 PM", "evil.exe", "4242", "RegSetValue",
             r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\updater", detail="Data: drop.exe"),
        _row("1:02:07 PM", "evil.exe", "4242", "Process Create", r"C:\Windows\System32\cmd.exe",
             detail="PID: 5000, Command line: cmd.exe /c vssadmin delete shadows /all"),
        _row("1:02:08 PM", "cmd.exe", "5000", "Process Start", "", detail="Parent PID: 4242, Command line: cmd"),
        _row("1:02:08 PM", "cmd.exe", "5000", "Process Create", r"C:\Windows\System32\vssadmin.exe",
             detail="PID: 5001, Command line: vssadmin delete shadows /all"),
        _row("1:02:09 PM", "evil.exe", "4242", "TCP Connect", "DESKTOP:49712 -> 45.33.32.156:4444"),
        _row("1:02:09 PM", "evil.exe", "4242", "TCP Connect", "DESKTOP:49713 -> 45.33.32.156:4444"),
        _row("1:02:10 PM", "evil.exe", "4242", "SetDispositionInformationFile",
             r"C:\Users\analyst\Documents\report.docx", detail="Delete: True"),
        _row("1:02:11 PM", "explorer.exe", "300", "SetDispositionInformationFile", r"C:\Users\analyst\x.txt",
             detail="Delete: True"),
    ]
)  # fmt: skip


def test_procmon_keeps_only_the_sample_tree():
    events = parse_procmon_csv(io.StringIO(CSV), SAMPLE, datetime(2026, 12, 4))
    assert {e["pid"] for e in events} == {"4242", "5000", "5001"}  # svchost and explorer are the OS
    # one execute event per process, carrying that process's own command line (the report's process tree)
    tree = {e["pid"]: (e["ppid"], e["process_name"], e["cmdline"]) for e in events if e["action"] == "execute"}
    assert tree == {
        "4242": ("77", "evil.exe", SAMPLE),
        "5000": ("4242", "cmd.exe", "cmd.exe /c vssadmin delete shadows /all"),
        "5001": ("5000", "vssadmin.exe", "vssadmin delete shadows /all"),
    }
    by = {(e["type"], e["action"], e["path"]) for e in events}
    assert ("file", "write", r"C:\Users\analyst\AppData\Roaming\drop.exe") in by
    assert ("registry", "set", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\updater") in by
    assert ("process", "execute", r"C:\Windows\System32\vssadmin.exe") in by  # the grandchild is in the tree
    assert ("file", "delete", r"C:\Users\analyst\Documents\report.docx") in by
    connects = [e for e in events if e["type"] == "network"]
    assert len(connects) == 1 and connects[0]["dst_ip"] == "45.33.32.156" and connects[0]["dst_port"] == "4444"
    assert sum(1 for e in events if e["path"].endswith("drop.exe")) == 1  # one event per file, not per call
    first = next(e for e in events if e["syscall"] == "CreateFile")
    assert datetime.fromtimestamp(first["timestamp"]).hour == 13
    assert next(e for e in events if e["pid"] == "5000")["ppid"] == "4242"


def test_procmon_follows_what_the_sample_dropped_and_the_installer_service():
    dropped = r"C:\ProgramData\OneDrive.exe"
    rows = [
        _row("1:02:04 PM", "a.exe", "10", "Process Start", "", detail=f"Parent PID: 7, Command line: {SAMPLE}"),
        _row("1:02:05 PM", "a.exe", "10", "CreateFile", dropped, detail="Disposition: Create, OpenResult: Created"),
        _row("1:02:06 PM", "OneDrive.exe", "20", "Process Start", "",
             detail=f'Parent PID: 300, Command line: "{dropped}"'),
        _row("1:02:06 PM", "msiexec.exe", "30", "Process Start", "",
             detail=r"Parent PID: 800, Command line: C:\WINDOWS\system32\msiexec.exe /V"),
        _row("1:02:07 PM", "a.exe", "10", "Process Create", r"C:\Windows\System32\msiexec.exe",
             detail="PID: 40, Command line: msiexec.exe /i b.msi"),
        _row("1:02:07 PM", "msiexec.exe", "40", "Process Start", "", detail="Parent PID: 10, Command line: msiexec"),
        _row("1:02:08 PM", "msiexec.exe", "50", "Process Start", "",
             detail=r"Parent PID: 800, Command line: C:\WINDOWS\system32\msiexec.exe /V"),
    ]  # fmt: skip
    events = parse_procmon_csv(io.StringIO(HEADER + "".join(rows)), SAMPLE, datetime(2026, 12, 4))
    # started by Explorer, and by the service manager once the sample was installing something; not before
    assert {e["pid"] for e in events} == {"10", "20", "40", "50"}


def test_procmon_times_are_guest_local_and_corrected_for_its_clock():
    from datetime import timedelta, timezone

    # the guest's clock is 13.5 hours ahead; its Procmon log reads 1:02:05 PM at UTC+05:30
    day = datetime(2026, 12, 4, tzinfo=timezone(timedelta(hours=5, minutes=30)))
    events = parse_procmon_csv(io.StringIO(CSV), SAMPLE, day, skew=13.5 * 3600)
    first = next(e for e in events if e["syscall"] == "CreateFile")
    host = datetime.fromtimestamp(first["timestamp"], timezone.utc)
    assert host == datetime(2026, 12, 4, 7, 32, 5, tzinfo=timezone.utc) - timedelta(hours=13, minutes=30)


@pytest.mark.asyncio
async def test_guest_clock_skew_is_measured_and_moves_fake_internet_times(tmp_path):
    import time
    from datetime import timedelta, timezone

    from yemu.core.orchestrator import _Run

    run = _Run(str(tmp_path / "x"), "win", "clean", False, False)
    ahead = datetime.now(timezone(timedelta(hours=5, minutes=30))) + timedelta(hours=13, minutes=30)

    class Guest:
        async def ps(self, script, timeout=60):
            return ahead.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+05:30\n"

    run.windows = Guest()
    orch = Orchestrator(None, vm_manager=MockVMManager(), config=yemu_config.load())
    await orch._guest_clock(run)
    assert abs(run.clock_skew - 13.5 * 3600) < 5 and run.guest_now.endswith("+05:30")

    run.windows = None  # in sync: nothing to correct
    orch._cmd = lambda run, command: _async(f"{time.time():.6f}\n")
    run.clock_skew = 0.0
    await orch._guest_clock(run)
    assert run.clock_skew == 0.0


async def _async(value):
    return value


def test_windows_heuristics():
    findings = analyse(parse_procmon_csv(io.StringIO(CSV), SAMPLE), kind="windows")
    texts = " | ".join(r["text"] for r in findings["reasons"])
    assert findings["persistence_detected"] and "CurrentVersion\\Run\\updater" in texts
    assert "Ran vssadmin.exe" in texts and "Ran cmd.exe" in texts
    assert "Deleted C:\\Users\\analyst\\Documents\\report.docx" in texts
    assert findings["network_alerts"] == 1
    temp = [{"type": "file", "action": "delete", "path": r"C:\Users\analyst\AppData\Local\Temp\a.tmp", "pid": "1"}]
    assert analyse(temp, kind="windows")["syscall_alerts"] == 0
    # PowerShell's own probe files in SYSTEM's temp folder (24H2 and later): ten of them aren't data destruction
    probes = [
        {"type": "file", "action": "delete", "path": rf"C:\Windows\SystemTemp\__PSScriptPolicyTest_{i}.ps1", "pid": "1"}
        for i in range(10)
    ]
    assert analyse(probes, kind="windows")["syscall_alerts"] == 0


def test_powershell_commands_are_encoded():
    args = shell_args(POWERSHELL, "Write-Output 'a \"b\" $c'")
    assert args[:3] == ["-NoProfile", "-NonInteractive", "-EncodedCommand"]
    import base64

    assert base64.b64decode(args[3]).decode("utf-16-le") == "Write-Output 'a \"b\" $c'"
    assert shell_args("/bin/sh", "ls") == ["-c", "ls"]
    assert shell_args(r"C:\Windows\System32\cmd.exe", "dir") == ["/c", "dir"]


def test_qemu_windows_hardware():
    b = QemuBackend(config={"qemu": {"bin_dir": "", "accel": "whpx", "extra_args": []}})
    b.qemu_system = "qemu-system-x86_64"
    vm = {"name": "w", "ram_mb": 4096, "cpus": 2, "disk_path": "d.qcow2", "os_type": "windows", "network_mode": "user",
          "iso_path": "win.iso", "windows_auto_path": "auto.iso", "virtio_win_path": "virtio.iso"}  # fmt: skip
    cmd = b.build_command(vm, {"qmp_port": 1, "qga_port": 2, "vnc_display": 100})
    disk = next(c for c in cmd if c.startswith("ide-hd,drive=d0,bus=ide.0,bootindex=0"))
    assert ",model=SAMSUNG" in disk and ",serial=S4EN" in disk  # not "QEMU HARDDISK"
    dvd = ",model=HL-DT-ST DVD+-RW GU90N"  # not "QEMU DVD-ROM"
    assert f"ide-cd,drive=cd0,bus=ide.1{dvd},bootindex=1" in cmd and f"ide-cd,drive=cd2,bus=ide.3{dvd}" in cmd
    assert "e1000e,netdev=n0" in cmd and "base=localtime" in cmd and "max" not in cmd
    assert cmd[cmd.index("-accel") + 1] == "whpx"  # the userspace irqchip hangs Windows at boot
    assert "+sse4.2,+popcnt" in cmd[cmd.index("-cpu") + 1]
    assert (
        "-no-reboot" in cmd
    )  # WHPX can't reset a Windows guest; the backend restarts it instead  # 24H2 won't boot on plain qemu64
    assert not any("if=virtio" in c for c in cmd)


def test_autounattend_is_valid_xml():
    p = VMProvisioner()
    p.guest_password = "-a--b_c-"  # what token_urlsafe can return
    for virtio in (False, True):
        xml = p.generate_autounattend_xml(virtio)
        root = ET.fromstring(xml.split("?>", 1)[1])
        assert root.tag.endswith("unattend") and p.guest_password in xml and "{password}" not in xml
        assert ("<DriverPaths>" in xml) == virtio and "{driver_paths}" not in xml


def test_pe_kind_and_launch(tmp_path):
    pe = bytearray(512)
    pe[:2], pe[0x3C:0x40], pe[0x80:0x84] = b"MZ", (0x80).to_bytes(4, "little"), b"PE\0\0"
    exe = tmp_path / "a"
    exe.write_bytes(bytes(pe))
    assert pe_kind(exe) == "exe"
    pe[0x80 + 22 : 0x80 + 24] = (0x2000).to_bytes(2, "little")
    exe.write_bytes(bytes(pe))
    assert pe_kind(exe) == "dll"
    (tmp_path / "s.js").write_text("x")
    assert pe_kind(tmp_path / "s.js") == ""
    assert launch(r"C:\w\s.js") == ("wscript.exe", r'"C:\w\s.js"')
    assert launch(r"C:\w\x.dll") == ("rundll32.exe", r'"C:\w\x.dll",#1')
    assert launch(r"C:\w\x.exe") == (r"C:\w\x.exe", "")


class FakeWindows(MockVMManager):
    """A mock whose guest runs Windows: answers the PowerShell the pipeline sends, hands back a Procmon log."""

    def __init__(self):
        super().__init__()
        self.scripts = []

    def guest_os(self, vm_name):
        return "windows"

    async def run_command(self, vm_name, command, shell="/bin/sh", timeout=60):
        assert shell == POWERSHELL
        self.scripts.append(command)
        if "Get-FileHash" in command:
            return next(iter(self.injected.values())).upper()
        if "Get-Process explorer" in command:
            return "1"
        return ""

    async def pull_file(self, vm_name, guest_path, local_path, max_bytes=None):
        assert guest_path.endswith(r"\trace.zip")
        sample = next(p for p in self.injected if not p.endswith(".yarc"))
        with zipfile.ZipFile(local_path, "w") as zf:
            zf.writestr("trace.csv", "\ufeff" + CSV.replace(SAMPLE, sample))
        return True


@pytest_asyncio.fixture
async def db(tmp_path):
    database = Database(tmp_path / "t.db")
    await database.connect()
    yield database
    await database.close()


@pytest.mark.asyncio
async def test_windows_pipeline_end_to_end(db, tmp_path):
    sample = tmp_path / "invoice"
    sample.write_bytes(b"MZ" + bytes(510))
    cfg = yemu_config.load()
    cfg["analysis"].update(execution_wait=0)
    vm = FakeWindows()
    aid = await Orchestrator(db, vm_manager=vm, config=cfg).run_analysis(str(sample), guest_os="win11")
    details = await db.get_analysis_details(aid)
    assert details["status"] == "completed", details["error"]
    guest_sample = next(iter(vm.injected))
    assert guest_sample.startswith("C:\\yemu-") and guest_sample.endswith("\\invoice.exe")
    assert any("New-ScheduledTaskPrincipal -UserId 'analyst'" in s and "-RunLevel Limited" in s for s in vm.scripts)
    settings = next(i for i, s in enumerate(vm.scripts) if "ConsentPromptBehaviorAdmin" in s)
    started = next(i for i, s in enumerate(vm.scripts) if "Start-ScheduledTask" in s and "\\invoice.exe" in s)
    assert settings < started  # a sample can ask for administrator rights as soon as it starts
    assert any("/BackingFile" in s for s in vm.scripts) and any("/Terminate" in s for s in vm.scripts)
    findings = json.loads(details["scoring"])["findings"]
    assert findings["persistence_detected"] and findings["network_alerts"] == 1
    events = await db.get_analysis_events(aid)
    assert any(e["event_type"] == "registry" for e in events)


@pytest.mark.asyncio
async def test_a_restart_while_collecting_does_not_lose_the_run(db, tmp_path, monkeypatch):
    class VM(FakeWindows):
        async def run_command(self, vm_name, command, shell="/bin/sh", timeout=60):
            first = not any("/OpenLog" in s for s in self.scripts)
            out = await super().run_command(vm_name, command, shell, timeout)
            if ("/OpenLog" in command and first) or "yemu-click-" in command:
                raise GuestCommandError("the agent went away")
            return out

    async def back(orch, run, timeout=None):
        return True

    monkeypatch.setattr("yemu.core.reboot.came_back", back)
    sample = tmp_path / "a.exe"
    sample.write_bytes(b"MZ" + bytes(510))
    cfg = yemu_config.load()
    cfg["analysis"].update(execution_wait=0)
    aid = await Orchestrator(db, vm_manager=VM(), config=cfg).run_analysis(str(sample), guest_os="win11")
    details = await db.get_analysis_details(aid)
    assert details["status"] == "completed", details["error"]
    assert any(e["event_type"] == "registry" for e in await db.get_analysis_events(aid))


@pytest.mark.parametrize("refusals,status", [(1, "completed"), (9, "failed")])
@pytest.mark.asyncio
async def test_a_sample_that_needs_administrator_rights_gets_them(db, tmp_path, refusals, status):
    class VM(FakeWindows):
        async def run_command(self, vm_name, command, shell="/bin/sh", timeout=60):
            out = await super().run_command(vm_name, command, shell, timeout)
            if "LastTaskResult" in command:
                asked = sum("LastTaskResult" in s for s in self.scripts)
                return str(0x800702E4 if asked <= refusals else 0x41301)
            return out

    sample = tmp_path / "setup.exe"
    sample.write_bytes(b"MZ" + bytes(510))
    cfg = yemu_config.load()
    cfg["analysis"].update(execution_wait=0)
    vm = VM()
    aid = await Orchestrator(db, vm_manager=vm, config=cfg).run_analysis(str(sample), guest_os="win11")
    levels = [
        "Highest" if "-RunLevel Highest" in s else "Limited"
        for s in vm.scripts
        if "Start-ScheduledTask" in s and "setup.exe" in s
    ]
    assert levels == ["Limited", "Highest"]
    details = await db.get_analysis_details(aid)
    assert details["status"] == status, details["error"]
    if status == "failed":
        assert "administrator rights" in details["error"]


@pytest.mark.asyncio
async def test_a_capture_over_the_limit_is_deleted_once_the_vm_is_off(db, tmp_path, monkeypatch):
    sample = tmp_path / "a.exe"
    sample.write_bytes(b"MZ" + bytes(510))
    cfg = yemu_config.load()
    cfg["analysis"].update(execution_wait=0, max_pcap_mb=0)
    captures, running, scanned, remove = [], [], [], os.remove

    class VM(FakeWindows):
        host_capture = True

        async def start_vm(self, name, display=False, capture=None, cable=None):
            captures.append(capture)
            running.append(name)
            with open(capture, "wb") as f:
                f.write(bytes(100))
            return await super().start_vm(name)

        async def stop_vm(self, name):
            running.clear()
            return await super().stop_vm(name)

    def locked(path, *args, **kwargs):  # QEMU has the file open while it runs
        if captures and str(path) == captures[0] and running:
            raise PermissionError(32, "being used by another process")
        return remove(path, *args, **kwargs)

    async def scan(*args):
        scanned.append(args)

    monkeypatch.setattr("yemu.core.stages.collection.os.remove", locked)
    monkeypatch.setattr("yemu.core.suricata.scan", scan)
    notes = []
    orch = Orchestrator(db, vm_manager=VM(), config=cfg, ui_callback=lambda msg, severity="INFO": notes.append(msg))
    aid = await orch.run_analysis(str(sample), guest_os="win11", run_pcap=True)
    assert (await db.get_analysis_details(aid))["status"] == "completed"
    assert captures and not os.path.exists(captures[0]) and not scanned
    assert any("over the 0 MB limit" in n for n in notes) and not any("WinError" in n for n in notes)


@pytest.mark.asyncio
async def test_whpx_windows_guest_is_restarted_after_it_reboots(monkeypatch):
    import contextlib

    b = QemuBackend(config={"qemu": {"bin_dir": "", "accel": "whpx", "extra_args": []}})
    b._accel = "whpx"  # don't probe the QEMU installed on this machine (CI has none)
    running, starts = iter([True, False, True]), []
    vm = {"os_type": "windows"}

    async def is_running(name):
        return next(running)

    async def start_vm(name, display=False, capture=None, cable=None):
        starts.append((name, capture))
        return True

    class Agent:
        n = 0

        async def ping(self):
            Agent.n += 1
            if Agent.n == 1:
                raise OSError("guest still booting")

    @contextlib.asynccontextmanager
    async def agent(name, timeout=5):
        yield Agent()

    async def no_sleep(_):
        return None

    monkeypatch.setattr(b, "is_running", is_running)
    monkeypatch.setattr(b, "start_vm", start_vm)
    monkeypatch.setattr(b, "_agent", agent)
    monkeypatch.setattr(b, "_load", lambda name: vm)
    monkeypatch.setattr(b, "_run_state", lambda name: {"capture": "c.pcap"})
    monkeypatch.setattr("yemu.core.qemu_backend.asyncio.sleep", no_sleep)
    assert await b.wait_for_guest_agent("w", timeout=60)
    # QEMU exited on the guest's reboot and was started again, capturing the rest into a part (join_capture)
    assert starts == [("w", "c.pcap.part1")]

    vm["os_type"] = "linux"  # a Linux guest that stops is just stopped
    running = iter([False])
    assert not await b.wait_for_guest_agent("w", timeout=60) and len(starts) == 1


def test_windows_activity_bookkeeping_is_not_persistence():
    bam = r"HKLM\System\CurrentControlSet\Services\bam\State\UserSettings\S-1-5-21-1\Device\cmd.exe"
    ev = {"type": "registry", "action": "set", "path": bam, "pid": "1"}
    assert not analyse([ev], kind="windows")["persistence_detected"]
    svc = {**ev, "path": r"HKLM\System\CurrentControlSet\Services\evilsvc\ImagePath"}
    assert analyse([svc], kind="windows")["persistence_detected"]


@pytest.mark.asyncio
async def test_matched_process_lookup_is_one_query_and_survives_a_stall():
    class VM:
        calls: list[str] = []
        stall = False

        async def run_command(self, vm_name, command, shell="/bin/sh", timeout=60):
            VM.calls.append(command)
            if VM.stall:
                raise GuestCommandError("guest agent failed: TimeoutError")
            return "7492\tpowershell.exe\tC:\\ps.exe\tpowershell -f x.ps1\n7860\tcmd.exe\t\tcmd /c ver\n"

    class Orch:
        vm_manager, notes = VM(), []

        def _notify_ui(self, msg, severity="INFO"):
            self.notes.append(msg)

    class Run:
        guest_os = "w"

    guest = WindowsGuest(Orch(), Run())
    info = await guest.process_info({"7860", "7492", "", "x"})
    assert info == {
        "7492": ("powershell.exe", r"C:\ps.exe", "powershell -f x.ps1"),
        "7860": ("cmd.exe", "", "cmd /c ver"),
    }
    assert len(VM.calls) == 1 and "ProcessId=7492 OR ProcessId=7860" in VM.calls[0]
    VM.stall = True
    assert await guest.process_info({"7492"}) == {}  # the matches are kept without names
    assert "Could not look up" in guest.orch.notes[-1]


@pytest.mark.asyncio
async def test_windows_fake_internet_listens_on_its_own_fake_addresses():
    sent = []

    class VM:
        async def run_command(self, vm_name, command, shell="/bin/sh", timeout=60):
            sent.append(command)
            return "unbound: 198.18.0.10:135\nok"

    class Run:
        guest_os, fakenet_log = "w", r"C:\yemu-1\fakenet.log"

    guest = WindowsGuest(type("Orch", (), {"vm_manager": VM()})(), Run())
    out = await guest.start_fakenet(["10.6.6.6", "198.18.0.10"], [], r"C:\yemu-1\fakenet.py", r"C:\yemu-1\f.json")
    assert out.endswith("ok")
    script = sent[0]
    assert "foreach ($ip in @('10.6.6.6','198.18.0.10'))" in script
    assert "'127.0.0.1:53'" in script and r"'C:\yemu-1\fakenet.log.ready'" in script
    listen = script.split("'127.0.0.1:53','", 1)[1].split("'", 1)[0].split(",")
    assert len(listen) == 2 * len(COMMON_PORTS) and "10.6.6.6:4444" in listen  # no tcp_ports: the common ones
    await guest.start_fakenet(["198.18.0.10"], [80, 25], "s", "c")
    assert "'198.18.0.10:80,198.18.0.10:25'" in sent[1]


@pytest.mark.asyncio
@pytest.mark.parametrize("debloat", [True, False])
async def test_windows_debloat_is_optional(debloat):
    from yemu.core.provisioning import _setup_windows

    copied, ran = [], []

    class Backend:
        async def inject_file_via_agent(self, vm_name, local, guest):
            copied.append(guest)
            return True

        async def run_command(self, vm_name, command, shell="/bin/sh", timeout=60):
            ran.append(command)
            return "YEMU_TOOLS_OK\nYEMU_DEBLOAT_OK"

    await _setup_windows(Backend(), "w", [], lambda *a: None, debloat=debloat)
    assert any(g.endswith("debloat.ps1") for g in copied) is debloat
    assert any("debloat.ps1" in c for c in ran) is debloat


class DefenderWindows(FakeWindows):
    files: dict = {}

    async def inject_file_via_agent(self, vm_name, local_path, guest_path):
        if guest_path.endswith(".ps1"):  # scripts that touch Defender arrive as files (26H2 blocks the command line)
            self.files = {**self.files, guest_path.rsplit("\\", 1)[-1]: open(local_path, encoding="utf-8-sig").read()}
            return True
        return await super().inject_file_via_agent(vm_name, local_path, guest_path)

    async def run_command(self, vm_name, command, shell="/bin/sh", timeout=60):
        if "defender.ps1" in command:
            command = self.files["defender.ps1"]
        if "Set-MpPreference" in command:
            self.scripts.append(command)
            return "service=True realtime=True tamper=True\n"
        if "Get-MpThreatDetection" in command:
            self.scripts.append(command)
            return "Trojan:Win32/Wacatac.B!ml\tfile:_C:\\yemu-1\\invoice.exe\n"
        return await super().run_command(vm_name, command, shell, timeout)


@pytest.mark.asyncio
@pytest.mark.parametrize("realtime,scan", [(False, False), (True, True), (False, True)])
async def test_defender_is_switched_per_run_and_its_detections_score(db, tmp_path, realtime, scan):
    sample = tmp_path / "invoice"
    sample.write_bytes(b"MZ" + bytes(510))
    cfg = yemu_config.load()
    cfg["analysis"].update(execution_wait=0, windows_defender=realtime, windows_defender_scan=scan)
    notes = []
    vm = DefenderWindows()
    orch = Orchestrator(db, vm_manager=vm, config=cfg, ui_callback=lambda m, s="INFO": notes.append(m))
    aid = await orch.run_analysis(str(sample), guest_os="win11")
    details = await db.get_analysis_details(aid)
    defender_scripts = [s for s in vm.scripts if "MpPreference" in s or "MpThreat" in s]
    if not (realtime or scan):  # the snapshot already has it off: no time spent waiting for Defender
        assert not defender_scripts
        return
    setup = next(s for s in defender_scripts if "Set-MpPreference" in s)
    assert ("if ($true)" if scan else "if ($false)") in setup and "-ExclusionPath 'C:\\yemu-tools'" in setup
    assert "Defender: Trojan:Win32/Wacatac.B!ml" in details["yara_matches"]
    assert any("Defender detected Trojan:Win32/Wacatac.B!ml in C:\\yemu-1\\invoice.exe" in n for n in notes)
    # asked for real-time protection off, but Tamper Protection kept it on: say so
    assert any("Tamper Protection" in n for n in notes) == (not realtime)


@pytest.mark.asyncio
async def test_defender_scripts_run_from_a_file_not_the_command_line():
    from yemu.core.windows_guest import run_script_file

    class Guest:
        copied, ran = {}, []

        async def inject_file_via_agent(self, vm_name, local, guest):
            self.copied[guest] = open(local, "rb").read()
            return True

        async def run_command(self, vm_name, command, shell="/bin/sh", timeout=60):
            self.ran.append(command)
            return "ok"

    g = Guest()
    assert await run_script_file(g, "w", "Set-MpPreference -DisableRealtimeMonitoring $true", "x.ps1") == "ok"
    assert g.copied[r"C:\yemu-tools\x.ps1"].startswith(b"\xef\xbb\xbfSet-MpPreference")
    assert "MpPreference" not in g.ran[0] and r"& 'C:\yemu-tools\x.ps1'" in g.ran[0]


def test_a_download_is_not_taken_for_running_it():
    def run(path, cmdline):
        return {"type": "process", "action": "execute", "pid": "7", "path": path, "cmdline": cmdline, "result": ""}

    start = run("C:\\Windows\\System32\\cmd.exe", "cmd.exe /c C:\\yemu-1\\a.bat")
    fetch = run("C:\\Windows\\System32\\curl.exe", "curl.exe -s http://a.example/x -o C:\\Users\\Public\\x.txt")
    chains = [
        r["text"] for r in analyse([start, fetch, dict(fetch)], kind="windows")["reasons"] if r["kind"] == "chain"
    ]
    assert chains == []  # reported twice (Procmon and Sysmon), still only a download
    opened = run("C:\\Windows\\System32\\wscript.exe", "wscript C:\\Users\\Public\\x.txt")
    chains = [r["text"] for r in analyse([start, fetch, opened], kind="windows")["reasons"] if r["kind"] == "chain"]
    assert chains == ["Downloaded c:\\users\\public\\x.txt and ran it"]


def test_a_file_looked_for_then_made_keeps_both_and_the_exit_code_is_read():
    row = '"10:00:0{}.0 AM","s.exe","9","{}","{}","{}","{}"\n'
    made = r"C:\Users\a\AppData\Local\SquirrelTemp\x.gif"
    write = "Desired Access: Generic Write, Disposition: OverwriteIf, OpenResult: {}"
    csv = HEADER + "".join([
        row.format(1, "Process Start", "", "SUCCESS", f"Parent PID: 1, Command line: {SAMPLE}"),
        row.format(2, "CreateFile", made, "NAME NOT FOUND", write.format("")),
        row.format(3, "CreateFile", made, "SUCCESS", write.format("Created")),
        row.format(4, "CreateFile", made, "SUCCESS", write.format("Created")),
        row.format(5, "SetDispositionInformationFile", made, "SUCCESS", "Delete: True"),
        row.format(6, "Process Exit", "", "SUCCESS", "Exit Status: -1073740756, User Time: 0.1 seconds"),
    ])  # fmt: skip
    events = parse_procmon_csv(io.StringIO(csv), SAMPLE)
    assert [(e["action"], "result" in e) for e in events] == [
        ("execute", False), ("write", True), ("write", False), ("delete", False), ("exit", False),
    ]  # fmt: skip
    assert events[-1]["code"] == 0xC000042C
    assert analyse(events, kind="windows")["syscall_alerts"] == 0  # it deleted its own file


@pytest.mark.parametrize(
    "first,then,signer,trusted",
    [
        ("Valid|CN=Example Ltd", "", "Example Ltd", False),
        ("UnknownError|CN=Example Ltd", "Valid|CN=Example Ltd", "Example Ltd", True),  # its root was missing
        ("UnknownError|CN=Fake", "UnknownError|CN=Fake", "", True),  # signed by itself
        ("HashMismatch|CN=Example Ltd", "", "", False),
        ("NotSigned|", "", "", False),
    ],
)
@pytest.mark.asyncio
async def test_a_signature_whose_root_the_vm_lacks(first, then, signer, trusted):
    from types import SimpleNamespace

    from yemu.core.windows_guest import WindowsGuest

    answers, scripts, copied = [first, then], [], []

    class VM:
        async def run_command(self, vm, command, **kwargs):
            scripts.append(command)
            return answers.pop(0) if "Get-AuthenticodeSignature" in command else ""

        async def inject_file_via_agent(self, vm, local, guest):
            copied.append(local)
            return True

    guest = WindowsGuest(SimpleNamespace(vm_manager=VM()), SimpleNamespace(guest_os="win11"))
    assert await guest.signed_by(r"C:\yemu-1\a.msi") == signer
    assert bool(copied) == trusted == any("'Root', 'LocalMachine'" in s for s in scripts)


def test_the_signing_roots_are_the_certificates_they_say():
    import base64
    import hashlib
    import re

    from yemu.core.windows_guest import SIGNING_ROOTS

    text = SIGNING_ROOTS.read_text(encoding="utf-8")
    found = re.findall(r"# SHA-1 (\w{40})\n-----BEGIN CERTIFICATE-----\n(.+?)\n-----END CERTIFICATE-----", text, re.S)
    assert len(found) == text.count("BEGIN CERTIFICATE") > 20
    for sha1, body in found:
        assert hashlib.sha1(base64.b64decode(body)).hexdigest().upper() == sha1


@pytest.mark.asyncio
async def test_which_dropped_files_the_same_publisher_signed():
    from types import SimpleNamespace

    from yemu.core.windows_guest import WindowsGuest

    a, b = r"C:\Program Files\E\E.exe", r"C:\Temp\x.exe"

    class VM:
        async def run_command(self, vm, command, **kwargs):
            assert a in command and b in command
            return f"{a}|CN=voidtools, C=AU\r\n{b}|CN=Somebody Else\r\n"

    run = SimpleNamespace(guest_os="win11", signer="voidtools")
    guest = WindowsGuest(SimpleNamespace(vm_manager=VM()), run)
    assert await guest.signed_alike([a, b]) == {a}
    run.signer = ""
    assert await guest.signed_alike([a, b]) == set()
