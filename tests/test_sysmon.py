import json
from xml.sax.saxutils import escape

import pytest
import pytest_asyncio

from yemu import config as yemu_config
from yemu.core import heuristics, sysmon
from yemu.core.orchestrator import Orchestrator
from yemu.storage.db import Database

from .test_windows import FakeWindows

SAMPLE = r"C:\yemu-1\invoice.bat"


def ev(eid, rid, **data):
    fields = "".join(f"<Data Name='{k}'>{escape(str(v))}</Data>" for k, v in data.items())
    return (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
        f"<Provider Name='Microsoft-Windows-Sysmon'/><EventID>{eid}</EventID><EventRecordID>{rid}</EventRecordID>"
        f"</System><EventData>{fields}</EventData></Event>"
    )


def log(sample=SAMPLE):
    t = "2026-12-13 10:00:0{}.500"
    return "".join([
        ev(1, 101, UtcTime=t.format(1), ProcessGuid="{a}", ProcessId=4242, Image=r"C:\Windows\System32\cmd.exe",
           CommandLine=f'cmd.exe /c "{sample}"', ParentProcessGuid="{task}", ParentProcessId=900),
        ev(1, 102, UtcTime=t.format(2), ProcessGuid="{b}", ProcessId=4300, Image=r"C:\Windows\System32\rundll32.exe",
           CommandLine="rundll32.exe evil.dll,#1", ParentProcessGuid="{a}", ParentProcessId=4242),
        ev(1, 103, UtcTime=t.format(2), ProcessGuid="{other}", ProcessId=77, Image=r"C:\Windows\notepad.exe",
           CommandLine="notepad.exe", ParentProcessGuid="{explorer}", ParentProcessId=1),
        ev(8, 104, UtcTime=t.format(3), SourceProcessGuid="{b}", SourceProcessId=4300,
           TargetProcessGuid="{explorer}", TargetProcessId=1, TargetImage=r"C:\Windows\explorer.exe"),
        ev(10, 105, UtcTime=t.format(4), SourceProcessGuid="{b}", SourceProcessId=4300,
           TargetProcessGuid="{lsass}", TargetProcessId=700, TargetImage=r"C:\Windows\System32\lsass.exe",
           GrantedAccess="0x1010"),
        ev(10, 106, UtcTime=t.format(4), SourceProcessGuid="{other}", SourceProcessId=77,
           TargetProcessGuid="{lsass}", TargetProcessId=700, TargetImage=r"C:\Windows\System32\lsass.exe"),
        ev(22, 107, UtcTime=t.format(5), ProcessGuid="{b}", ProcessId=4300, QueryName="c2.example-cdn.net"),
        ev(7, 108, UtcTime=t.format(5), ProcessGuid="{b}", ProcessId=4300, ImageLoaded=r"C:\yemu-1\evil.dll",
           Signed="false", Hashes="SHA1=00,SHA256=" + "ab" * 32),
        ev(13, 109, UtcTime=t.format(6), ProcessGuid="{b}", ProcessId=4300, EventType="SetValue",
           TargetObject=r"HKU\S-1\Software\Microsoft\Windows\CurrentVersion\Run\x", Details="evil"),
    ])  # fmt: skip


def test_the_parser_keeps_the_sample_tree_by_process_guid():
    parser = sysmon.Parser(SAMPLE, skew=1.0)
    events = parser.feed(log())
    assert parser.last == 109
    pairs = [(e["type"], e["action"]) for e in events]
    assert pairs == [
        ("process", "execute"),
        ("process", "execute"),
        ("process", "inject"),
        ("process", "access"),
        ("network", "dns"),
        ("module", "load"),
        ("registry", "set"),
    ]  # fmt: skip  (notepad and its lsass access aren't the sample's)
    inject, access = events[2], events[3]
    assert inject["pid"] == "4300" and inject["path"].endswith("explorer.exe") and inject["target_pid"] == "1"
    assert access["access"] == "0x1010" and access["process_name"] == "rundll32.exe"
    assert events[0]["timestamp"] == 1797156000.5  # 10:00:01.5 UTC, less the guest clock's second ahead
    assert events[5]["sha256"] == "ab" * 32
    assert parser.feed(log()[:200]) == []  # a cut-off event is skipped, not an error


def test_a_thread_into_a_process_started_during_the_run_is_not_injection():
    # GUIDs from a real run: cmd.exe (the sample's) started at 09:53:36 UTC, certutil.exe 5 s later, explorer before
    cmd, certutil, explorer = (
        "{c1e1fc0b-6b20-6b1e-e900-000000000800}", "{c1e1fc0b-6b25-6b1e-f600-000000000800}",
        "{c1e1fc0b-6a00-6b1e-1200-000000000800}",
    )  # fmt: skip
    assert sysmon.started(cmd) == 1797155616 and sysmon.started("{explorer}") == 0
    thread = {"SourceProcessGuid": cmd, "SourceProcessId": 1, "UtcTime": "2026-12-13 09:53:41.573"}
    events = sysmon.Parser(SAMPLE).feed(
        ev(
            1,
            1,
            ProcessGuid=cmd,
            ProcessId=1,
            Image="cmd.exe",
            CommandLine=f'cmd /c "{SAMPLE}"',
            ParentProcessGuid="{t}",
        )
        + ev(8, 2, **thread, TargetProcessGuid=certutil, TargetProcessId=2, TargetImage="certutil.exe")
        + ev(8, 3, **thread, TargetProcessGuid=explorer, TargetProcessId=3, TargetImage="explorer.exe")
    )
    assert [(e["action"], e["path"]) for e in events] == [("execute", "cmd.exe"), ("inject", "explorer.exe")]


def test_the_parser_refuses_markup_the_event_log_never_has():
    with pytest.raises(ValueError):
        sysmon.Parser(SAMPLE).feed('<!DOCTYPE x [<!ENTITY a "aaaa">]>' + log())


def test_only_what_procmon_cannot_see_is_merged_in_time_order():
    events = sysmon.Parser(SAMPLE).feed(log())
    procmon = [{"type": "process", "action": "execute", "timestamp": 1797156001.0},
               {"type": "registry", "action": "set", "timestamp": 1797156006.0}]  # fmt: skip
    merged = sysmon.merge(procmon, events)
    assert [(e["type"], e["action"]) for e in merged] == [
        ("process", "execute"), ("process", "inject"), ("process", "access"), ("network", "dns"),
        ("module", "load"), ("registry", "set"),
    ]  # fmt: skip
    assert sysmon.merge(procmon, []) is procmon


def test_lsass_access_is_decisive_and_injection_and_stopped_logging_are_chains():
    events = [{"type": "process", "action": "execute", "path": r"c:\windows\system32\cmd.exe", "pid": "1"}]
    events += sysmon.Parser(SAMPLE).feed(log())[2:4]
    events.append({"type": "logging", "action": "stopped", "path": "Sysmon64", "pid": ""})
    found = heuristics.analyse(events, kind="windows")
    texts = [r["text"] for r in found["reasons"]]
    assert any(t.startswith("Opened lsass.exe") for t in texts)
    assert any(t.startswith("Started a thread in another process: rundll32.exe") for t in texts)
    assert "Event logging was stopped during the run (Sysmon64)" in texts
    assert found["strong_chains"] == 1 and found["behaviour_chains"] == 2


class SysmonWindows(FakeWindows):
    """FakeWindows with Sysmon: it starts, its log grows while the sample runs, and the sample stops it."""

    def __init__(self, stop_logging=False):
        super().__init__()
        self.stop_logging = stop_logging
        self.reads = 0

    async def run_command(self, vm_name, command, shell="/bin/sh", timeout=60):
        if "Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational'" in command:
            self.scripts.append(command)
            self.reads += 1
            if "Set-Content" in command:  # the end of the run: the whole log to a file
                return ""
            sample = next(p for p in self.injected if p.endswith(".bat"))
            return log(sample) if "EventRecordID>100]" in command else ""
        if "Sysmon64.exe" in command and "accepteula" in command:
            self.scripts.append(command)
            return "status=Running\nlast=100\n"
        if command.endswith("Test-Path 'C:\\yemu-tools\\Sysmon64.exe'"):
            return "True"
        if "LogName='System'; Id=104" in command:
            return "status=Stopped\n" if self.stop_logging else "status=Running\n"
        return await super().run_command(vm_name, command, shell, timeout)

    async def pull_file(self, vm_name, guest_path, local_path, max_bytes=None):
        if guest_path.endswith(".sysmon.xml"):
            sample = next(p for p in self.injected if p.endswith(".bat"))
            with open(local_path, "w", encoding="utf-8") as f:
                f.write(log(sample))
            return True
        return await super().pull_file(vm_name, guest_path, local_path, max_bytes)


@pytest_asyncio.fixture
async def db(tmp_path):
    database = Database(tmp_path / "t.db")
    await database.connect()
    yield database
    await database.close()


@pytest.mark.asyncio
async def test_a_windows_run_shows_sysmon_live_and_scores_what_only_sysmon_saw(db, tmp_path):
    sample = tmp_path / "invoice.bat"
    sample.write_text("@echo off\n", encoding="utf-8")
    cfg = yemu_config.load()
    cfg["analysis"].update(execution_wait=3)
    vm, notes, live = SysmonWindows(stop_logging=True), [], []
    orch = Orchestrator(
        db, vm_manager=vm, config=cfg, ui_callback=lambda m, s="INFO": notes.append(m),
        subscribers=[lambda batch: live.extend(e for e in batch if e.type == "live")],
    )  # fmt: skip
    aid = await orch.run_analysis(str(sample), guest_os="win11")
    details = await db.get_analysis_details(aid)
    assert details["status"] == "completed", details["error"]
    assert any("-accepteula -i 'C:\\yemu-tools\\sysmon.xml'" in s for s in vm.scripts)
    assert {(e.data["type"], e.data["action"]) for e in live} >= {("process", "execute"), ("process", "access")}
    assert any(n.startswith("Live: rundll32.exe started (PID 4300)") for n in notes), notes
    texts = [r["text"] for r in json.loads(details["scoring"])["findings"]["reasons"]]
    assert any(t.startswith("Opened lsass.exe") for t in texts), texts
    assert "Event logging was stopped during the run (Sysmon64)" in texts
    stored = {e["event_type"] for e in await db.get_analysis_events(aid)}
    assert {"module", "logging"} <= stored
