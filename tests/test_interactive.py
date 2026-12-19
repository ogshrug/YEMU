import asyncio
import copy
import json
import threading
from pathlib import Path

import pytest

from yemu import config as yemu_config
from yemu.core import calibration, interactive

CORPUS = Path(__file__).parent / "corpus"
SAMPLE = "/tmp/yemu-1/dropper.sh"


def _ev(pid, ppid, action, path, kind="file", **kw):
    return {"type": kind, "action": action, "path": path, "pid": pid, "ppid": ppid, **kw}


@pytest.mark.asyncio
async def test_the_session_lasts_until_it_is_stopped_from_any_thread():
    loop = asyncio.get_running_loop()
    clock = interactive.Session(loop)
    with pytest.raises(asyncio.TimeoutError):  # no time limit of its own
        await asyncio.wait_for(asyncio.shield(clock.wait()), 0.3)
    assert clock.elapsed() >= 0.25  # Windows clocks tick in ~16 ms steps
    threading.Thread(target=clock.stop).start()  # from the app's thread in real use
    await asyncio.wait_for(clock.wait(), 2)
    assert clock.stopped.is_set()


def test_the_sample_and_what_opens_its_drops_are_scored_the_rest_is_manual():
    events = [
        _ev("100", "1", "execute", "/usr/bin/bash", "process", cmdline="bash"),  # the analyst's shell
        _ev("100", "1", "write", "/home/analyst/.bash_history"),
        _ev("101", "100", "execute", "/usr/bin/ls", "process", cmdline="ls"),
        _ev("102", "100", "execute", "./dropper.sh", "process", cmdline="./dropper.sh"),  # started by hand
        _ev("103", "102", "execute", "/usr/bin/curl", "process", cmdline="curl -o /tmp/.stage2"),
        _ev("103", "102", "write", "/tmp/.stage2"),
        _ev("103", "102", "write", "/dev/null"),  # not a drop: everyone opens it
        _ev("104", "100", "execute", "/usr/bin/cat", "process", cmdline="cat /tmp/.stage2"),
        _ev("104", "100", "open", "/tmp/.stage2"),  # the analyst opens what it dropped: scored
        _ev("105", "104", "execute", "/usr/bin/true", "process", cmdline="true"),
        _ev("106", "100", "open", "/dev/null"),
        _ev("107", "100", "execute", "/usr/bin/sh", "process", cmdline="sh dropper.sh"),
        _ev("107", "100", "open", "dropper.sh"),  # a relative path from the sample's folder
        {"type": "network", "action": "dns", "source": "fakenet"},  # no process: left as it is
    ]
    tree = interactive.attribute(events, SAMPLE)
    assert tree == {"102", "103", "104", "105", "107"}
    manual = {e["pid"] for e in events if e.get("manual")}
    assert manual == {"100", "101", "106"}
    assert interactive.scored(events) == [e for e in events if e.get("pid") not in manual]


def test_a_dropper_started_by_hand_gets_the_automatic_runs_verdict_and_chain():
    """tests/corpus/e2e-dropper.json is the automatic run of tests/e2e/dropper.sh. Started by hand from the
    analyst's shell, with their own commands traced around it, it must score the same."""
    (case,) = [c for c in calibration.load_corpus(CORPUS) if c["name"] == "e2e-dropper"]
    sample = next(e["cmdline"].split()[-1] for e in case["events"] if e.get("action") == "execute")
    session = copy.deepcopy(case)
    for e in session["events"]:
        if e.get("ppid") == "unknown":
            e["ppid"] = "900"  # launched from the analyst's terminal
    session["events"] += [
        _ev("900", "1", "execute", "/usr/bin/bash", "process", cmdline="bash", process_name="bash"),
        _ev("900", "1", "write", "/home/analyst/.bash_history"),
        _ev("901", "900", "execute", "/usr/bin/firefox", "process", cmdline="firefox", process_name="firefox"),
        {
            "type": "network",
            "action": "connect",
            "dst_ip": "198.51.100.7",
            "dst_port": 443,
            "pid": "901",
            "ppid": "900",
            "process_name": "firefox",
        },
        _ev("902", "900", "execute", "/usr/bin/crontab", "process", cmdline="crontab -e", process_name="crontab"),
        _ev("902", "900", "write", "/var/spool/cron/crontabs/analyst"),
    ]
    tree = interactive.attribute(session["events"], sample)
    assert "900" not in tree and "1492" in tree
    session["events"] = interactive.scored(session["events"])
    weights = yemu_config.load()["scoring"]
    automatic, by_hand = calibration.evaluate([case, session], weights)
    assert by_hand["verdict"] == automatic["verdict"] == "malicious"
    assert by_hand["score"] == automatic["score"]
    assert by_hand["reasons"] == automatic["reasons"]


@pytest.mark.asyncio
async def test_a_mock_interactive_session_is_traced_and_scored(tmp_path, caplog):
    import logging

    from yemu.core.orchestrator import Orchestrator
    from yemu.core.vm_manager import MockVMManager
    from yemu.storage.db import Database

    sample = tmp_path / "s.sh"
    sample.write_text("echo hi\n", encoding="utf-8")
    db = Database(str(tmp_path / "t.db"))
    await db.connect()
    messages = []
    backend = MockVMManager()
    opened = []
    real_open = backend.open_gui

    async def open_gui(name):
        opened.append(name)
        return await real_open(name)

    backend.open_gui = open_gui
    caplog.set_level(logging.INFO, logger="yemu")
    try:
        orch = Orchestrator(db, vm_manager=backend, ui_callback=lambda m, s="INFO": messages.append(m))

        async def close_when_started():  # Close and report, as the app's button does
            while orch.session is None:
                await asyncio.sleep(0.05)
            threading.Thread(target=orch.finish).start()

        closer = asyncio.create_task(close_when_started())
        aid = await orch.run_analysis(str(sample), guest_os="mock-ubuntu", run_gui=True, execution_wait=1)
        await closer
        details = await db.get_analysis_details(aid)
    finally:
        await db.close()
    assert opened == ["mock-ubuntu"]
    [(user, password)] = backend.passwords.items()  # set through the agent, never on a command line
    assert any(m.startswith(f"Interactive session: Log in as {user} / {password};") for m in messages), messages
    assert password not in caplog.text  # shown in the app, never written to the log file
    assert f"Log in as {user} / (shown in the app)" in caplog.text
    assert any("Computing threat score" in m for m in messages)
    assert details["status"] == "completed" and details["verdict"] != "manual"
    assert json.loads(details["scoring"])  # scored like any run
    assert "Closed by you; collecting and scoring." in messages


@pytest.mark.asyncio
async def test_stop_and_kill_powers_off_and_keeps_no_report(tmp_path):
    from yemu.core.orchestrator import Orchestrator
    from yemu.core.vm_manager import MockVMManager
    from yemu.storage.db import Database

    sample = tmp_path / "s.sh"
    sample.write_text("echo hi\n", encoding="utf-8")
    db = Database(str(tmp_path / "t.db"))
    await db.connect()
    stopped = []
    backend = MockVMManager()
    real_stop = backend.stop_vm

    async def stop_vm(name):
        stopped.append(name)
        return await real_stop(name)

    backend.stop_vm = stop_vm
    messages = []
    try:
        orch = Orchestrator(db, vm_manager=backend, ui_callback=lambda m, s="INFO": messages.append(m))

        async def kill_when_started():
            while orch.session is None:
                await asyncio.sleep(0.05)
            threading.Thread(target=orch.kill).start()

        killer = asyncio.create_task(kill_when_started())
        aid = await asyncio.wait_for(orch.run_analysis(str(sample), guest_os="mock-ubuntu", run_gui=True), 60)
        await killer
        details = await db.get_analysis_details(aid)
    finally:
        await db.close()
    assert details["status"] == "interrupted" and "killed by you" in details["error"]
    assert not details["scoring"] and not any("Computing threat score" in m for m in messages)
    assert stopped and stopped[-1] == "mock-ubuntu"


@pytest.mark.asyncio
async def test_the_apps_own_screen_replaces_the_outside_viewer(tmp_path):
    from yemu.core.orchestrator import Orchestrator
    from yemu.core.vm_manager import MockVMManager
    from yemu.storage.db import Database

    sample = tmp_path / "s.sh"
    sample.write_text("echo hi\n", encoding="utf-8")
    db = Database(str(tmp_path / "t.db"))
    await db.connect()
    backend, opened, shown = MockVMManager(), [], []

    async def open_gui(name):
        opened.append(name)
        return True

    async def show_screen(name):
        shown.append(name)
        orch.finish()  # the session ends as soon as it starts
        return True

    windows, start = [], backend.start_vm

    async def start_vm(name, display=False, capture=None):
        windows.append(display)
        return await start(name, display=display, capture=capture)

    backend.open_gui, backend.start_vm = open_gui, start_vm
    try:
        orch = Orchestrator(db, vm_manager=backend)
        orch.show_screen = show_screen
        await orch.run_analysis(str(sample), guest_os="mock-ubuntu", run_gui=True, execution_wait=1)
    finally:
        await db.close()
    assert shown == ["mock-ubuntu"] and opened == []
    assert windows == [False]  # QEMU has no screen to offer the app when it draws a window of its own
