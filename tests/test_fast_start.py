import json

import pytest

from yemu.core.vm_backend import VMSpec

from .test_qemu_backend import _backend_with


def info(vm_state):
    return json.dumps({"snapshots": [{"name": "clean-baseline", "vm-state-size": vm_state, "id": "1"}]})


async def backend(monkeypatch, accel, vm_state):
    b = _backend_with(accel)
    b.qemu_img = "qemu-img"
    await b.define_vm(VMSpec(name="v", disk_path="d.qcow2"))
    tools = []

    async def run_tool(*args):
        tools.append(args[1:3])
        return info(vm_state) if args[1] == "info" else ""

    async def stopped(name):
        return None

    monkeypatch.setattr(b, "_run_tool", run_tool)
    monkeypatch.setattr(b, "stop_vm", stopped)
    return b, tools


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "accel,vm_state,restores",
    [("kvm", 3 << 30, True), ("tcg", 3 << 30, True), ("kvm", 0, False), ("whpx", 3 << 30, False)],
)
async def test_revert_restores_a_memory_snapshot_where_the_accelerator_can(monkeypatch, accel, vm_state, restores):
    b, tools = await backend(monkeypatch, accel, vm_state)
    assert await b.revert_to_snapshot("v", "clean-baseline")
    assert (b._loadvm.get("v") == "clean-baseline") is restores
    # -loadvm reverts the disk too; otherwise the disk is reverted offline and the VM boots
    assert (("snapshot", "-a") in tools) is not restores
    cmd = b.build_command(b._load("v"), {"qmp_port": 1, "qga_port": 2, "vnc_display": 9, "loadvm": "clean-baseline"})
    assert cmd[cmd.index("-loadvm") + 1] == "clean-baseline"


@pytest.mark.asyncio
@pytest.mark.parametrize("accel,saved", [("kvm", True), ("whpx", False)])
async def test_the_baseline_is_taken_running_where_ram_can_be_saved(monkeypatch, accel, saved):
    from yemu.core import qemu_backend

    b, tools = await backend(monkeypatch, accel, 3 << 30)
    sent = []

    class FakeQMP:
        def __init__(self, *a, **k):
            pass

        async def command(self, name, arguments=None):
            sent.append((name, arguments))
            return ""

    async def running(name):
        return True

    async def graceful(name, timeout=120):
        sent.append(("stop", None))

    monkeypatch.setattr(qemu_backend, "QMP", FakeQMP)
    monkeypatch.setattr(b, "is_running", running)
    monkeypatch.setattr(b, "_graceful_stop", graceful)
    monkeypatch.setattr(b, "_run_state", lambda name: {"qmp_port": 1, "qga_port": 2})
    assert await b.create_snapshot("v", "clean-baseline")
    savevm = ("human-monitor-command", {"command-line": "savevm clean-baseline"})
    assert (savevm in sent) is saved
    assert (("snapshot", "-c") in tools) is not saved  # WHPX: offline, disk only, as before
    assert sent[-1] == ("stop", None) or not saved


@pytest.mark.asyncio
async def test_a_run_restored_from_memory_sets_the_guest_clock_and_reports_the_start_time(tmp_path):
    from yemu.core.orchestrator import Orchestrator
    from yemu.core.vm_manager import MockVMManager
    from yemu.storage.db import Database

    class Resumed(MockVMManager):
        synced: list = []

        def resumed(self, vm_name):
            return True

        async def sync_clock(self, vm_name):
            self.synced.append(vm_name)
            return True

    sample = tmp_path / "s.sh"
    sample.write_text("echo hi\n", encoding="utf-8")
    db = Database(str(tmp_path / "t.db"))
    await db.connect()
    notes = []
    try:
        vm = Resumed()
        orch = Orchestrator(db, vm_manager=vm, ui_callback=lambda m, s="INFO": notes.append(m))
        aid = await orch.run_analysis(str(sample), guest_os="mock-ubuntu", execution_wait=1)
        timings = json.loads((await db.get_analysis_details(aid))["scoring"])["timings"]
    finally:
        await db.close()
    assert vm.synced == ["mock-ubuntu"]
    started = [n for n in notes if n.startswith("The sample started ")]
    assert len(started) == 1 and "s after it was submitted (the VM was ready after " in started[0]
    assert 0 < timings["vm_ready"] <= timings["sample_started"]  # kept with the analysis, for comparing runs


@pytest.mark.asyncio
@pytest.mark.parametrize("cable", [None, "gateway.sock"])
async def test_an_internet_run_after_a_memory_revert_still_gets_a_clean_disk(monkeypatch, cable):
    from yemu.core import qemu_backend

    b, tools = await backend(monkeypatch, "kvm", 3 << 30)
    assert await b.revert_to_snapshot("v", "clean-baseline")
    assert ("snapshot", "-a") not in tools  # left to -loadvm
    started = []

    async def stopped(name):
        return False

    def popen(cmd, **kwargs):
        started.append(cmd)
        raise OSError("no qemu here")

    monkeypatch.setattr(b, "is_running", stopped)
    monkeypatch.setattr(qemu_backend.vnc_tls, "make", lambda folder: folder)
    monkeypatch.setattr(qemu_backend.subprocess, "Popen", popen)
    assert not await b.start_vm("v", cable=cable)
    # an internet run can't restore RAM saved on the other network, so its disk is reverted on its own
    assert (("snapshot", "-a") in tools) is bool(cable)
    assert ("-loadvm" in started[0]) is not cable
