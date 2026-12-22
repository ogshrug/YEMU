import asyncio
import random

import pytest

from yemu.core import qemu_backend, user_sim
from yemu.core.vm_manager import MockVMManager


def test_clicks_stay_in_the_middle_of_the_screen():
    rng, x, y, seen = random.Random(5), 16000, 16000, set()
    for _ in range(3000):
        points, action = user_sim.plan(rng, x, y)
        x, y = points[-1]
        assert all(0 <= v <= user_sim.FULL for p in points for v in p)
        if action:
            assert user_sim.SAFE_X[0] <= x <= user_sim.SAFE_X[1] and user_sim.SAFE_Y[0] <= y <= user_sim.SAFE_Y[1]
        seen.add(action)
    assert seen == {None, "click", "double"}


def test_clicks_come_often_enough_for_a_sample_that_waits_a_few_seconds_for_one():
    # pafish's checks wait 3 s for a click, and 3 s for a double-click; a glide takes about 0.4 s
    rng, x, y = random.Random(7), 16000, 16000
    actions = []
    for _ in range(20000):
        points, action = user_sim.plan(rng, x, y)
        x, y = points[-1]
        actions.append(action)
    seconds = len(actions) * (0.4 + sum(user_sim.PAUSE) / 2)
    clicks, doubles = sum(a is not None for a in actions), actions.count("double")
    assert seconds / clicks < 2.0 and seconds / doubles < 3.0


@pytest.mark.asyncio
async def test_the_simulated_user_moves_and_clicks_until_cancelled(monkeypatch):
    real = asyncio.sleep
    monkeypatch.setattr(user_sim.asyncio, "sleep", lambda s: real(0))
    vm = MockVMManager()
    task = asyncio.create_task(user_sim.run(vm, "mock-windows", random.Random(1)))
    for _ in range(5000):
        await real(0)
        if {double for _, double in getattr(vm, "clicks", [])} == {True, False}:
            break
    assert not task.done()
    task.cancel()
    await task
    assert {double for _, double in vm.clicks} == {True, False}


@pytest.mark.asyncio
async def test_a_backend_that_cannot_move_the_pointer_ends_it():
    class Still(MockVMManager):
        async def move_pointer(self, vm_name, x, y):
            return False

    await asyncio.wait_for(user_sim.run(Still(), "mock-windows"), timeout=5)


@pytest.mark.asyncio
async def test_qemu_sends_button_events(monkeypatch):
    sent = []

    class FakeQMP:
        def __init__(self, *a, **k):
            pass

        async def command(self, name, args=None):
            sent.append((name, args["events"][0]["data"]))

    backend = qemu_backend.QemuBackend.__new__(qemu_backend.QemuBackend)
    monkeypatch.setattr(qemu_backend, "QMP", FakeQMP)
    monkeypatch.setattr(backend, "_run_state", lambda vm: {"qmp_port": 1}, raising=False)
    assert await backend.click_pointer("w", double=True)
    assert [d["down"] for _, d in sent] == [True, False, True, False]
    assert all(n == "input-send-event" and d["button"] == "left" for n, d in sent)


def test_a_disguised_whpx_guest_has_the_hosts_cpu_name(monkeypatch):
    monkeypatch.setattr(qemu_backend, "host_cpu", lambda: ("GenuineIntel", "Intel(R) Core(TM) i7, 2.90GHz"))
    cpu = qemu_backend.whpx_cpu(True)
    assert cpu.startswith(qemu_backend.WINDOWS_WHPX_CPU)
    assert "vendor=GenuineIntel,model-id=Intel(R) Core(TM) i7,, 2.90GHz,-hypervisor" in cpu  # QEMU's comma escape
    assert qemu_backend.whpx_cpu(False) == qemu_backend.WINDOWS_WHPX_CPU
    monkeypatch.setattr(qemu_backend, "host_cpu", lambda: None)
    assert qemu_backend.whpx_cpu(True) == qemu_backend.WINDOWS_WHPX_CPU
