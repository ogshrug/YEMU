import asyncio
import json
from pathlib import Path

import pytest

from yemu import config as yemu_config
from yemu.core.orchestrator import Orchestrator
from yemu.core.qemu_backend import QemuBackend
from yemu.core.vm_manager import MockVMManager
from yemu.storage.db import Database


async def _two_runs(tmp_path, parallel):
    cfg = yemu_config.load()
    cfg["analysis"].update(parallel=parallel, execution_wait=0)
    db = Database(str(tmp_path / "t.db"))
    await db.connect()
    messages = []
    backend = MockVMManager()
    discarded = []
    real_discard = backend.discard_clone

    async def discard(name):
        discarded.append(name)
        await real_discard(name)

    backend.discard_clone = discard  # type: ignore[method-assign]
    try:
        runs = []
        for n in range(2):
            sample = tmp_path / f"s{n}.sh"
            sample.write_text("echo hi\n", encoding="utf-8")
            orch = Orchestrator(db, vm_manager=backend, ui_callback=lambda m, s="INFO": messages.append(m), config=cfg)
            runs.append(orch.run_analysis(str(sample), guest_os="mock-ubuntu"))
        ids = await asyncio.gather(*runs)
        details = [await db.get_analysis_details(i) if i else None for i in ids]
    finally:
        await db.close()
    return ids, details, messages, discarded


@pytest.mark.asyncio
async def test_a_busy_vm_runs_the_next_analysis_on_a_clone(tmp_path):
    ids, details, messages, discarded = await _two_runs(tmp_path, parallel=2)
    assert all(ids) and all(d["status"] == "completed" for d in details)
    assert [d["guest_os"] for d in details] == ["mock-ubuntu", "mock-ubuntu"]  # recorded under the VM's name
    assert "mock-ubuntu is busy; running on its clone mock-ubuntu.clone1." in messages
    assert discarded == ["mock-ubuntu.clone1"]


@pytest.mark.asyncio
async def test_without_parallel_a_busy_vm_refuses(tmp_path):
    ids, _details, messages, discarded = await _two_runs(tmp_path, parallel=1)
    assert sorted(i is None for i in ids) == [False, True]  # either one may get the VM first
    assert any("busy with another analysis" in m and "[analysis].parallel" in m for m in messages)
    assert discarded == []


def test_parallel_is_validated(tmp_path):
    path = tmp_path / "c.toml"
    path.write_text("[analysis]\nparallel = 40\n", encoding="utf-8")
    with pytest.raises(yemu_config.ConfigError, match="parallel must be 1 to 16"):
        yemu_config.load(path)


@pytest.fixture
def qemu(monkeypatch):
    b = QemuBackend(config={"qemu": {"bin_dir": "", "accel": "tcg", "extra_args": []}})
    b.qemu_img = "qemu-img"
    calls = []
    stamp = {"date-sec": 100}

    async def run_tool(*args, timeout=120):
        calls.append(args)
        if args[1] == "info":
            snaps = [{"id": "1", "name": "clean-baseline", "date-sec": stamp["date-sec"], "date-nsec": 5}]
            return json.dumps({"snapshots": snaps})
        Path(args[-1]).write_bytes(b"qcow2")  # convert and create write their last argument
        return ""

    monkeypatch.setattr(b, "_run_tool", run_tool)
    vm_dir = b._vm_dir("ubuntu-clean")
    b._save(
        "ubuntu-clean",
        {
            "name": "ubuntu-clean",
            "os_type": "linux",
            "ram_mb": 2048,
            "cpus": 2,
            "disk_path": str(vm_dir / "disk.qcow2"),
            "cloud_init_path": str(vm_dir / "seed.iso"),
            "network_mode": "user",
        },
    )
    return b, calls, stamp


@pytest.mark.asyncio
async def test_qemu_clone_lifecycle(qemu):
    b, calls, stamp = qemu
    name = await b.prepare_clone("ubuntu-clean", 1, "clean-baseline")
    assert name == "ubuntu-clean.clone1"
    clone = b._load(name)
    assert clone["clone_of"] == "ubuntu-clean" and clone["network_mode"] == "restricted"
    assert "cloud_init_path" not in clone and Path(clone["disk_path"]).parent.name == "ubuntu-clean.clone1"
    converts = [c for c in calls if c[1] == "convert"]
    assert len(converts) == 1 and "snapshot.name=clean-baseline" in converts[0] and "-U" in converts[0]
    vm_dir = Path(b._load("ubuntu-clean")["disk_path"]).parent
    create = next(c for c in calls if c[1] == "create")
    assert create[create.index("-b") + 1] == str(vm_dir / "base-clean-baseline-100-5-1.qcow2")
    assert create[-1] == clone["disk_path"] and "-F" in create
    assert b.list_vms() == ["ubuntu-clean"]  # clones are internal

    # a second clone and a revert reuse the export; a new snapshot gets a new one
    calls.clear()
    await b.prepare_clone("ubuntu-clean", 2, "clean-baseline")
    assert await b.revert_to_snapshot(name, "clean-baseline")
    assert not [c for c in calls if c[1] == "convert"] and len([c for c in calls if c[1] == "create"]) == 2
    stamp["date-sec"] = 200
    calls.clear()
    await b.prepare_clone("ubuntu-clean", 1, "clean-baseline")
    assert len([c for c in calls if c[1] == "convert"]) == 1
    exports = sorted(p.name for p in Path(b._load("ubuntu-clean")["disk_path"]).parent.glob("base-*.qcow2"))
    assert exports == ["base-clean-baseline-200-5-1.qcow2"]

    await b.discard_clone(name)
    assert b._load(name) is None and not b._vm_dir(name).exists()
    await b.discard_clone("ubuntu-clean")  # never removes a real VM
    assert b._load("ubuntu-clean") is not None


@pytest.mark.asyncio
async def test_qemu_clone_never_takes_over_a_real_vm(qemu):
    b, _calls, _stamp = qemu
    b._save("ubuntu-clean.clone1", {"name": "ubuntu-clean.clone1", "disk_path": "x"})
    with pytest.raises(RuntimeError, match="already exists"):
        await b.prepare_clone("ubuntu-clean", 1)


def test_cli_runs_several_samples_at_once(tmp_path, capsys):
    from yemu import cli

    samples = []
    for n in range(3):
        s = tmp_path / f"s{n}.sh"
        s.write_text("echo hi\n", encoding="utf-8")
        samples.append(str(s))
    code = cli.main(["analyze", *samples, "--jobs", "2", "--backend", "mock", "--json"])
    assert code in (0, 3)
    records = json.loads(capsys.readouterr().out)
    assert len(records) == 3 and all(r["status"] == "completed" for r in records)
    assert cli.main(["analyze", samples[0], "--jobs", "0", "--backend", "mock"]) == 2


@pytest.mark.asyncio
async def test_deleting_a_vm_removes_its_leftover_clones(qemu):
    b, _calls, _stamp = qemu
    await b.prepare_clone("ubuntu-clean", 3)
    assert b._vm_dir("ubuntu-clean.clone3").is_dir()
    assert await b.delete_vm("ubuntu-clean")
    assert not b._vm_dir("ubuntu-clean.clone3").exists() and not b._vm_dir("ubuntu-clean").exists()
