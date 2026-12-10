import pytest

from yemu.core import qemu_backend
from yemu.core.qemu_backend import QemuBackend
from yemu.core.vm_backend import VMSpec


def _cmd(disguise=True, **vm):
    b = QemuBackend(config={"qemu": {"bin_dir": "", "accel": "tcg", "extra_args": [], "disguise": disguise}})
    b.qemu_system = "qemu-system-x86_64"
    vm = {"name": "ubuntu-clean", "os_type": "linux", "ram_mb": 2048, "cpus": 2, "disk_path": "d.qcow2", **vm}
    return b.build_command(vm, {"qmp_port": 1, "qga_port": 2, "vnc_display": 5, "relay_port": 3})


def test_disguised_guests_report_a_real_pc():
    cmd = _cmd()
    machine = cmd[cmd.index("-machine") + 1]
    assert machine.startswith("q35,") and "x-oem-id=DELL" in machine
    smbios = [cmd[i + 1] for i, c in enumerate(cmd) if c == "-smbios"]
    assert [s.split(",")[0] for s in smbios] == ["type=0", "type=1", "type=2", "type=3"]
    assert all("QEMU" not in s and ",," not in s for s in smbios)
    serial = qemu_backend.disguise_serial("ubuntu-clean")
    assert f"serial={serial}" in smbios[1] and serial == qemu_backend.disguise_serial("ubuntu-clean")
    # a clone looks like the VM it was made from
    assert (
        f"serial={serial}"
        in [cmd[i + 1] for i, c in enumerate(_cmd(name="x.clone1", clone_of="ubuntu-clean")) if c == "-smbios"][1]
    )


def test_disguise_off_keeps_qemus_names():
    cmd = _cmd(disguise=False)
    assert cmd[cmd.index("-machine") + 1] == "q35" and "-smbios" not in cmd


def test_mac_only_for_vms_that_have_one():
    nic = next(c for c in _cmd(network_mode="restricted") if c.startswith("virtio-net-pci"))
    assert "mac=" not in nic  # an older VM's network config may be tied to QEMU's address
    nic = next(c for c in _cmd(network_mode="restricted", mac="3c:fd:fe:01:02:03") if c.startswith("virtio-net-pci"))
    assert nic.endswith(",mac=3c:fd:fe:01:02:03")


@pytest.mark.asyncio
async def test_new_vms_get_an_intel_mac_that_redefining_keeps():
    b = QemuBackend(config={"qemu": {"bin_dir": "", "accel": "tcg", "extra_args": []}})
    spec = VMSpec(name="fresh-vm", disk_path="d.qcow2")
    await b.define_vm(spec)
    mac = b._load("fresh-vm")["mac"]
    assert mac[:8] in qemu_backend.INTEL_OUIS and len(mac) == 17
    await b.define_vm(spec)
    assert b._load("fresh-vm")["mac"] == mac


@pytest.mark.asyncio
async def test_the_mouse_moves_while_the_sample_runs(tmp_path):
    from yemu import config as yemu_config
    from yemu.core.orchestrator import Orchestrator
    from yemu.core.vm_manager import MockVMManager
    from yemu.storage.db import Database

    cfg = yemu_config.load()
    db = Database(str(tmp_path / "t.db"))
    await db.connect()
    sample = tmp_path / "s.sh"
    sample.write_text("echo hi\n", encoding="utf-8")
    backend = MockVMManager()
    try:
        aid = await Orchestrator(db, vm_manager=backend, config=cfg).run_analysis(
            str(sample), guest_os="mock-ubuntu", execution_wait=7
        )
        assert (await db.get_analysis_details(aid))["status"] == "completed"
    finally:
        await db.close()
    assert getattr(backend, "pointer", None) is not None


def test_cli_wait_is_checked(tmp_path):
    from yemu import cli

    sample = tmp_path / "s.sh"
    sample.write_text("echo hi\n", encoding="utf-8")
    assert cli.main(["analyze", str(sample), "--backend", "mock", "--wait", "2"]) == 2
    assert cli.main(["analyze", str(sample), "--backend", "mock", "--wait", "10"]) in (0, 3)
