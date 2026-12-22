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
    assert [s.split(",")[0] for s in smbios] == ["type=0", "type=1", "type=2", "type=3", "type=4", "type=17"]
    assert all("QEMU" not in s for s in smbios)
    assert "manufacturer=Samsung" in smbios[5] and "sock_pfx=CPU" in smbios[4]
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


def test_a_disguised_guest_has_the_smbios_structures_of_a_pc(tmp_path):
    from yemu.core import smbios

    structures = smbios.desktop(8192)
    # al-khaser takes 40 or fewer as a VM; QEMU writes about a dozen of its own
    assert len(structures) >= 40
    kinds = [s[0] for s in structures]
    for kind in (7, 8, 9, 20, 26, 27, 28, 29, 41):  # Win32_CacheMemory, _PortConnector, _SystemSlot, _Fan...
        assert kind in kinds
    handles = [int.from_bytes(s[2:4], "little") for s in structures]
    assert len(set(handles)) == len(handles) and min(handles) >= smbios.FIRST_HANDLE
    for s in structures:  # each is well formed: its declared length, then strings ending in a double NUL
        assert s.endswith(b"\0\0") and len(s) > s[1]
        assert all(part.isascii() and part for part in s[s[1] : -2].split(b"\0") if s[s[1] : -2])
    assert all(b"QEMU" not in s for s in structures)

    b = QemuBackend(config={"qemu": {"bin_dir": "", "accel": "tcg", "extra_args": [], "disguise": True}})
    files = b._write_smbios(tmp_path, {"ram_mb": 4096})
    assert len(files) == len(structures) and all((tmp_path / "smbios").joinpath(f"{i:02d}.bin").is_file()
                                                 for i in range(len(files)))  # fmt: skip
    b.qemu_system = "qemu-system-x86_64"
    vm = {"name": "w", "os_type": "windows", "ram_mb": 4096, "cpus": 2, "disk_path": "d.qcow2"}
    cmd = b.build_command(vm, {"qmp_port": 1, "qga_port": 2, "vnc_display": 5, "relay_port": 3, "smbios_files": files})
    assert [cmd[i + 1] for i, c in enumerate(cmd) if c == "-smbios" and cmd[i + 1].startswith("file=")] == [
        "file=" + f for f in files
    ]


def test_a_disguised_windows_guest_has_an_ordinary_dvd_drive():
    cmd = _cmd(os_type="windows", iso_path="win.iso")
    cd = next(c for c in cmd if c.startswith("ide-cd,"))
    assert "model=HL-DT-ST" in cd
    plain = _cmd(disguise=False, os_type="windows", iso_path="w.iso")
    assert "model=" not in next(c for c in plain if c.startswith("ide-cd,"))
