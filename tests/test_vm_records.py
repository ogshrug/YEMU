from datetime import date, timedelta

import pytest

from yemu.cli import main
from yemu.core import vm_records
from yemu.core.qemu_backend import QemuBackend
from yemu.core.vm_manager import MockVMManager

BUILT = date(2026, 9, 24)


def fake_clock(monkeypatch, days_after_build):
    monkeypatch.setattr(vm_records, "_today", lambda: BUILT + timedelta(days=days_after_build))


def test_the_warning_starts_two_weeks_before_the_evaluation_ends(monkeypatch):
    backend = MockVMManager()
    vm_records.record("mock-windows", evaluation=True, created=BUILT)
    fake_clock(monkeypatch, 76)  # 14 days left
    assert vm_records.evaluation_warning(backend, "mock-windows") is None
    fake_clock(monkeypatch, 77)
    warning = vm_records.evaluation_warning(backend, "mock-windows")
    assert warning.startswith("mock-windows: its Windows evaluation ends in 13 days, on 23 Dec 2026.")
    assert "--iso" in warning
    fake_clock(monkeypatch, 89)
    assert "ends in 1 day," in vm_records.evaluation_warning(backend, "mock-windows")
    fake_clock(monkeypatch, 120)
    assert "evaluation ended on 23 Dec 2026" in vm_records.evaluation_warning(backend, "mock-windows")


def test_no_warning_for_a_licensed_install_a_linux_vm_or_one_yemu_knows_nothing_of(monkeypatch):
    backend = MockVMManager()
    fake_clock(monkeypatch, 200)
    vm_records.record("licensed", evaluation=False, created=BUILT)  # installed with --iso, or a Linux VM
    assert vm_records.evaluation_warning(backend, "licensed") is None
    assert vm_records.evaluation_warning(backend, "mock-ubuntu") is None  # no record, and not Windows


def test_a_windows_vm_from_before_the_records_counts_from_its_folder(monkeypatch, tmp_path):
    backend = QemuBackend(config={"qemu": {"bin_dir": "", "accel": "tcg", "extra_args": []}})
    monkeypatch.setattr(backend, "guest_os", lambda name: "windows")
    monkeypatch.setattr(backend, "created", lambda name: BUILT)
    fake_clock(monkeypatch, 85)
    assert "ends in 5 days" in vm_records.evaluation_warning(backend, "old-win")
    monkeypatch.setattr(backend, "created", lambda name: None)  # a backend that can't tell: no warning
    assert vm_records.evaluation_warning(backend, "old-win") is None


def test_the_qemu_backend_knows_when_a_vm_folder_was_made(monkeypatch, tmp_path):
    backend = QemuBackend(config={"qemu": {"bin_dir": "", "accel": "tcg", "extra_args": []}})
    monkeypatch.setattr(backend, "_vm_dir", lambda name: tmp_path)
    made = backend.created("x")
    assert made is None or made == date.today()  # None where the file system doesn't keep it (some Linux)
    monkeypatch.setattr(backend, "_vm_dir", lambda name: tmp_path / "missing")
    assert backend.created("x") is None


def test_vm_list_and_doctor_show_the_warning(monkeypatch, capsys):
    vm_records.record("mock-windows", evaluation=True, created=BUILT)
    fake_clock(monkeypatch, 80)
    assert main(["vm", "list", "--backend", "mock"]) == 0
    assert "! mock-windows: its Windows evaluation ends in 10 days" in capsys.readouterr().out
    monkeypatch.setattr(MockVMManager, "guest_os", lambda self, name: "windows" if "windows" in name else "linux")
    from yemu import config as yemu_config

    cfg = yemu_config.load()
    cfg["vm"]["backend"] = "mock"
    yemu_config.save(cfg)
    assert main(["doctor"]) == 0
    out = capsys.readouterr().out
    assert "[--] mock-windows: Windows evaluation: mock-windows: its Windows evaluation ends in 10 days" in out


@pytest.mark.asyncio
async def test_provisioning_records_the_vm():
    from tests.test_qemu_backend import FakeProvisioner, RecordingMock
    from yemu.core.provisioning import provision_vm

    await provision_vm(RecordingMock(), "vm1", provisioner=FakeProvisioner(), progress=lambda m, f: None)
    assert vm_records.load()["vm1"] == {"created": date.today().isoformat(), "evaluation": False}
