import pytest

from yemu import config as yemu_config
from yemu.core import openers

PDF = {"ext": ".pdf", "os": "linux", "program": "evince", "args": "--fullscreen {file}"}
GZ = {"ext": ".tar.gz", "os": "linux", "program": "file-roller", "args": ""}
WIN = {"ext": ".pdf", "os": "windows", "program": r'"C:\Program Files\Reader\reader.exe"', "args": "/open {file}"}


def _cfg(*entries):
    return {"analysis": {"openers": list(entries)}}


def test_the_longest_matching_extension_for_the_guest_wins():
    cfg = _cfg(PDF, GZ, {"ext": ".gz", "os": "linux", "program": "gunzip"}, WIN)
    assert openers.find(cfg, "linux", "/tmp/yemu-1/Invoice.PDF") is PDF  # any case
    assert openers.find(cfg, "linux", "/tmp/yemu-1/a.tar.gz") is GZ
    assert openers.find(cfg, "windows", r"C:\yemu-1\a.pdf") is WIN
    assert openers.find(cfg, "linux", "/tmp/yemu-1/a.txt") is None
    assert openers.find(_cfg(), "windows", "a.pdf") is None


def test_the_sample_path_is_quoted_and_added_when_args_leave_it_out():
    path = "/tmp/yemu-1/it's here.pdf"
    assert openers.linux_command(PDF, path) == "evince --fullscreen '/tmp/yemu-1/it'\"'\"'s here.pdf'"
    assert openers.linux_command(GZ, "/tmp/a.tar.gz") == "file-roller /tmp/a.tar.gz"
    assert openers.windows_launch(WIN, r"C:\yemu-1\a.pdf") == (
        r"C:\Program Files\Reader\reader.exe",
        r'/open "C:\yemu-1\a.pdf"',
    )


@pytest.mark.parametrize(
    ("entry", "message"),
    [
        ({"ext": "pdf", "os": "linux", "program": "x"}, "look like .pdf"),
        ({"ext": ".pdf", "os": "mac", "program": "x"}, "linux or windows"),
        ({"ext": ".pdf", "os": "linux", "program": " "}, "program is empty"),
        ({"ext": ".pdf", "os": "linux", "program": "x", "args": "a\nb"}, "one line"),
    ],
)
def test_bad_openers_are_refused(entry, message):
    assert message in openers.problem([entry])
    assert "another opener" in openers.problem([PDF, dict(PDF)])
    assert openers.problem([PDF, WIN]) == ""  # the same type on each guest is fine


def test_openers_round_trip_through_the_config_file(tmp_path):
    path = tmp_path / "config.toml"
    cfg = yemu_config.load(path)
    assert cfg["analysis"]["openers"] == []
    cfg["analysis"]["openers"] = [PDF, WIN]
    yemu_config.save(cfg, path)
    assert yemu_config.load(path)["analysis"]["openers"] == [PDF, WIN]
    path.write_text('[[analysis.openers]]\next = ".pdf"\nos = "bsd"\nprogram = "x"\n', encoding="utf-8")
    with pytest.raises(yemu_config.ConfigError, match="linux or windows"):
        yemu_config.load(path)


@pytest.mark.asyncio
async def test_a_linux_run_opens_the_sample_with_its_opener(tmp_path):
    from yemu.core.orchestrator import Orchestrator
    from yemu.core.vm_manager import MockVMManager
    from yemu.storage.db import Database

    sample = tmp_path / "letter.pdf"
    sample.write_bytes(b"%PDF-1.4\n")
    commands = []
    backend = MockVMManager()
    real = backend.run_command

    async def run_command(vm_name, command, shell="/bin/sh", timeout=60):
        commands.append(command)
        return await real(vm_name, command, shell=shell, timeout=timeout)

    backend.run_command = run_command
    cfg = yemu_config.load()
    cfg["analysis"]["openers"] = [PDF]
    messages = []
    db = Database(str(tmp_path / "t.db"))
    await db.connect()
    try:
        orch = Orchestrator(db, vm_manager=backend, config=cfg, ui_callback=lambda m, s="INFO": messages.append(m))
        await orch.run_analysis(str(sample), guest_os="mock-ubuntu", execution_wait=5)
    finally:
        await db.close()
    assert any("evince --fullscreen /tmp/yemu-" in c and "letter.pdf" in c for c in commands)
    assert any(m.startswith("Opening the sample with evince --fullscreen {file}") for m in messages)
