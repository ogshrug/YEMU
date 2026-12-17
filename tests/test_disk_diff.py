import shlex

import pytest

from yemu.core import disk_diff

SHA = "ab" * 32


def test_parse_report_rows_dropped_and_total():
    text = (
        "\ufeff"
        + "\n".join(
            [
                "created\t120\t/home/analyst/.config/autostart/u.desktop",
                "modified\t3.0\t/home/analyst/.bashrc",
                "deleted\t\t/home/analyst/Documents/report.odt",
                "created\t5\tC:\\Users\\analyst\\AppData\\Roaming\\winupd.cmd",
                f"dropped\t{SHA.upper()}\t8\t/tmp/.stage2",
                f"dropped\t{SHA}\t8\t/dev/shm/.copy",  # the same content twice is one file to scan
                "dropped\tnot-a-hash\t8\t/tmp/x",
                # 64 characters, but a path: it would be a host file name outside the run's folder
                f"dropped\t{('../' * 22)[:64]}\t8\t/tmp/y",
                f"dropped\t{'C:/Users/x/AppData/Roaming/Microsoft/Windows/Start Menu/Program/a'[:64]}\t8\t/tmp/z",
                "garbage line",
                "total\t9001\t",
            ]
        )
    )
    changes, dropped, total = disk_diff.parse_report(text)
    assert [c["change"] for c in changes] == ["created", "modified", "deleted", "created"]
    assert changes[1]["size"] == 3 and changes[2]["size"] == 0
    assert dropped == [{"sha256": SHA, "size": 8, "path": "/tmp/.stage2"}]
    assert total == 9001


def test_dropped_files_are_capped():
    rows = [f"dropped\t{i:064x}\t1\t/tmp/f{i}" for i in range(disk_diff.MAX_DROPPED + 7)]
    _, dropped, _ = disk_diff.parse_report("\n".join(rows))
    assert len(dropped) == disk_diff.MAX_DROPPED


def test_guest_scripts_quote_paths():
    sample = "/tmp/yemu-1/it's a sample"
    linux = disk_diff.linux_diff("/tmp/yemu-1/files.before", "/tmp/yemu-1/files.after", "/tmp/yemu-1/r", sample)
    assert shlex.quote(sample) in linux and "find" not in linux
    assert "-xdev" in disk_diff.linux_manifest("/tmp/yemu-1/files.before")
    assert "/dev/shm" in disk_diff.linux_manifest("/x")  # tmpfs mounts are searched too
    win = disk_diff.windows_diff(r"C:\yemu-1\b", r"C:\yemu-1\a", r"C:\yemu-1\r", r"C:\yemu-1\it's.exe")
    assert r"'C:\yemu-1\it''s.exe'" in win
    assert r"'C:\Program Files (x86)'" in disk_diff.windows_manifest(r"C:\yemu-1\b")


@pytest.mark.asyncio
async def test_mock_runs_show_disk_changes_without_warnings(tmp_path):
    from yemu.core.orchestrator import Orchestrator
    from yemu.core.vm_manager import MockVMManager
    from yemu.storage.db import Database

    sample = tmp_path / "s.sh"
    sample.write_text("echo hi\n", encoding="utf-8")
    db = Database(str(tmp_path / "t.db"))
    await db.connect()
    messages = []
    try:
        aid = await Orchestrator(
            db, vm_manager=MockVMManager(), ui_callback=lambda m, s="INFO": messages.append(m)
        ).run_analysis(str(sample), guest_os="mock-ubuntu")
        events = await db.get_analysis_events(aid)
    finally:
        await db.close()
    assert not any("Disk diff failed" in m for m in messages), messages
    assert any("/home/analyst/.bash_logout" in str(e) for e in events)
