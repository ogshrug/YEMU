import pytest

from yemu.core import process_dumps

MAPS = """\
1234 55d0c0000000-55d0c0001000 r-xp /usr/bin/python3.12
1234 7f0000000000-7f0000001000 rwxp
1234 7f0000100000-7f0000102000 r-xp
1234 7f0000200000-7f0000201000 rwxp /tmp/x.so
1234 7ffd00000000-7ffd00001000 r-xp [stack]
not a line
1234 7f0000300000-7f0000200000 rwxp
99999999999999999999 zz-yy rwxp
1234 7f0000400000-7f0000401000 rwxp $(reboot)
1234 7f0000500000-7f0000501000 rwxs /dev/zero (deleted)
"""
CODE = b"\x48\x31\xc0\x48\xff\xc0\xc3" + b"\x90" * 9 + b"YEMU-SELF-INJECT-TEST\x00"


def test_the_listing_is_checked_line_by_line():
    regions = process_dumps.parse_list(MAPS)
    assert [(hex(r["start"]), r["perms"], r["path"]) for r in regions] == [
        ("0x55d0c0000000", "r-xp", "/usr/bin/python3.12"),
        ("0x7f0000000000", "rwxp", ""),
        ("0x7f0000100000", "r-xp", ""),
        ("0x7f0000200000", "rwxp", "/tmp/x.so"),
        ("0x7ffd00000000", "r-xp", "[stack]"),
        ("0x7f0000400000", "rwxp", "$(reboot)"),  # only ever text
        ("0x7f0000500000", "rwxs", "/dev/zero (deleted)"),  # what Python's mmap(-1) gives
    ]  # a malformed, an inverted and an out-of-range line are dropped


def test_the_command_takes_only_numeric_pids_and_skips_the_kernels_pages():
    command = process_dumps.list_command(["12", 34])
    assert command.startswith("for p in 12 34; do") and "[vdso]" in command
    with pytest.raises(ValueError):
        process_dumps.list_command(["1; reboot"])
    dump = process_dumps.dump_command({"pid": 5, "start": 4096, "size": 8192}, "/tmp/yemu-x/region-0.bin")
    assert "if=/proc/5/mem" in dump and "skip=4096 count=8192" in dump


def test_the_caps_prefer_anonymous_memory():
    big = [{"pid": 1, "start": i << 32, "end": (i << 32) + (20 << 20), "perms": "rwxp", "path": "/x"} for i in range(9)]
    small = {"pid": 1, "start": 1 << 20, "end": 2 << 20, "perms": "rwxp", "path": ""}
    chosen = process_dumps.choose([*big, small])
    assert chosen[0]["path"] == "" and chosen[0]["size"] == 1 << 20
    assert sum(r["size"] for r in chosen) <= process_dumps.MAX_TOTAL
    assert all(r["size"] <= process_dumps.MAX_REGION for r in chosen) and chosen[1]["truncated"]


def test_what_counts():
    region = {"pid": 7, "start": 0x7F0000000000, "end": 0x7F0000001000, "perms": "rwxp", "path": "", "truncated": False}
    row = process_dumps.describe(region, CODE, {7: "python3"})
    assert row["scored"] and row["backing"] == "anonymous" and row["first_bytes"].startswith("48 31 c0")
    assert not process_dumps.describe(region, b"\0" * 4096, {7: "python3"})["scored"]  # nothing written there
    assert not process_dumps.describe(region, CODE, {7: "node"})["scored"]  # a JIT runtime's code
    assert process_dumps.describe(region, b"\x7fELF" + CODE, {7: "node"})["scored"]  # but a whole ELF counts
    shared = process_dumps.describe({**region, "perms": "rwxs", "path": "/dev/zero (deleted)"}, CODE, {7: "python3"})
    assert shared["backing"] == "anonymous" and shared["scored"]
    found, reasons = process_dumps.findings({"regions": [row]})
    assert found == {"memory_injected": 1}
    assert reasons[0]["text"].startswith("python3 (PID 7) holds code in rwxp memory with no file behind it")


@pytest.mark.asyncio
async def test_collect_copies_pulls_and_scans(tmp_path):
    guest = {}
    commands = []

    async def cmd(command):
        commands.append(command)
        if command.startswith("for p in"):
            return "7 7f0000000000-7f0000001000 rwxp\n7 7f0000100000-7f0000101000 r-xp\n"
        if command.startswith("dd "):
            target = command.split("of=")[1].split()[0]
            guest[target] = CODE if "region-0" in target else b""
            return str(len(guest[target]))
        return ""

    async def pull(guest_path, local, max_bytes):
        open(local, "wb").write(guest[guest_path][:max_bytes])
        return True

    async def scan(path):
        data = open(path, "rb").read()
        return [{"rule": "YEMU_Self_Inject_Test"}] if b"YEMU-SELF-INJECT-TEST" in data else []

    notes = []
    result = await process_dumps.collect(cmd, pull, scan, ["7"], {7: "python3"}, 42, "/tmp/yemu-w", notes.append)
    assert len(result["regions"]) == 1  # the empty copy is skipped
    row = result["regions"][0]
    assert row["yara"] == ["YEMU_Self_Inject_Test"] and row["scored"]
    assert result["matches"][0]["source"] == "dump" and result["matches"][0]["pid"] == 7
    saved = process_dumps.local_path(42, row)
    assert saved.read_bytes() == CODE and saved.name == f"{row['sha256']}.bin"
    assert not list(saved.parent.glob(".region-*"))
    assert commands[-1] == "rm -f /tmp/yemu-w/region-*.bin"
