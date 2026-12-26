import hashlib
import random
import struct

import pytest

from yemu.core import static_info
from yemu.core.threat_scorer import ThreatScorer


def _elf(sections=True, upx=False):
    names = b"\0.text\0.shstrtab\0" + (b"UPX0\0" if upx else b"")
    text = b"\x90" * 64 + b"http://45.9.148.10/bot.x86\0" + b"93.184.216.34\0"
    header_size, text_off = 64, 64
    names_off = text_off + len(text)
    shoff = names_off + len(names)
    shdrs = b"\0" * 64
    shdrs += struct.pack("<IIQQQQIIQQ", 1, 1, 6, 0, text_off, len(text), 0, 0, 16, 0)  # .text: alloc + exec
    shdrs += struct.pack("<IIQQQQIIQQ", 7, 3, 0, 0, names_off, len(names), 0, 0, 1, 0)  # .shstrtab
    if upx:
        shdrs += struct.pack("<IIQQQQIIQQ", 17, 1, 6, 0, text_off, len(text), 0, 0, 16, 0)
    count = len(shdrs) // 64 if sections else 0
    ident = b"\x7fELF" + bytes([2, 1, 1]) + b"\0" * 9
    header = ident + struct.pack(
        "<HHIQQQIHHHHHH", 2, 62, 1, 0x401000, 0, shoff if sections else 0, 0, header_size, 0, 0, 64, count, 2
    )
    return header + text + names + (shdrs if sections else b"")


def _pe(functions=("GetProcAddress", "LoadLibraryA", "ExitProcess", "CreateFileW", "ReadFile", "WriteFile",
                   "CloseHandle"), entry=0x1000):  # fmt: skip
    data = bytearray(0xA00)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x40)
    data[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 0x44, 0x8664, 1, 0, 0, 0, 240, 0x22)
    opt = 0x58
    struct.pack_into("<H", data, opt, 0x20B)
    struct.pack_into("<I", data, opt + 16, entry)
    struct.pack_into("<H", data, opt + 68, 3)
    struct.pack_into("<I", data, opt + 108, 16)
    struct.pack_into("<II", data, opt + 112 + 8, 0x1100, 40)  # import directory
    table = opt + 240
    struct.pack_into("<8sIIII", data, table, b".text", 0x1000, 0x1000, 0x800, 0x200)
    struct.pack_into("<I", data, table + 36, 0x60000020)
    rva = lambda r: 0x200 + r - 0x1000  # noqa: E731
    struct.pack_into("<IIIII", data, rva(0x1100), 0x1200, 0, 0, 0x1180, 0x1200)
    data[rva(0x1180) : rva(0x1180) + 13] = b"KERNEL32.dll\0"
    for i, name in enumerate(functions):
        hint = 0x1300 + 0x20 * i
        struct.pack_into("<Q", data, rva(0x1200) + 8 * i, hint)
        data[rva(hint) + 2 : rva(hint) + 3 + len(name)] = name.encode() + b"\0"
    data[0x900:0x930] = b"version 6.0.0.0\0http://185.220.101.4:8080/gate\0"
    return bytes(data)


def test_elf_headers_sections_and_indicators():
    info = static_info.analyse(_elf())
    assert info["type"] == "ELF 64-bit x86-64 executable" and info["format"] == "elf"
    assert [s["name"] for s in info["sections"]] == [".text", ".shstrtab"] and info["sections"][0]["executable"]
    assert info["strong"] == [] and info.get("stripped") is True
    assert info["indicators"]["urls"] == ["http://45.9.148.10/bot.x86"]
    assert info["indicators"]["ips"] == ["45.9.148.10", "93.184.216.34"]  # in the URL, and a whole string


def test_elf_signs_that_score():
    assert static_info.analyse(_elf(sections=False))["strong"] == [
        "ELF without section headers (stripped to hinder analysis)"
    ]
    upx = static_info.analyse(_elf(upx=True))
    assert upx["packer"] == "UPX" and upx["strong"] == ["packed with UPX"]


def test_pe_imports_and_signals():
    info = static_info.analyse(_pe())
    assert info["type"] == "PE32+ executable (console) x86-64" and not info["dotnet"]
    assert info["imports"] == {"libraries": ["kernel32.dll"], "functions": list(_pe.__defaults__[0])}
    assert info["signals"] == [] and info["strong"] == []
    # a PE's version numbers aren't IPs; one in a URL with a port is
    assert info["indicators"]["ips"] == ["185.220.101.4"]

    inject = static_info.analyse(_pe(("OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread")))
    assert inject["strong"] == [
        "imports for injecting code into other processes (CreateRemoteThread, VirtualAllocEx, WriteProcessMemory)"
    ]
    few = static_info.analyse(_pe(("LoadLibraryA", "GetProcAddress")))
    assert few["signals"] == ["only 2 imports, resolving the rest at run time (packed or hiding)"]
    assert few["strong"] == []  # signed installers do this too (Firefox, Rufus)
    assert static_info.analyse(_pe(entry=0x9000))["strong"] == ["entry point outside every section"]


def test_other_types():
    assert static_info.analyse(b"#!/bin/sh\necho hi\n")["type"] == "script (/bin/sh)"
    assert static_info.analyse(b"!<arch>\ndebian-binary   ")["type"] == "Debian package"
    assert static_info.analyse(b"")["type"] == "data"


def test_malformed_input_never_raises():
    rng = random.Random(7)
    for good in (_elf(), _elf(sections=False), _pe()):
        for cut in range(0, len(good), 7):
            static_info.analyse(good[:cut])
        for _ in range(300):
            bad = bytearray(good)
            for _ in range(rng.randint(1, 12)):
                bad[rng.randrange(len(bad))] = rng.randrange(256)
            info = static_info.analyse(bytes(bad))
            assert len(info["imports"]["functions"]) <= static_info.MAX_FUNCTIONS if "imports" in info else True


@pytest.mark.asyncio
async def test_static_analysis_in_a_run_report_and_pdf(tmp_path):
    from yemu.core.orchestrator import Orchestrator
    from yemu.core.report_generator import PDFGenerator
    from yemu.core.report_model import build_report, static_rows
    from yemu.core.vm_manager import MockVMManager
    from yemu.storage.db import Database

    sample = tmp_path / "bot"
    sample.write_bytes(_elf(sections=False))
    db = Database(str(tmp_path / "t.db"))
    await db.connect()
    try:
        aid = await Orchestrator(db, vm_manager=MockVMManager()).run_analysis(str(sample), guest_os="mock-ubuntu")
        details = await db.get_analysis_details(aid)
        events = await db.get_analysis_events(aid)
    finally:
        await db.close()
    report = build_report(details, events)
    static = report["static"]
    assert static["type"] == "ELF 64-bit x86-64 executable" and static["strong"]
    assert ("Type", "ELF 64-bit x86-64 executable") in static_rows(static)
    assert any(r["kind"] == "static" and "without section headers" in r["text"] for r in report["findings"])
    assert details["file_type"] == "ELF 64-bit x86-64 executable"
    pytest.importorskip("reportlab")
    PDFGenerator(str(tmp_path / "r.pdf")).generate(details, events)
    assert (tmp_path / "r.pdf").stat().st_size > 1000


def _signed(digest_of=None, algorithm="sha256"):
    """A PE with a signature block holding the hash of digest_of (default: of the file itself)."""
    data = bytearray(_pe())
    start, entry = len(data), 0x58 + 112 + 32
    oid = static_info.DIGESTS[algorithm]
    size = 8 + len(oid) + hashlib.new(algorithm).digest_size
    struct.pack_into("<II", data, entry, start, size)
    covered = bytes(data[: 0x58 + 64]) + bytes(data[0x58 + 68 : entry]) + bytes(data[entry + 8 :])
    return bytes(data) + b"\0" * 8 + oid + hashlib.new(algorithm, digest_of or covered).digest()


def test_a_signature_made_for_another_file_is_noticed():
    for algorithm in ("sha256", "sha1"):
        own = static_info.analyse(_signed(algorithm=algorithm))
        assert own["authenticode"] and "forged_signature" not in own
    info = static_info.analyse(_signed(b"another program"))
    assert info["forged_signature"] and not info["strong"]
    findings = {}
    static_info.add_findings(findings, info)
    assert findings["forged_signature"] and "made for another file" in findings["reasons"][0]["text"]
    assert ThreatScorer().compute(findings) == 35
    changed = bytearray(_signed())
    changed[0x900] ^= 1
    assert static_info.analyse(bytes(changed))["forged_signature"]
    assert "forged_signature" not in static_info.analyse(_signed()[:-20])  # cut off: can't tell
