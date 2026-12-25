import io
import json
import struct
import sys
import zipfile

import pytest

from yemu.core import capa_scan, export, isolate

RULE = """rule:
  meta:
    name: test executable format
    namespace: test/format
    authors:
      - yemu
    scopes:
      static: file
      dynamic: file
    att&ck:
      - Execution::Shared Modules [T1129]
    mbc:
      - Discovery::Code Discovery::Enumerate PE Sections [B0046.001]
  features:
    - or:
      - format: pe
      - format: elf
"""


def tiny_elf(path):
    """A 129-byte x86-64 ELF that exits. capa takes seconds on it; on sys.executable it took over 9 minutes on
    Linux, where python3 is an 8 MB binary with libpython built in and capa analyses every function."""
    code = bytes.fromhex("b83c00000031ff0f05")  # mov eax, 60 (exit); xor edi, edi; syscall
    base, ehdr, phdr = 0x400000, 64, 56
    header = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    header += struct.pack("<HHIQQQIHHHHHH", 2, 0x3E, 1, base + ehdr + phdr, ehdr, 0, 0, ehdr, phdr, 1, 0, 0, 0)
    size = ehdr + phdr + len(code)
    path.write_bytes(header + struct.pack("<IIQQQQQQ", 1, 5, 0, base, base, size, size, 0x1000) + code)
    return path


CAPA = {
    "capabilities": [
        {
            "name": "acquire debug privileges",
            "namespace": "host-interaction/process/modify",
            "attack": [{"id": "T1134", "name": "Access Token Manipulation", "category": "Privilege Escalation"}],
            "mbc": [],
            "matches": 1,
        },
        {
            "name": "inject shellcode",
            "namespace": "load-code/shellcode",
            "attack": [{"id": "T1055.001", "name": "Dynamic-link Library Injection", "category": "Defense Evasion"}],
            "mbc": [{"id": "E1055", "name": "Process Injection", "category": "Defense Evasion"}],
            "matches": 2,
        },
    ],
    "total": 2,
    "version": "10.0.0",
}


def test_entries_parse_attack_and_mbc():
    got = capa_scan._entries(
        ["Defense Evasion::Process Injection::Dynamic-link Library Injection [T1055.001]", "junk", "X [B0001]"]
    )
    assert got == [
        {"id": "T1055.001", "name": "Dynamic-link Library Injection", "category": "Defense Evasion"},
        {"id": "B0001", "name": "X", "category": ""},
    ]


def test_techniques_are_unique_and_list_their_capabilities():
    result = {"capabilities": CAPA["capabilities"] + [dict(CAPA["capabilities"][0], name="adjust privileges")]}
    t = capa_scan.techniques(result)
    assert [x["id"] for x in t] == ["T1055.001", "T1134"]
    assert t[1]["capabilities"] == ["acquire debug privileges", "adjust privileges"]


def _zip(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, text in files.items():
            z.writestr(name, text)
    buf.seek(0)
    return buf


@pytest.mark.capa
def test_rules_install_only_plain_yml_files(monkeypatch):
    monkeypatch.setattr(capa_scan, "version", lambda: "10.0.0")
    data = _zip({
        "capa-rules-10.0.0/a/rule.yml": RULE,
        "capa-rules-10.0.0/../../evil.yml": "x",
        "capa-rules-10.0.0/.github/ci.yml": "x",
        "capa-rules-10.0.0/README.md": "x",
    })  # fmt: skip
    assert capa_scan._install(data, "10.0.0") == 1
    files = [p.relative_to(capa_scan.rules_dir()).as_posix() for p in capa_scan.rules_dir().rglob("*") if p.is_file()]
    assert sorted(files) == [".version", "a/rule.yml"]
    assert capa_scan.rules_ready()
    with pytest.raises(capa_scan.CapaError, match="larger|more than"):
        capa_scan._install(_zip({"r/big.yml": "x" * 2_000_000}), "10.0.0", max_mb=1)
    assert (capa_scan.rules_dir() / "a" / "rule.yml").exists()  # a failed install keeps the old rules


def test_exports_carry_the_attack_techniques():
    report = {
        "id": 7, "filename": "s.exe", "sha256": "ab" * 32, "verdict": "malicious", "score": 90,
        "capa": {**CAPA, "techniques": capa_scan.techniques(CAPA)},
    }  # fmt: skip
    stix = export.to_stix(report)
    patterns = [o for o in stix["objects"] if o["type"] == "attack-pattern"]
    assert {p["external_references"][0]["external_id"] for p in patterns} == {"T1134", "T1055.001"}
    sub = next(p for p in patterns if p["name"] == "Dynamic-link Library Injection")
    assert sub["external_references"][0]["url"] == "https://attack.mitre.org/techniques/T1055/001/"
    assert sub["kill_chain_phases"] == [{"kill_chain_name": "mitre-attack", "phase_name": "defense-evasion"}]
    note = next(o for o in stix["objects"] if o["type"] == "note")
    assert {p["id"] for p in patterns} <= set(note["object_refs"])
    tags = [t["name"] for t in export.to_misp(report)["Event"]["Tag"]]
    assert 'misp-galaxy:mitre-attack-pattern="Access Token Manipulation - T1134"' in tags
    html = export.to_html(report)
    assert "Capabilities (capa)" in html and "T1055.001 Dynamic-link Library Injection" in html
    json.dumps(stix)


@pytest.mark.capa
def test_capa_runs_in_the_locked_down_worker(tmp_path):
    pytest.importorskip("capa")
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "format.yml").write_text(RULE, encoding="utf-8")
    args = {"rules": str(rules), "cache": str(tmp_path / "cache"), "target": str(tiny_elf(tmp_path / "tiny"))}
    result, lockdown = isolate.run("capa", args, timeout=120, memory_mb=4096)
    assert lockdown  # the worker really was locked down (on Linux: no new files after loading)
    assert [c["name"] for c in result["capabilities"]] == ["test executable format"]
    assert capa_scan.techniques(result)[0]["id"] == "T1129"
    assert result["capabilities"][0]["mbc"][0]["id"] == "B0046.001"


@pytest.mark.capa
def test_capa_skips_files_it_cant_analyse(tmp_path):
    pytest.importorskip("capa")
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "format.yml").write_text(RULE, encoding="utf-8")
    target = tmp_path / "notes.txt"
    target.write_text("just text", encoding="utf-8")
    args = {"rules": str(rules), "cache": str(tmp_path / "cache"), "target": str(target)}
    result, _ = isolate.run("capa", args, timeout=300, memory_mb=4096)
    assert result == {"skipped": "not a PE or ELF file"}


async def _analyse(tmp_path, monkeypatch, capa_run):
    import shutil

    from yemu import config as yemu_config
    from yemu.core import report_model
    from yemu.core.orchestrator import Orchestrator
    from yemu.core.vm_manager import MockVMManager
    from yemu.storage.db import Database

    monkeypatch.setattr(capa_scan, "version", lambda: "10.0.0")
    monkeypatch.setattr(capa_scan, "rules_ready", lambda: True)
    real_run = isolate.run

    def run(task, args, **kw):
        return capa_run(args) if task == "capa" else real_run(task, args, **kw)

    monkeypatch.setattr(isolate, "run", run)
    sample = tmp_path / ("sample.exe" if sys.platform == "win32" else "sample")
    shutil.copy(sys.executable, sample)  # a real PE (Windows) or ELF (Linux)
    cfg = yemu_config.load()
    cfg["analysis"]["execution_wait"] = 0
    db = Database(str(tmp_path / "t.db"))
    await db.connect()
    messages = []
    try:
        orch = Orchestrator(
            db, vm_manager=MockVMManager(), ui_callback=lambda m, s="INFO": messages.append(m), config=cfg
        )
        aid = await orch.run_analysis(str(sample), guest_os="mock-ubuntu")
        details = await db.get_analysis_details(aid)
        events = await db.get_analysis_events(aid)
    finally:
        await db.close()
    return report_model.build_report(details, events), messages


@pytest.mark.capa
@pytest.mark.asyncio
async def test_capa_results_reach_the_report(tmp_path, monkeypatch):
    seen = []

    def capa_run(args):
        seen.append(args)
        return CAPA, ["test"]

    report, messages = await _analyse(tmp_path, monkeypatch, capa_run)
    assert seen and seen[0]["rules"] == str(capa_scan.rules_dir())
    assert [t["id"] for t in report["capa"]["techniques"]] == ["T1055.001", "T1134"]
    assert any(m.startswith("capa: 2 capabilities, 2 ATT&CK techniques") for m in messages)
    assert report["status"] == "completed"


@pytest.mark.capa
@pytest.mark.asyncio
async def test_a_capa_failure_never_fails_the_analysis(tmp_path, monkeypatch):
    def capa_run(args):
        raise isolate.ParserError("capa: timed out")

    report, messages = await _analyse(tmp_path, monkeypatch, capa_run)
    assert report["status"] == "completed" and report["capa"] == {}
    assert report["capa_error"] == "capa: timed out"  # the report says so, instead of "no results"
    assert any("capa could not analyse the file" in m for m in messages)
