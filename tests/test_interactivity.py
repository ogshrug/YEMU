import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import zipfile
import zlib
from email.message import EmailMessage

import pytest

from yemu.core import interactivity, isolate, lures

SAFE = "https://nam12.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil.example%2Fpay&data=05%7C01&reserved=0"


def _pdf(*uris, compressed=()):
    body = b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n"
    for n, uri in enumerate(uris, 2):
        body += b"%d 0 obj << /Type /Action /S /URI /URI (%s) >> endobj\n" % (n, uri)
    for uri in compressed:
        stream = zlib.compress(b"<< /S /URI /URI (" + uri + b") >>")
        body += b"9 0 obj << /Filter /FlateDecode /Length %d >>\nstream\n%s\nendstream endobj\n" % (len(stream), stream)
    return body + b"trailer << /Root 1 0 R >>\n%%EOF\n"


def _docx(*targets):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        rels = "".join(
            f'<Relationship Id="r{n}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/'
            f'hyperlink" Target="{t}" TargetMode="External"/>'
            for n, t in enumerate(targets)
        )
        rels += '<Relationship Id="x" Type="image" Target="media/image1.png"/>'
        z.writestr("word/_rels/document.xml.rels", f"<Relationships>{rels}</Relationships>")
    return buf.getvalue()


def _email(attachments=(), text="", html=""):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = "Billing <billing@example.com>", "you@example.org", "Invoice 4471"
    m.set_content(text or "Please see the attached invoice.")
    if html:
        m.add_alternative(html, subtype="html")
    for name, data, maintype, subtype in attachments:
        m.add_attachment(data, maintype=maintype, subtype=subtype, filename=name)
    return m.as_bytes()


# ---------------------------------------------------------------- links
@pytest.mark.parametrize(
    "wrapped,real",
    [
        (SAFE, "https://evil.example/pay"),
        (
            "https://urldefense.proofpoint.com/v2/url?u=https-3A__evil.example_a-3Fb-3D1&d=DwMF",
            "https://evil.example/a?b=1",
        ),
        ("https://urldefense.com/v3/__https://evil.example/x*3Fq=1__;JQ!!AbC$", "https://evil.example/x%3Fq=1"),
        ("https://www.google.com/url?q=https://evil.example/g&sa=D", "https://evil.example/g"),
        ("https://linkprotect.cudasvc.com/url?a=https%3a%2f%2fevil.example%2fb&c=E,1", "https://evil.example/b"),
        ("https://l.facebook.com/l.php?u=https%3A%2F%2Fevil.example%2Ff&h=AT", "https://evil.example/f"),
        # wrapped twice
        ("https://www.google.com/url?q=" + SAFE.replace("&", "%26").replace("?", "%3F"), "https://evil.example/pay"),
        ("https://example.com/plain?url=https://other.example", "https://example.com/plain?url=https://other.example"),
        ("https://www.google.com/url?q=javascript:alert(1)", "https://www.google.com/url?q=javascript:alert(1)"),
    ],
)
def test_rewritten_links_are_unwrapped(wrapped, real):
    assert lures.unwrap(wrapped) == real


@pytest.mark.parametrize(
    "lookalike",
    [
        "https://evilsafelinks.protection.outlook.com/?url=https%3A%2F%2Fevil.example%2F",
        "https://notlinkprotect.cudasvc.com/url?a=https%3A%2F%2Fevil.example%2F",
    ],
)
def test_a_lookalike_rewriter_host_is_not_unwrapped(lookalike):
    assert lures.unwrap(lookalike) == lookalike
    assert lures.unwrap(
        lookalike.replace("evilsafelinks", "eur01.safelinks").replace("notlinkprotect", "linkprotect")
    ) == ("https://evil.example/")


# ---------------------------------------------------------------- formats
def test_pdf_links_plain_compressed_escaped_and_hex():
    hexed = b"<" + b"https://hex.example/h".hex().encode() + b">"
    data = _pdf(b"https://a.example/1", b"https://b.example/p\\(2\\)", compressed=[b"https://c.example/z"])
    data = data.replace(b"trailer", b"8 0 obj << /S /URI /URI " + hexed + b" >> endobj\ntrailer")
    assert lures.pdf_links(data) == ["https://a.example/1", "https://hex.example/h", "https://c.example/z"]


def test_pdf_inflating_is_bounded():
    bomb = zlib.compress(b"\0" * (200 << 20), 9)  # 200 MB of zeros in a few hundred KB
    data = b"%PDF-1.4\n1 0 obj << /Filter /FlateDecode >>\nstream\n" + bomb + b"\nendstream\nendobj\n"
    data += b"2 0 obj << /S /URI /URI (https://after.example/) >> endobj\n"
    assert lures.pdf_links(data) == ["https://after.example/"]


def test_office_links_only_external_ones():
    data = _docx("https://evil.example/template.dotm", "http://phish.example/login")
    assert lures.kind(data, "invoice.docx") == "office"
    assert lures.office_links(data) == ["https://evil.example/template.dotm", "http://phish.example/login"]


def test_names_are_made_safe_and_unique():
    taken: set[str] = set()
    assert lures.safe_name("..\\..\\Windows\\evil.bat", taken) == "evil.bat"
    assert lures.safe_name("a&b%c^d!.pdf", taken) == "a_b_c_d_.pdf"
    assert lures.safe_name("evil.bat", taken) == "evil (2).bat"
    assert lures.safe_name("   ", taken) == "attachment"
    assert lures.safe_name('x"y.js', taken) == "x_y.js"


# ---------------------------------------------------------------- the plan, in the worker
def _plan(tmp_path, data, name):
    sample, out = tmp_path / name, tmp_path / "stages.bin"
    sample.write_bytes(data)
    result, _ = isolate.run("lures", {"path": str(sample), "name": name, "output": str(out)})
    return result, out.read_bytes()


def test_an_email_with_a_pdf_with_a_link(tmp_path):
    pdf = _pdf(SAFE.encode())
    inner = _email([("notes.docx", _docx("http://inner.example/x"), "application", "octet-stream")])
    eml = _email(
        [("Invoice 4471.pdf", pdf, "application", "pdf"), ("fwd.eml", inner, "application", "octet-stream")],
        text="Pay at https://pay.example/now.",
        html='<a href="https://pay.example/now">pay</a> <a href="https://html.example/only">x</a>',
    )
    result, blob = _plan(tmp_path, eml, "mail.eml")
    assert result["root"] == "email" and result["subject"] == "Invoice 4471"
    names = [f["name"] for f in result["files"]]
    assert names[0] == "Invoice 4471.pdf" and "notes.docx" in names
    first = result["files"][0]
    assert hashlib.sha256(blob[first["offset"] : first["offset"] + first["size"]]).hexdigest() == first["sha256"]
    urls = {lk["url"]: lk for lk in result["links"]}
    assert set(urls) == {
        "https://pay.example/now", "https://html.example/only", "https://evil.example/pay", "http://inner.example/x",
    }  # fmt: skip
    assert urls["https://evil.example/pay"]["wrapped"] == SAFE and urls["https://evil.example/pay"]["from"] == names[0]


def test_a_forwarded_message_part_is_walked_into(tmp_path):
    from email import message_from_bytes, policy

    inner = message_from_bytes(_email([("deep.pdf", _pdf(b"https://deep.example/"), "application", "pdf")]),
                               policy=policy.default)  # fmt: skip
    outer = EmailMessage()
    outer["Subject"], outer["From"] = "Fw: Invoice", "a@example.com"
    outer.set_content("see below")
    outer.add_attachment(inner)  # a proper message/rfc822 part
    result, _ = _plan(tmp_path, outer.as_bytes(), "fw.eml")
    assert [f["name"] for f in result["files"]] == ["deep.pdf"]
    assert [lk["url"] for lk in result["links"]] == ["https://deep.example/"]


def test_an_ordinary_program_has_no_stages(tmp_path):
    result, blob = _plan(tmp_path, b"MZ" + b"\0" * 500, "setup.exe")
    assert result["root"] == "file" and not result["files"] and not result["links"] and blob == b""


def test_attachments_are_capped(tmp_path):
    many = [(f"f{n}.txt", b"x", "text", "plain") for n in range(lures.MAX_FILES + 5)]
    result, _ = _plan(tmp_path, _email(many), "m.eml")
    assert len(result["files"]) == lures.MAX_FILES


def test_the_workers_answer_is_checked():
    bad = {
        "root": "email",
        "files": [
            {"name": "..\\x.bat", "offset": 0, "size": 1},
            {"name": "ok.pdf", "offset": 0, "size": 3, "kind": "pdf"},
        ],
        "links": [{"url": "javascript:alert(1)"}, {"url": "https://fine.example/a"}],
    }
    checked = interactivity._checked(bad)
    assert [f["name"] for f in checked["files"]] == ["ok.pdf"]
    assert [lk["url"] for lk in checked["links"]] == ["https://fine.example/a"]
    with pytest.raises(ValueError):
        interactivity._checked([])


def test_guest_logs_are_read_defensively():
    lines = [
        "\ufeff" + json.dumps({"t": 2.0, "kind": "click", "text": "Run in \"Open File - Security Warning\""}),
        json.dumps({"t": 1.0, "kind": "open", "text": "C:\\yemu-1\\m.eml.d\\a.pdf"}),
        json.dumps({"t": 3.0, "kind": "rm -rf", "text": "x"}),
        "download\thttp://a.example/s.sh -> /w/stages/s.sh (10 bytes)",
        "not json {",
        json.dumps(["list"]),
        json.dumps({"kind": "stages-done", "text": ""}),
        json.dumps({"kind": "open", "text": "y" * 5000}),
    ]
    steps = interactivity.parse_steps(lines)
    assert [s["kind"] for s in steps] == ["download", "open", "open", "click"]
    assert max(len(s["text"]) for s in steps) == 400


@pytest.mark.skipif(sys.platform == "win32" or not shutil.which("sh"), reason="needs a POSIX shell")
def test_the_linux_opener_runs_scripts_and_downloads(tmp_path):
    stages, log = tmp_path / "stages", tmp_path / "steps"
    stages.mkdir()
    marker = tmp_path / "reached"
    script = stages / "stage.sh"
    script.write_text(f"#!/bin/sh\ntouch {marker}\n", encoding="utf-8")
    download = tmp_path / "served.sh"
    download.write_text(f"#!/bin/sh\ntouch {marker}2\n", encoding="utf-8")
    body = (
        interactivity.LINUX_OPENER.format(stages=str(stages), log=str(log), ua="test")
        + f"open_stage {script}\nfollow file://{download}\nsleep 1\nstep stages-done ''\n"
    )
    if not shutil.which("curl"):
        pytest.skip("needs curl")
    subprocess.run(["sh", "-c", body], check=True, timeout=30, env={**os.environ, "DISPLAY": ""})
    assert marker.exists() and (tmp_path / "reached2").exists()
    kinds = [s["kind"] for s in interactivity.parse_steps(log.read_text(encoding="utf-8").splitlines())]
    assert kinds == ["run", "download", "run"]


@pytest.mark.asyncio
async def test_a_mock_email_run_records_its_stages(tmp_path):
    from yemu.core.orchestrator import Orchestrator
    from yemu.core.vm_manager import MockVMManager
    from yemu.storage.db import Database

    sample = tmp_path / "invoice.eml"
    sample.write_bytes(_email([("Invoice.pdf", _pdf(SAFE.encode()), "application", "pdf")]))
    db = Database(str(tmp_path / "t.db"))
    await db.connect()
    backend, injected, commands = MockVMManager(), [], []
    real_inject, real_run = backend.inject_file_via_agent, backend.run_command

    async def inject(vm, local, guest):
        injected.append(guest)
        return await real_inject(vm, local, guest)

    async def run_command(vm, command, *a, **k):
        commands.append(command)
        return await real_run(vm, command, *a, **k)

    backend.inject_file_via_agent, backend.run_command = inject, run_command
    try:
        orch = Orchestrator(db, vm_manager=backend)
        aid = await orch.run_analysis(str(sample), guest_os="mock-ubuntu", execution_wait=1)
        details = await db.get_analysis_details(aid)
    finally:
        await db.close()
    found = json.loads(details["scoring"])["findings"]["interaction"]
    assert found["root"] == "email" and found["subject"] == "Invoice 4471"
    assert [f["name"] for f in found["files"]] == ["Invoice.pdf"]
    assert found["links"][0]["url"] == "https://evil.example/pay"
    assert any(g.endswith("/stages/Invoice.pdf") for g in injected) and any(g.endswith("/ui/open.sh") for g in injected)
    assert any("sh " in c and "/ui/open.sh" in c for c in commands)  # run under the tracer in place of the email


def test_a_qr_code_in_an_attached_picture(tmp_path):
    zxingcpp = pytest.importorskip("zxingcpp")
    from PIL import Image

    code = zxingcpp.create_barcode("https://qr.example/pay?id=7", zxingcpp.BarcodeFormat.QRCode)
    buf = io.BytesIO()
    Image.fromarray(code.to_image(scale=6)).save(buf, "PNG")
    result, _ = _plan(tmp_path, _email([("scan me.png", buf.getvalue(), "image", "png")]), "qr.eml")
    assert result["qr"] and [lk["url"] for lk in result["links"]] == ["https://qr.example/pay?id=7"]
    assert lures.qr_links(b"\x89PNG\r\n\x1a\n" + b"\0" * 100) == []  # a broken picture: nothing, no error


def test_parsing_imports_nothing_after_the_lockdown(tmp_path):
    """The Linux worker can't open files once it's locked down, so prepare() must load every module parsing uses
    (checked in a fresh interpreter, where nothing else has imported them)."""
    attachments = [
        ("INV-4471.pdf", _pdf(b"https://pay.example/x"), "application", "pdf"),
        ("notes.docx", _docx("http://inner.example/x"), "application", "octet-stream"),  # zip names: cp437
    ]
    if lures.qr_available():
        import zxingcpp
        from PIL import Image

        buf = io.BytesIO()
        code = zxingcpp.create_barcode("https://qr.example/pay", zxingcpp.BarcodeFormat.QRCode)
        Image.fromarray(code.to_image(scale=6)).save(buf, "PNG")
        attachments.append(("scan.png", buf.getvalue(), "image", "png"))
    sample = tmp_path / "mail.eml"
    sample.write_bytes(_email(attachments, html="<a href='https://html.example/'>x</a>"))
    script = (
        "import sys, json\n"
        "from yemu.core import lures\n"
        f"run = lures.prepare({{'path': {str(sample)!r}, 'name': 'mail.eml', 'output': {str(tmp_path / 'out')!r}}})\n"
        "before = set(sys.modules)\n"
        "result = run()\n"
        "print(json.dumps(sorted(set(sys.modules) - before)))\n"
    )
    out = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=True).stdout
    assert json.loads(out.strip().splitlines()[-1]) == []


@pytest.mark.asyncio
async def test_yemus_own_command_does_not_name_the_sample(monkeypatch):
    """Procmon takes every process whose command line has the sample's path for the sample's."""
    commands = []

    class Stop(Exception):
        pass

    class Windows:
        async def ps(self, script):
            commands.append(script)
            raise Stop

    run = type("Run", (), {"interaction": None, "interaction_folder": None, "windows": Windows()})()
    run.guest_sample, run.workdir = r"C:\yemu-1\a.bat", r"C:\yemu-1"
    orch = type("Orch", (), {"vm_manager": None, "_notify_ui": lambda *a: None})()
    monkeypatch.setattr(interactivity, "enabled", lambda *a: True)
    try:
        await interactivity.start_windows(orch, run)
    except Stop:
        pass
    grants = [c for c in commands[0].split(";") if "icacls" in c]
    assert len(grants) == 2 and not any(run.guest_sample in c for c in grants)


def test_the_clicker_points_at_a_button_before_pressing_it():

    script = interactivity.GUEST_SCRIPT.read_text(encoding="utf-8")
    # pafish's "plausible" dialog check: the pointer must be inside the dialog when its button is pressed
    press = script.index("Point-At $c\n")
    assert press < script.index("if ($win32) { Invoke-Win32 $c } else", press)
    assert "SetCursorPos" in script
    powershell = shutil.which("powershell") or shutil.which("pwsh")
    if powershell:
        check = (
            "$e = $null; [void][System.Management.Automation.Language.Parser]::ParseInput("
            "[Console]::In.ReadToEnd(), [ref]$null, [ref]$e); $e.Count"
        )
        out = subprocess.run(
            [powershell, "-NoProfile", "-Command", check], input=script, capture_output=True, text=True, timeout=60
        )
        assert out.stdout.strip() == "0", out.stderr
