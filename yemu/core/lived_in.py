"""
Lived-in guests (T4.2): malware that checks whether anyone uses the machine finds an owner, documents with a
history, recent files, browser history and the software people have, instead of an empty, freshly installed
box. Done once, on the provisioning network, before the clean snapshot (`provision_vm` and `yemu vm furnish`).
Each run can also set the guest's time zone and locale (`[analysis] guest_timezone` / `guest_locale`).
"""

import asyncio
import hashlib
import io
import os
import re
import shlex
import tempfile
import time
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import quote
from xml.sax.saxutils import escape

from yemu.core.vm_backend import POWERSHELL, GuestCommandError
from yemu.core.vm_catalog import ANALYST
from yemu.core.windows_guest import PRELUDE, TOOLS, q, run_script_file

PRESET_DIR = TOOLS + "\\presets"
STAGING = {"windows": TOOLS + "\\home", "linux": "/tmp/yemu-home"}

PRESETS = {
    "browser": "Firefox",
    "pdf": "a PDF reader (SumatraPDF on Windows, Atril on Linux)",
    "archive": "7-Zip",
    "office": "LibreOffice (Microsoft Office needs your own licence)",
}
DEFAULT_PRESETS = ("browser", "pdf", "archive")
GUI_PRESETS = ("browser", "pdf", "office")  # nothing to show them on a VM without a desktop

# package names per catalog distro; a missing one is reported and the rest still install
LINUX_PACKAGES = {
    "ubuntu": {
        "browser": "firefox",
        "pdf": "atril",
        "archive": "7zip unzip",
        "office": "libreoffice-writer libreoffice-calc",
    },
    "fedora": {
        "browser": "firefox",
        "pdf": "atril",
        "archive": "7zip unzip",
        "office": "libreoffice-writer libreoffice-calc",
    },
    "arch": {"browser": "firefox", "pdf": "atril", "archive": "7zip unzip", "office": "libreoffice-fresh"},
    "opensuse": {
        "browser": "MozillaFirefox",
        "pdf": "atril",
        "archive": "7zip unzip",
        "office": "libreoffice-writer libreoffice-calc",
    },
}
LINUX_INSTALL = {
    "ubuntu": "DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends",
    "fedora": "dnf install -y",
    "arch": "pacman -S --noconfirm --needed",
    "opensuse": "zypper --non-interactive install",
}
# sites a person might have open; visited once with the guest's browser while it still has internet. None that
# send a visitor on to a page for where they are (weather, maps, local news): that would put the host's location in
# the guest's history
SITES = (
    "https://www.wikipedia.org/",
    "https://www.bbc.com/news",
    "https://www.amazon.com/",
    "https://www.youtube.com/",
    "https://github.com/",
    "https://stackoverflow.com/questions",
    "https://www.office.com/",
    "https://www.nytimes.com/",
)

FIRST = ("Maria", "James", "Anna", "David", "Laura", "Thomas", "Sofia", "Daniel", "Emma", "Michael", "Julia", "Peter")
LAST = ("Fischer", "Novak", "Carter", "Lindqvist", "Moreau", "Kowalski", "Bennett", "Rossi", "Hughes", "Weber")
COMPANY = ("Northwind Logistics", "Brightline Consulting", "Halden & Partners", "Apex Facilities", "Riverbank Dental")
LAPTOP = ("thinkpad", "latitude", "elitebook", "xps", "envy")


@dataclass(frozen=True)
class Persona:
    first: str
    last: str
    company: str
    hostname: str  # Linux
    computer_name: str  # Windows: Setup names it after the account (ANALYST-XXXXXXX); this looks like a new PC's

    @property
    def full_name(self):
        return f"{self.first} {self.last}"


def persona(vm_name):
    """The same owner for the same VM name, different ones across VMs."""
    h = hashlib.sha256(vm_name.encode()).digest()
    first = FIRST[h[0] % len(FIRST)]
    letters = "".join("ABCDEFGHJKLMNPQRSTUVWXYZ0123456789"[b % 34] for b in h[4:11])
    return Persona(
        first,
        LAST[h[1] % len(LAST)],
        COMPANY[h[2] % len(COMPANY)],
        f"{first.lower()}-{LAPTOP[h[3] % len(LAPTOP)]}",
        f"DESKTOP-{letters}",
    )


def presets(value):
    """A preset list from a comma-separated string or a list; 'none' or empty means none. ValueError if unknown."""
    if isinstance(value, str):
        value = [] if value.strip().lower() in ("", "none") else value.split(",")
    names = [v.strip().lower() for v in value if v.strip()]
    unknown = [n for n in names if n not in PRESETS]
    if unknown:
        raise ValueError(f"Unknown preset {', '.join(unknown)}: choose from {', '.join(PRESETS)} or none.")
    return list(dict.fromkeys(names))


# ---------------------------------------------------------------- documents


def _zip(files, when):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, text in files.items():
            info = zipfile.ZipInfo(name, date_time=time.localtime(when)[:6])
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, text)
    return out.getvalue()


XML = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
OPC = "http://schemas.openxmlformats.org"


def docx(paragraphs, when):
    body = "".join(f'<w:p><w:r><w:t xml:space="preserve">{escape(p)}</w:t></w:r></w:p>' for p in paragraphs)
    return _zip(
        {
            "[Content_Types].xml": f'{XML}<Types xmlns="{OPC}/package/2006/content-types">'
            f'<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            f'<Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" '
            f'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>',
            "_rels/.rels": f'{XML}<Relationships xmlns="{OPC}/package/2006/relationships"><Relationship Id="rId1" '
            f'Type="{OPC}/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
            "</Relationships>",
            "word/document.xml": f'{XML}<w:document xmlns:w="{OPC}/wordprocessingml/2006/main"><w:body>{body}'
            f"</w:body></w:document>",
        },
        when,
    )


def xlsx(rows, when):
    def cell(r, c, v):
        ref = f"{chr(65 + c)}{r}"
        if isinstance(v, (int, float)):
            return f'<c r="{ref}"><v>{v}</v></c>'
        return f'<c r="{ref}" t="inlineStr"><is><t>{escape(str(v))}</t></is></c>'

    data = "".join(
        f'<row r="{r}">' + "".join(cell(r, c, v) for c, v in enumerate(row)) + "</row>" for r, row in enumerate(rows, 1)
    )
    sheet = "application/vnd.openxmlformats-officedocument.spreadsheetml"
    return _zip(
        {
            "[Content_Types].xml": f'{XML}<Types xmlns="{OPC}/package/2006/content-types">'
            f'<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            f'<Default Extension="xml" ContentType="application/xml"/>'
            f'<Override PartName="/xl/workbook.xml" ContentType="{sheet}.sheet.main+xml"/>'
            f'<Override PartName="/xl/worksheets/sheet1.xml" ContentType="{sheet}.worksheet+xml"/></Types>',
            "_rels/.rels": f'{XML}<Relationships xmlns="{OPC}/package/2006/relationships"><Relationship Id="rId1" '
            f'Type="{OPC}/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>',
            "xl/workbook.xml": f'{XML}<workbook xmlns="{OPC}/spreadsheetml/2006/main" '
            f'xmlns:r="{OPC}/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/>'
            f"</sheets></workbook>",
            "xl/_rels/workbook.xml.rels": f'{XML}<Relationships xmlns="{OPC}/package/2006/relationships">'
            f'<Relationship Id="rId1" Type="{OPC}/officeDocument/2006/relationships/worksheet" '
            f'Target="worksheets/sheet1.xml"/></Relationships>',
            "xl/worksheets/sheet1.xml": f'{XML}<worksheet xmlns="{OPC}/spreadsheetml/2006/main"><sheetData>{data}'
            f"</sheetData></worksheet>",
        },
        when,
    )


def pdf(lines):
    def esc(s):
        return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    text = "BT /F1 11 Tf 72 760 Td 15 TL " + " ".join(f"({esc(line)}) '" for line in lines) + " ET"
    stream = text.encode("latin-1", "replace")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> "
        b"/Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream",
    ]
    out, offsets = b"%PDF-1.4\n", []
    for i, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % i + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    out += b"".join(b"%010d 00000 n \n" % o for o in offsets)
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objects) + 1, xref)
    return out


def documents(who, now=None):
    """(folder, file name, content, modified time) for the owner's files, dated over the last few months."""
    now = now or time.time()
    day = 86400
    year = datetime.fromtimestamp(now).year
    boss = f"{FIRST[(FIRST.index(who.first) + 3) % len(FIRST)]} {LAST[(LAST.index(who.last) + 2) % len(LAST)]}"
    files = [
        (
            "Documents",
            f"Budget {year}.xlsx",
            64,
            lambda t: xlsx(
                [
                    ("Item", "Q1", "Q2", "Q3", "Q4"),
                    ("Rent", 4200, 4200, 4350, 4350),
                    ("Travel", 1180, 960, 1420, 800),
                    ("Software", 640, 640, 700, 700),
                    ("Training", 300, 0, 950, 450),
                    ("Total", 6320, 5800, 7420, 6300),
                ],
                t,
            ),
        ),
        (
            "Documents",
            "Meeting notes.docx",
            9,
            lambda t: docx(
                [
                    f"Team meeting, {who.company}",
                    f"Attendees: {who.full_name}, {boss}",
                    "- Supplier contract renewal: waiting on legal",
                    "- New starter laptop order by Friday",
                    f"- {boss} to send the revised Q3 forecast",
                ],
                t,
            ),
        ),
        (
            "Documents",
            "Cover letter.docx",
            141,
            lambda t: docx(
                [
                    "Dear hiring manager,",
                    f"I am writing to apply for the operations role. At {who.company} I have",
                    "run purchasing and supplier relations for four years.",
                    "Kind regards,",
                    who.full_name,
                ],
                t,
            ),
        ),
        ("Documents", "passwords - old.txt", 200, lambda t: b"wifi home: see router sticker\r\nbank: ask Tom\r\n"),
        (
            "Documents",
            "todo.txt",
            2,
            lambda t: ("- call dentist\r\n- renew car insurance\r\n- send expenses to " + boss + "\r\n").encode(),
        ),
        (
            "Downloads",
            f"Invoice_{year}-{(int(now) // day) % 900 + 100}.pdf",
            21,
            lambda t: pdf(
                [
                    "INVOICE",
                    f"Bill to: {who.full_name}, {who.company}",
                    "Office chairs (4)    EUR 1,196.00",
                    "Delivery             EUR    45.00",
                    "Total due            EUR 1,241.00",
                    "Payment within 30 days.",
                ]
            ),
        ),
        (
            "Downloads",
            "boarding-pass.pdf",
            47,
            lambda t: pdf(
                [
                    "BOARDING PASS",
                    f"Passenger: {who.last.upper()}/{who.first.upper()}",
                    "Flight: LX 1613",
                    "Seat: 14C   Gate: B32   Boarding: 07:15",
                ]
            ),
        ),
        (
            "Downloads",
            "Employee handbook.pdf",
            98,
            lambda t: pdf(
                [
                    f"{who.company} employee handbook",
                    "1. Working hours and leave",
                    "2. Expenses",
                    "3. IT and acceptable use",
                ]
            ),
        ),
        (
            "Desktop",
            "Project timeline.xlsx",
            5,
            lambda t: xlsx(
                [
                    ("Task", "Owner", "Due"),
                    ("Requirements", who.first, "done"),
                    ("Vendor shortlist", boss, "next week"),
                    ("Pilot", who.first, "end of month"),
                ],
                t,
            ),
        ),
        ("Desktop", "notes.txt", 1, lambda t: b"pick up parcel\r\nquarterly review Thursday 10:00\r\n"),
    ]
    out = []
    for i, (folder, name, age, make) in enumerate(files):
        when = now - age * day - (i * 3517) % day  # an hour of the day that isn't the same for every file
        out.append((folder, name, make(when), when))
    return out


# ---------------------------------------------------------------- furnishing


async def _windows_presets(backend, vm_name, chosen, provisioner, report):
    installers = []
    for name in chosen:
        if name in provisioner.WINDOWS_PRESETS:
            installers.append((name, await asyncio.to_thread(provisioner.download_preset, name)))
    if not installers:
        return
    report(f"Installing {', '.join(PRESETS[n].split(' (')[0] for n, _ in installers)} in the guest...")
    lines = [PRELUDE, "$ErrorActionPreference = 'Continue'"]
    await backend.run_command(
        vm_name, f"New-Item -ItemType Directory -Force {q(PRESET_DIR)} | Out-Null", shell=POWERSHELL, timeout=60
    )
    for name, local in installers:
        target = PRESET_DIR + "\\" + os.path.basename(local)
        if not await backend.inject_file_via_agent(vm_name, local, target):
            report(f"Could not copy the {name} installer into the guest; skipping it.")
            continue
        command = provisioner.WINDOWS_PRESETS[name].command.format(path=target)
        lines.append(f"$p = Start-Process -Wait -PassThru {command}; \"{name} $($p.ExitCode)\"")
    lines.append(f"Remove-Item -Recurse -Force {q(PRESET_DIR)}")
    out = await run_script_file(backend, vm_name, "\n".join(lines), "presets.ps1", timeout=1800)
    failed = [w[0] for w in (line.split() for line in out.splitlines()) if len(w) == 2 and w[1] not in ("0", "3010")]
    if failed:
        report(f"These presets did not install: {', '.join(failed)}.")


WINDOWS_BROWSE = r"""
$edge = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
foreach ($u in $args) {
    Start-Process $edge -ArgumentList '--no-first-run', '--no-default-browser-check', $u
    Start-Sleep 12
}
Start-Sleep 20
# closed, not killed, so Edge writes its history out
Get-Process msedge -ErrorAction SilentlyContinue | ForEach-Object { $_.CloseMainWindow() | Out-Null }
Start-Sleep 20
Stop-Process -Name msedge -Force -ErrorAction SilentlyContinue
"""


def windows_script(who, docs, staged):
    """Puts the documents in the analyst's folders with their dates, adds them to Recent and names the owner."""
    home = "C:\\Users\\" + ANALYST
    recent = home + "\\AppData\\Roaming\\Microsoft\\Windows\\Recent"
    lines = [
        PRELUDE,
        "$ErrorActionPreference = 'Continue'",
        f"Set-LocalUser -Name {q(ANALYST)} -FullName {q(who.full_name)}",
        # takes effect on the next boot, which is the one onto the isolated network
        f"$name = {q(who.computer_name)}",
        "if ($env:COMPUTERNAME -ne $name) { Rename-Computer -NewName $name -Force }",
        "$cv = 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'",
        f"Set-ItemProperty $cv RegisteredOwner {q(who.full_name)}",
        f"Set-ItemProperty $cv RegisteredOrganization {q(who.company)}",
        f"$recent = {q(recent)}",
        "New-Item -ItemType Directory -Force $recent | Out-Null",
        "$shell = New-Object -ComObject WScript.Shell",
    ]
    for (folder, name, _, when), source in zip(docs, staged, strict=True):
        stamp = datetime.fromtimestamp(when).strftime("%Y-%m-%dT%H:%M:%S")
        where = home + "\\" + folder
        dest = where + "\\" + name
        lines += [
            f"New-Item -ItemType Directory -Force {q(where)} | Out-Null",
            f"Move-Item -Force {q(source)} {q(dest)}",
            f"$t = [datetime]{q(stamp)}; $f = Get-Item -LiteralPath {q(dest)}; "
            "$f.CreationTime = $t; $f.LastWriteTime = $t; $f.LastAccessTime = $t",
            f"$k = Join-Path $recent {q(name + '.lnk')}; $l = $shell.CreateShortcut($k); "
            f"$l.TargetPath = {q(dest)}; $l.Save(); (Get-Item -LiteralPath $k).LastWriteTime = $t",
        ]
    lines.append(f"Remove-Item -Recurse -Force -ErrorAction SilentlyContinue {q(STAGING['windows'])}")
    lines.append("'YEMU_FURNISHED'")
    return "\n".join(lines)


async def _windows_browse(backend, vm_name, report):
    report("Building up browser history...")
    script = rf"{TOOLS}\browse.ps1"
    fd, local = tempfile.mkstemp(suffix=".ps1")
    with os.fdopen(fd, "w", encoding="utf-8-sig") as f:
        f.write(WINDOWS_BROWSE)
    try:
        if not await backend.inject_file_via_agent(vm_name, local, script):
            report("Could not copy the browsing script into the guest; no browser history.")
            return
    finally:
        os.remove(local)
    command = (
        f"$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "
        f"{q('-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File ' + script + ' ' + ' '.join(SITES))}; "
        f"$p = New-ScheduledTaskPrincipal -UserId {q(ANALYST)} -LogonType Interactive -RunLevel Limited; "
        "Register-ScheduledTask -TaskName yemu-browse -Action $a -Principal $p -Force | Out-Null; "
        "Start-ScheduledTask -TaskName yemu-browse; Start-Sleep 5; "
        "for ($n = 0; $n -lt 60 -and (Get-ScheduledTask -TaskName yemu-browse).State -eq 'Running'; $n++) "
        "{ Start-Sleep 5 }; Unregister-ScheduledTask -TaskName yemu-browse -Confirm:$false; "
        f"Remove-Item -Force {q(script)}"
    )
    await backend.run_command(vm_name, PRELUDE + command, shell=POWERSHELL, timeout=420)


def linux_script(who, docs, staged, sites=SITES, browse=True):
    """Same for a Linux guest: hostname, the owner's name, dated files in their home and recently-used.xbel."""
    home = f"/home/{ANALYST}"
    lines = [
        f"hostnamectl set-hostname {shlex.quote(who.hostname)} 2>/dev/null || "
        f"echo {shlex.quote(who.hostname)} >/etc/hostname",
        f"sed -i 's/^127\\.0\\.1\\.1.*/127.0.1.1 {who.hostname}/' /etc/hosts",
        # cloud-init would put the VM's name back as the hostname on the next boot
        "mkdir -p /etc/cloud/cloud.cfg.d && echo 'preserve_hostname: true' >/etc/cloud/cloud.cfg.d/99-yemu.cfg",
        f"chfn -f {shlex.quote(who.full_name)} {ANALYST} 2>/dev/null || "
        f"usermod -c {shlex.quote(who.full_name)} {ANALYST}",
    ]
    bookmarks = []
    for (folder, name, _, when), source in zip(docs, staged, strict=True):
        dest = f"{home}/{folder}/{name}"
        lines += [
            f"mkdir -p {shlex.quote(f'{home}/{folder}')}",
            f"mv -f {shlex.quote(source)} {shlex.quote(dest)}",
            f"touch -d @{int(when)} {shlex.quote(dest)}",
        ]
        stamp = datetime.fromtimestamp(when, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        href = "file://" + quote(dest)
        bookmarks.append(
            f'  <bookmark href="{escape(href)}" added="{stamp}" modified="{stamp}" visited="{stamp}">'
            '<info><metadata owner="http://freedesktop.org"><mime:mime-type type="application/octet-stream"/>'
            "</metadata></info></bookmark>"
        )
    xbel = (
        '<?xml version="1.0" encoding="UTF-8"?>\n<xbel version="1.0" '
        'xmlns:bookmark="http://www.freedesktop.org/standards/desktop-bookmarks" '
        'xmlns:mime="http://www.freedesktop.org/standards/shared-mime-info">\n' + "\n".join(bookmarks) + "\n</xbel>\n"
    )
    lines += [
        f"mkdir -p {home}/.local/share",
        f"printf %s {shlex.quote(xbel)} >{home}/.local/share/recently-used.xbel",
    ]
    if browse:  # headless, as the analyst: the desktop only starts after the next boot
        visits = " ".join(
            f"timeout 40 setpriv --reuid={ANALYST} --regid={ANALYST} --init-groups env HOME={home} "
            f"firefox --headless {shlex.quote(s)} >/dev/null 2>&1;"
            for s in sites
        )
        lines.append(f"if command -v firefox >/dev/null; then {visits} fi")
    lines += [f"chown -R {ANALYST}:{ANALYST} {home}", "echo YEMU_FURNISHED"]
    return "\n".join(lines)


async def furnish(backend, vm_name, distro, chosen, provisioner, report, desktop=True, lived_in=True):
    """Installs the chosen presets and makes the guest look used. Runs on the provisioning network."""
    windows = distro == "windows"
    chosen = [p for p in chosen if desktop or windows or p not in GUI_PRESETS]
    if windows:
        await _windows_presets(backend, vm_name, chosen, provisioner, report)
    elif chosen:
        names = " ".join(LINUX_PACKAGES[distro][p] for p in chosen)
        report(f"Installing {', '.join(PRESETS[p].split(' (')[0] for p in chosen)} in the guest...")
        try:
            out = await backend.run_command(
                vm_name,
                f"{LINUX_INSTALL[distro]} {names} >>/var/log/yemu-provision.log 2>&1; echo rc=$?",
                timeout=1800,
            )
        except GuestCommandError as e:
            out = str(e)
        if "rc=0" not in out:
            report("Some presets did not install (see /var/log/yemu-provision.log in the guest).")
    if not lived_in:
        return
    who = persona(vm_name)
    report(f"Making the guest look lived-in (owner {who.full_name}, documents, recent files, browser history)...")
    docs = documents(who)
    staging = STAGING["windows" if windows else "linux"]
    sep = "\\" if windows else "/"
    if windows:
        await backend.run_command(
            vm_name, f"New-Item -ItemType Directory -Force {q(staging)} | Out-Null", shell=POWERSHELL, timeout=60
        )
    else:
        await backend.run_command(vm_name, f"mkdir -p {staging}", timeout=60)
    staged = []
    with tempfile.TemporaryDirectory() as tmp:
        for i, (_, name, content, _) in enumerate(docs):
            local = os.path.join(tmp, f"{i}{os.path.splitext(name)[1]}")
            with open(local, "wb") as f:
                f.write(content)
            target = f"{staging}{sep}{i}{os.path.splitext(name)[1]}"
            if not await backend.inject_file_via_agent(vm_name, local, target):
                raise GuestCommandError(f"could not copy {name} into the guest")
            staged.append(target)
    if windows:
        out = await run_script_file(backend, vm_name, windows_script(who, docs, staged), "furnish.ps1", timeout=300)
        await _windows_browse(backend, vm_name, report)
    else:
        out = await backend.run_command(vm_name, linux_script(who, docs, staged, browse=desktop), timeout=900)
    if "YEMU_FURNISHED" not in out:
        report("The guest could not be fully furnished; it works, but looks less used.")


# ---------------------------------------------------------------- per run: time zone and locale

# IANA name -> Windows time zone ID (from CLDR's windowsZones), for the zones people most often want
WINDOWS_ZONES = {
    "UTC": "UTC",
    "Europe/London": "GMT Standard Time",
    "Europe/Dublin": "GMT Standard Time",
    "Europe/Lisbon": "GMT Standard Time",
    "Europe/Berlin": "W. Europe Standard Time",
    "Europe/Amsterdam": "W. Europe Standard Time",
    "Europe/Rome": "W. Europe Standard Time",
    "Europe/Vienna": "W. Europe Standard Time",
    "Europe/Zurich": "W. Europe Standard Time",
    "Europe/Stockholm": "W. Europe Standard Time",
    "Europe/Oslo": "W. Europe Standard Time",
    "Europe/Paris": "Romance Standard Time",
    "Europe/Madrid": "Romance Standard Time",
    "Europe/Brussels": "Romance Standard Time",
    "Europe/Copenhagen": "Romance Standard Time",
    "Europe/Warsaw": "Central European Standard Time",
    "Europe/Prague": "Central Europe Standard Time",
    "Europe/Budapest": "Central Europe Standard Time",
    "Europe/Athens": "GTB Standard Time",
    "Europe/Bucharest": "GTB Standard Time",
    "Europe/Helsinki": "FLE Standard Time",
    "Europe/Kyiv": "FLE Standard Time",
    "Europe/Istanbul": "Turkey Standard Time",
    "Europe/Moscow": "Russian Standard Time",
    "Asia/Dubai": "Arabian Standard Time",
    "Asia/Riyadh": "Arab Standard Time",
    "Asia/Jerusalem": "Israel Standard Time",
    "Asia/Tehran": "Iran Standard Time",
    "Asia/Karachi": "Pakistan Standard Time",
    "Asia/Kolkata": "India Standard Time",
    "Asia/Dhaka": "Bangladesh Standard Time",
    "Asia/Bangkok": "SE Asia Standard Time",
    "Asia/Jakarta": "SE Asia Standard Time",
    "Asia/Shanghai": "China Standard Time",
    "Asia/Hong_Kong": "China Standard Time",
    "Asia/Singapore": "Singapore Standard Time",
    "Asia/Taipei": "Taipei Standard Time",
    "Asia/Seoul": "Korea Standard Time",
    "Asia/Tokyo": "Tokyo Standard Time",
    "Africa/Cairo": "Egypt Standard Time",
    "Africa/Johannesburg": "South Africa Standard Time",
    "Africa/Lagos": "W. Central Africa Standard Time",
    "Africa/Nairobi": "E. Africa Standard Time",
    "Australia/Sydney": "AUS Eastern Standard Time",
    "Australia/Melbourne": "AUS Eastern Standard Time",
    "Australia/Brisbane": "E. Australia Standard Time",
    "Australia/Perth": "W. Australia Standard Time",
    "Pacific/Auckland": "New Zealand Standard Time",
    "Pacific/Honolulu": "Hawaiian Standard Time",
    "America/Anchorage": "Alaskan Standard Time",
    "America/Los_Angeles": "Pacific Standard Time",
    "America/Vancouver": "Pacific Standard Time",
    "America/Phoenix": "US Mountain Standard Time",
    "America/Denver": "Mountain Standard Time",
    "America/Chicago": "Central Standard Time",
    "America/Mexico_City": "Central Standard Time (Mexico)",
    "America/New_York": "Eastern Standard Time",
    "America/Toronto": "Eastern Standard Time",
    "America/Bogota": "SA Pacific Standard Time",
    "America/Lima": "SA Pacific Standard Time",
    "America/Santiago": "Pacific SA Standard Time",
    "America/Sao_Paulo": "E. South America Standard Time",
    "America/Argentina/Buenos_Aires": "Argentina Standard Time",
}
LOCALE = re.compile(r"^[a-z]{2,3}-[A-Z]{2}$")


def check_timezone(value):
    """The IANA name, or ValueError. Only the zones in WINDOWS_ZONES: Windows guests need a mapping."""
    if value and value not in WINDOWS_ZONES:
        raise ValueError(
            f"Unknown time zone {value!r}: use an IANA name such as Europe/Berlin "
            f"(supported: {', '.join(sorted(WINDOWS_ZONES))})."
        )
    return value


def check_locale(value):
    if value and not LOCALE.match(value):
        raise ValueError(f"Unknown locale {value!r}: use a language-REGION tag such as de-DE.")
    return value


def linux_env(locale):
    """Extra environment for the sample's command line on a Linux guest."""
    if not locale:
        return ""
    lang = locale.replace("-", "_") + ".UTF-8"
    return f"$(command -v env) LANG={lang} LC_ALL={lang} LANGUAGE={locale.split('-')[0]} "


async def apply_locale(orch, run):
    """Sets this run's time zone and locale in the guest, before the sample starts."""
    cfg = orch.config["analysis"]
    zone, locale = cfg.get("guest_timezone") or "", cfg.get("guest_locale") or ""
    if not zone and not locale:
        return
    try:
        if run.windows:
            await _windows_locale(orch, run, zone, locale)
        else:
            if zone:
                await orch._cmd(
                    run,
                    f"timedatectl set-timezone {shlex.quote(zone)} || "
                    f"ln -sf {shlex.quote('/usr/share/zoneinfo/' + zone)} /etc/localtime",
                )
            run.guest_env = linux_env(locale)
    except GuestCommandError as e:
        orch._notify_ui(f"Could not set the guest's time zone or locale: {e}", "WARN")
        return
    orch._notify_ui(f"Guest time zone {zone or 'unchanged'}, locale {locale or 'unchanged'}.")


async def _windows_locale(orch, run, zone, locale):
    if zone:
        await run.windows.ps(f"Set-TimeZone -Id {q(WINDOWS_ZONES[zone])}")
    if not locale:
        return
    # the culture and keyboard languages are the analyst's own settings, so they are set in their session
    script = (
        f"Set-Culture {locale}; $l = Get-WinUserLanguageList; if (-not ($l.LanguageTag -contains '{locale}')) "
        f"{{ $l.Insert(0, '{locale}') }}; Set-WinUserLanguageList $l -Force"
    )
    await run.windows.ps(
        f"$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument {q('-NoProfile -Command ' + script)}; "
        f"$p = New-ScheduledTaskPrincipal -UserId {q(ANALYST)} -LogonType Interactive -RunLevel Limited; "
        "Register-ScheduledTask -TaskName yemu-locale -Action $a -Principal $p -Force | Out-Null; "
        "Start-ScheduledTask -TaskName yemu-locale; Start-Sleep 2; "
        "for ($n = 0; $n -lt 30 -and (Get-ScheduledTask -TaskName yemu-locale).State -eq 'Running'; $n++) "
        "{ Start-Sleep 1 }; Unregister-ScheduledTask -TaskName yemu-locale -Confirm:$false",
        timeout=90,
    )
