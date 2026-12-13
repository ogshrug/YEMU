import io
import re
import shutil
import subprocess
import sys
import zipfile

import pytest

from yemu import config as config_mod
from yemu.core import lived_in
from yemu.core.provisioning import ProvisioningError, furnish_vm
from yemu.core.vm_backend import PROVISION_NETWORK
from yemu.core.vm_manager import MockVMManager
from yemu.core.vm_provisioner import VMProvisioner

NOW = 1_797_000_000  # 2026-12-12


def test_each_vm_gets_its_own_steady_owner():
    a, b = lived_in.persona("win11-clean"), lived_in.persona("ubuntu-clean")
    assert a == lived_in.persona("win11-clean") and a != b
    assert re.fullmatch(r"[a-z]+-[a-z]+", a.hostname) and "clean" not in a.hostname
    assert a.full_name == f"{a.first} {a.last}"
    assert re.fullmatch(r"DESKTOP-[A-Z0-9]{7}", a.computer_name) and a.computer_name != b.computer_name
    assert not any(s in site for site in lived_in.SITES for s in ("weather", "maps", "local"))


def test_presets_are_parsed_and_checked():
    assert lived_in.presets("Browser, pdf,browser") == ["browser", "pdf"]
    assert lived_in.presets("none") == [] and lived_in.presets([]) == []
    assert lived_in.presets(["office"]) == ["office"]
    with pytest.raises(ValueError, match="Unknown preset chrome"):
        lived_in.presets("chrome")
    assert set(VMProvisioner.WINDOWS_PRESETS) == set(lived_in.PRESETS)
    assert all(set(p) == set(lived_in.PRESETS) for p in lived_in.LINUX_PACKAGES.values())


def test_documents_are_real_files_dated_in_the_past():
    docs = lived_in.documents(lived_in.persona("vm1"), now=NOW)
    assert {d[0] for d in docs} == {"Documents", "Downloads", "Desktop"}
    assert all(NOW - 365 * 86400 < when < NOW for *_, when in docs)
    assert len({when for *_, when in docs}) == len(docs)
    for _, name, content, _ in docs:
        if name.endswith(".docx"):
            with zipfile.ZipFile(io.BytesIO(content)) as z:
                assert "word/document.xml" in z.namelist()
                assert z.testzip() is None
        elif name.endswith(".xlsx"):
            openpyxl = pytest.importorskip("openpyxl")
            sheet = openpyxl.load_workbook(io.BytesIO(content)).active
            assert sheet["A1"].value in ("Item", "Task") and sheet.max_row > 2
        elif name.endswith(".pdf"):
            assert content.startswith(b"%PDF-1.4") and content.rstrip().endswith(b"%%EOF")
            start = int(content.rsplit(b"startxref\n", 1)[1].split()[0])
            assert content[start:].startswith(b"xref")
            offsets = re.findall(rb"(\d{10}) 00000 n", content)
            for i, offset in enumerate(offsets, 1):
                assert content[int(offset) :].startswith(b"%d 0 obj" % i)


def test_text_in_documents_is_escaped():
    body = zipfile.ZipFile(io.BytesIO(lived_in.docx(["a <b> & c"], NOW))).read("word/document.xml")
    assert b"a &lt;b&gt; &amp; c" in body
    assert b"\\(x\\)" in lived_in.pdf(["(x)"])


def _docs():
    return [("Documents", "O'Brien report.docx", b"x", NOW - 86400), ("Desktop", "notes.txt", b"y", NOW - 3600)]


def test_the_windows_script_quotes_every_name():
    who = lived_in.persona("vm1")
    script = lived_in.windows_script(who, _docs(), [r"C:\yemu-tools\home\0.docx", r"C:\yemu-tools\home\1.txt"])
    assert r"'C:\Users\analyst\Documents\O''Brien report.docx'" in script
    assert f"-FullName '{who.full_name}'" in script and "RegisteredOrganization" in script
    assert script.rstrip().endswith("'YEMU_FURNISHED'")
    assert f"$name = '{who.computer_name}'" in script and "Rename-Computer -NewName $name" in script
    assert r"Remove-Item -Recurse -Force -ErrorAction SilentlyContinue 'C:\yemu-tools\home'" in script
    powershell = shutil.which("powershell") or shutil.which("pwsh")
    if powershell:  # it parses, so a quoting slip can't turn into a different command
        check = (
            "$e = $null; [void][System.Management.Automation.Language.Parser]::ParseInput("
            "[Console]::In.ReadToEnd(), [ref]$null, [ref]$e); $e.Count"
        )
        out = subprocess.run(
            [powershell, "-NoProfile", "-Command", check], input=script, capture_output=True, text=True, timeout=60
        )
        assert out.stdout.strip() == "0", out.stderr


def test_the_linux_script_quotes_every_name_and_keeps_the_hostname():
    who = lived_in.persona("vm1")
    script = lived_in.linux_script(who, _docs(), ["/tmp/yemu-home/0.docx", "/tmp/yemu-home/1.txt"])
    assert "'/home/analyst/Documents/O'\"'\"'Brien report.docx'" in script
    assert "preserve_hostname: true" in script and f"set-hostname {who.hostname}" in script
    assert "O%27Brien%20report.docx" in script  # recently-used.xbel holds file URIs
    assert "firefox --headless" in script
    assert "firefox" not in lived_in.linux_script(who, _docs(), ["/a", "/b"], browse=False)
    if shutil.which("sh") and sys.platform != "win32":
        assert subprocess.run(["sh", "-n"], input=script, text=True).returncode == 0


def test_time_zones_and_locales_are_checked():
    assert lived_in.check_timezone("Europe/Berlin") == "Europe/Berlin"
    assert lived_in.check_timezone("") == ""
    for bad in ("Mars/Olympus", "Europe/Berlin; reboot", "W. Europe Standard Time"):
        with pytest.raises(ValueError):
            lived_in.check_timezone(bad)
    assert lived_in.check_locale("de-DE") == "de-DE"
    for bad in ("de_DE", "german", "de-DE'; x"):
        with pytest.raises(ValueError):
            lived_in.check_locale(bad)
    assert lived_in.linux_env("de-DE") == "$(command -v env) LANG=de_DE.UTF-8 LC_ALL=de_DE.UTF-8 LANGUAGE=de "
    assert lived_in.linux_env("") == ""


def test_config_refuses_bad_presets_and_zones(tmp_path):
    for body, match in (
        ('[vm]\npresets = ["chrome"]\n', "Unknown preset"),
        ('[analysis]\nguest_timezone = "Nowhere"\n', "Unknown time zone"),
        ('[analysis]\nguest_locale = "xx"\n', "Unknown locale"),
    ):
        path = tmp_path / "config.toml"
        path.write_text(body, encoding="utf-8")
        with pytest.raises(config_mod.ConfigError, match=match):
            config_mod.load(path)


class FakeOrch:
    def __init__(self, zone="", locale=""):
        self.config = {"analysis": {"guest_timezone": zone, "guest_locale": locale}}
        self.commands, self.notes = [], []

    async def _cmd(self, run, command):
        self.commands.append(command)
        return ""

    def _notify_ui(self, msg, severity="INFO"):
        self.notes.append(msg)


class FakeWindows:
    def __init__(self):
        self.scripts = []

    async def ps(self, script, timeout=60):
        self.scripts.append(script)
        return ""


class FakeRun:
    def __init__(self, windows):
        self.windows = FakeWindows() if windows else None
        self.guest_env = ""


@pytest.mark.asyncio
async def test_a_run_sets_the_windows_time_zone_and_the_analysts_locale():
    orch, run = FakeOrch("Europe/Berlin", "de-DE"), FakeRun(windows=True)
    await lived_in.apply_locale(orch, run)
    zone, locale = run.windows.scripts
    assert zone == "Set-TimeZone -Id 'W. Europe Standard Time'"
    assert "-UserId 'analyst'" in locale and "Set-Culture de-DE" in locale and "Set-WinUserLanguageList" in locale
    assert "Europe/Berlin" in orch.notes[-1]


@pytest.mark.asyncio
async def test_a_run_sets_the_linux_time_zone_and_the_samples_language():
    orch, run = FakeOrch("America/New_York", "fr-FR"), FakeRun(windows=False)
    await lived_in.apply_locale(orch, run)
    assert orch.commands == [
        "timedatectl set-timezone America/New_York || ln -sf /usr/share/zoneinfo/America/New_York /etc/localtime"
    ]
    assert "LANG=fr_FR.UTF-8" in run.guest_env


@pytest.mark.asyncio
async def test_nothing_changes_when_no_zone_or_locale_is_set():
    orch, run = FakeOrch(), FakeRun(windows=True)
    await lived_in.apply_locale(orch, run)
    assert run.windows.scripts == [] and orch.notes == []


class Provisioner:
    WINDOWS_PRESETS = VMProvisioner.WINDOWS_PRESETS

    def __init__(self, tmp_path):
        self.tmp_path = tmp_path
        self.downloaded = []

    def download_preset(self, name):
        self.downloaded.append(name)
        path = self.tmp_path / VMProvisioner.WINDOWS_PRESETS[name].filename
        path.write_bytes(b"MZ")
        return str(path)


class Guest(MockVMManager):
    def __init__(self, os_type="linux", fail_furnish=False):
        super().__init__()
        self.os_type, self.fail_furnish = os_type, fail_furnish
        self.commands, self.calls, self.copied = [], [], []

    def guest_os(self, vm_name):
        return self.os_type

    async def inject_file_via_agent(self, vm_name, local_path, guest_path):
        with open(local_path, "rb") as f:
            self.copied.append((guest_path, f.read()))
        return True

    async def run_command(self, vm_name, command, shell="/bin/sh", timeout=60):
        self.commands.append(command)
        if self.fail_furnish and "furnish" in command:
            raise RuntimeError("the guest went away")
        if "os-release" in command:
            return "fedora"
        if "YEMU_DESKTOP_OK" in command:
            return "YEMU_DESKTOP_OK"
        if "apt-get" in command or "dnf" in command:
            return "rc=0"
        if "furnish" in command or "chfn" in command:
            return "YEMU_FURNISHED"
        if "presets.ps1" in command:
            return "browser 0\narchive 1603"
        return ""

    async def switch_network(self, vm_name, from_network, to_network):
        self.calls.append(("switch", from_network, to_network))
        return True

    async def revert_to_snapshot(self, vm_name, snapshot_name="clean-baseline"):
        self.calls.append(("revert", snapshot_name))
        return True

    async def create_snapshot(self, vm_name, snapshot_name="clean-baseline", description=""):
        self.calls.append(("snapshot", snapshot_name))
        return True

    async def find_internet_facing_networks(self, vm_name):
        return []


@pytest.mark.asyncio
async def test_windows_presets_are_pinned_downloads_installed_silently(tmp_path):
    guest, provisioner, messages = Guest("windows"), Provisioner(tmp_path), []
    await lived_in.furnish(
        guest, "win", "windows", ["browser", "archive"], provisioner, messages.append, lived_in=False
    )
    assert provisioner.downloaded == ["browser", "archive"]
    script = next(c for path, c in guest.copied if path.endswith("presets.ps1")).decode("utf-8-sig")
    assert r"msiexec.exe -ArgumentList '/i','C:\yemu-tools\presets\firefox-153.9.0esr.msi','/qn'" in script
    assert r"'C:\yemu-tools\presets\7z2606-x64.exe' -ArgumentList '/S'" in script
    assert messages[-1] == "These presets did not install: archive."


@pytest.mark.asyncio
async def test_furnishing_a_windows_guest_copies_the_documents_and_browses(tmp_path):
    guest, messages = Guest("windows"), []
    await lived_in.furnish(guest, "win", "windows", [], Provisioner(tmp_path), messages.append)
    docs = [p for p, _ in guest.copied if p.startswith(lived_in.STAGING["windows"])]
    assert len(docs) == len(lived_in.documents(lived_in.persona("win")))
    furnish = next(c for p, c in guest.copied if p.endswith("furnish.ps1")).decode("utf-8-sig")
    assert all(d in furnish for d in docs)
    assert any("yemu-browse" in c and "-UserId 'analyst'" in c for c in guest.commands)
    assert all("internet" not in m for m in messages)


@pytest.mark.asyncio
async def test_a_linux_vm_without_a_desktop_gets_no_desktop_software(tmp_path):
    guest, messages = Guest(), []
    await lived_in.furnish(
        guest, "vm1", "ubuntu", ["browser", "archive", "office"], Provisioner(tmp_path), messages.append, desktop=False
    )
    install = next(c for c in guest.commands if "apt-get" in c)
    assert "7zip unzip" in install and "firefox" not in install and "libreoffice" not in install
    script = next(c for c in guest.commands if "chfn" in c)
    assert "firefox --headless" not in script


@pytest.mark.asyncio
async def test_furnishing_an_existing_vm_goes_back_to_the_isolated_network(tmp_path):
    guest = Guest()
    await furnish_vm(guest, "mock-ubuntu", presets="archive", provisioner=Provisioner(tmp_path))
    assert guest.calls[:2] == [("revert", "clean-baseline"), ("switch", "malware-analysis", PROVISION_NETWORK)]
    assert guest.calls[-2:] == [("switch", PROVISION_NETWORK, "malware-analysis"), ("snapshot", "clean-baseline")]
    assert any(c.startswith("dnf install -y 7zip unzip") for c in guest.commands)  # the guest said fedora


@pytest.mark.asyncio
async def test_a_failed_furnish_never_leaves_the_vm_on_the_nat_network(tmp_path):
    class Broken(Guest):
        async def inject_file_via_agent(self, vm_name, local_path, guest_path):
            raise RuntimeError("the guest went away")

    guest = Broken()
    with pytest.raises(RuntimeError):
        await furnish_vm(guest, "mock-ubuntu", presets="none", provisioner=Provisioner(tmp_path))
    assert guest.calls[-2:] == [("switch", PROVISION_NETWORK, "malware-analysis"), ("revert", "clean-baseline")]
    assert ("snapshot", "clean-baseline") not in guest.calls


@pytest.mark.asyncio
async def test_furnishing_refuses_an_unknown_vm(tmp_path):
    with pytest.raises(ProvisioningError, match="no VM called"):
        await furnish_vm(Guest(), "nope", provisioner=Provisioner(tmp_path))
