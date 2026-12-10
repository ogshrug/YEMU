import base64
import json

import pytest

from yemu.core import hyperv_backend
from yemu.core.hyperv_backend import HyperVBackend, psq
from yemu.core.vm_backend import GuestCommandError


def _decode(stdin):
    """The script a PowerShell call would run, from its stdin line."""
    b64 = stdin.decode().split("FromBase64String('")[1].split("'")[0]
    return base64.b64decode(b64).decode()


class FakePS:
    """Records each script; answers from a list of (substring, stdout, returncode)."""

    def __init__(self, answers=()):
        self.calls = []
        self.answers = list(answers)

    async def exec(self, *argv, stdin=None, stdout=None, stderr=None, **kwargs):
        fake = self

        class Proc:
            returncode = 0

            async def communicate(self, data):
                script = _decode(data)
                fake.calls.append((argv, data, script))
                for needle, out, code in fake.answers:
                    if needle in script:
                        self.returncode = code
                        return (out.encode(), b"" if code == 0 else out.encode())
                return (b"", b"")

            def kill(self):
                pass

        return Proc()


@pytest.fixture
def hv(monkeypatch):
    fake = FakePS()
    monkeypatch.setattr(hyperv_backend.asyncio, "create_subprocess_exec", fake.exec)
    b = HyperVBackend()
    b.set_credentials("win11-hv", "analyst", "pa'ss w0rd")
    return b, fake


def test_psq_quotes_single_quotes():
    assert psq("it's") == "'it''s'"


@pytest.mark.asyncio
async def test_start_refuses_adapters_that_reach_the_host(hv):
    b, fake = hv
    fake.answers = [("Get-VMNetworkAdapter", json.dumps(["Network Adapter on Default Switch (Internal)"]), 0)]
    messages = []
    b.ui_callback = lambda m, s="INFO": messages.append((m, s))
    assert not await b.start_vm("win11-hv")
    assert not any("Start-VM" in script for _a, _d, script in fake.calls)
    assert messages[-1][1] == "CRITICAL" and "Private switch" in messages[-1][0]

    fake.calls.clear()
    fake.answers = [("Get-VMNetworkAdapter", "", 0)]
    assert await b.start_vm("win11-hv")
    assert any("Start-VM -Name 'win11-hv'" in script for _a, _d, script in fake.calls)


@pytest.mark.asyncio
async def test_guest_commands_keep_the_password_off_the_command_line(hv):
    b, fake = hv
    fake.answers = [("Invoke-Command", "hello\n", 0)]
    assert await b.run_command("win11-hv", "Write-Output 'hello'; $x = \"a'b\"", shell="powershell.exe") == "hello\n"
    argv, stdin, script = fake.calls[-1]
    assert not any("pa'ss" in str(a) for a in argv)  # only in the script, which goes in on stdin
    assert "ConvertTo-SecureString 'pa''ss w0rd'" in script and "-VMName 'win11-hv'" in script
    guest = base64.b64decode(script.split("FromBase64String('")[1].split("'")[0]).decode()
    assert guest == "Write-Output 'hello'; $x = \"a'b\""  # the guest script itself is never spliced in


@pytest.mark.asyncio
async def test_guest_command_failures(hv):
    b, fake = hv
    fake.answers = [("Invoke-Command", "YEMU-TIMEOUT", 2)]
    with pytest.raises(GuestCommandError, match="timed out"):
        await b.run_command("win11-hv", "Start-Sleep 999", shell="powershell", timeout=1)
    with pytest.raises(GuestCommandError, match="PowerShell in the guest only"):
        await b.run_command("win11-hv", "id", shell="/bin/sh")
    with pytest.raises(GuestCommandError, match="yemu vm credentials"):
        await b.run_command("other-vm", "'ok'", shell="powershell")


@pytest.mark.asyncio
async def test_pull_file_honours_the_size_cap(hv, tmp_path):
    b, fake = hv
    fake.answers = [("YEMU-TOO-BIG", "YEMU-TOO-BIG", 4)]
    out = tmp_path / "x.bin"
    assert not await b.pull_file("win11-hv", r"C:\yemu\x.bin", str(out), max_bytes=10)
    assert not out.exists() and not (tmp_path / "x.bin.part").exists()
    assert "-gt 10" in fake.calls[-1][2]


@pytest.mark.asyncio
async def test_never_a_nat_network(hv):
    b, _fake = hv
    with pytest.raises(NotImplementedError):
        await b.ensure_network("x", nat=True)


def test_cli_credentials_reads_the_password_from_the_environment(monkeypatch, capsys):
    from yemu import cli

    async def verify(self, vm_name):
        return True, "ok"

    monkeypatch.setattr(HyperVBackend, "verify_environment", verify)
    monkeypatch.setenv("YEMU_GUEST_PASSWORD", "s3cret")
    assert cli.main(["vm", "credentials", "win11-hv", "--user", "admin"]) == 0
    assert HyperVBackend().credentials("win11-hv") == ("admin", "s3cret")
    assert "s3cret" not in capsys.readouterr().out


@pytest.mark.asyncio
async def test_an_isolation_check_that_fails_never_lets_the_vm_start(hv):
    b, fake = hv
    fake.answers = [("Get-VMNetworkAdapter", "You do not have the required permission", 1)]
    assert not await b.start_vm("win11-hv")
    assert not any("Start-VM" in script for _a, _d, script in fake.calls)
    assert all(script.startswith("$ErrorActionPreference = 'Stop'") for _a, _d, script in fake.calls)
