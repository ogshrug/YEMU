"""
Hyper-V backend (Windows hosts, Windows guests, opt-in: [vm].backend = "hyperv").

Hyper-V restores a checkpoint with the guest's memory in seconds, which QEMU can't do under WHPX. YEMU drives it
with the Hyper-V PowerShell module: PowerShell Direct (Invoke-Command -VMName) instead of a guest agent, so it
needs a guest administrator account (`yemu vm credentials <vm>`). Every run checks that each of the VM's network
adapters is on a Private virtual switch or not connected, and refuses to start it otherwise.

Scripts reach PowerShell on stdin, base64-encoded, never on a command line, so the guest password doesn't show in
the host's process list. Untrusted text is never pasted into a script: names and paths go in as quoted literals.
"""

import asyncio
import base64
import json
import os
import subprocess
from pathlib import Path

from yemu import paths
from yemu.core.qemu_tools import NO_WINDOW
from yemu.core.vm_backend import GuestCommandError, VMBackend, valid_vm_name

HOST_POWERSHELL = os.path.join(
    os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe"
)
PRIVATE_SWITCH = "yemu-isolated"


def psq(value):
    """A PowerShell single-quoted string literal."""
    return "'" + str(value).replace("'", "''") + "'"


def _b64(text):
    return base64.b64encode(text.encode("utf-8")).decode()


# The guest script runs in the guest's PowerShell; its success output comes back as text
GUEST_RUN = """
$sb = [ScriptBlock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String({script})))
$job = Invoke-Command -VMName {vm} -Credential $cred -ScriptBlock $sb -AsJob
if (Wait-Job $job -Timeout {timeout}) {{
    $out = Receive-Job $job -ErrorAction SilentlyContinue | Out-String -Width 4096
    $failed = $job.ChildJobs[0].JobStateInfo.Reason
    Remove-Job $job -Force
    if ($failed) {{ Write-Error "YEMU-REMOTING: $failed"; exit 3 }}
    [Console]::Out.Write($out)
}} else {{
    Stop-Job $job; Remove-Job $job -Force; Write-Error 'YEMU-TIMEOUT'; exit 2
}}
"""

# The VM may only start when no adapter can reach the host's network
ISOLATION = """
$null = Get-VM -Name {vm}  # no such VM, or no permission: stop here, never "nothing found"
$bad = @()
foreach ($a in Get-VMNetworkAdapter -VMName {vm}) {{
    if (-not $a.SwitchName) {{ continue }}
    $sw = Get-VMSwitch -Name $a.SwitchName -ErrorAction SilentlyContinue
    if (-not $sw -or $sw.SwitchType -ne 'Private') {{ $bad += "$($a.Name) on $($a.SwitchName) ($($sw.SwitchType))" }}
}}
$bad | ConvertTo-Json -Compress
"""


class HyperVBackend(VMBackend):
    name = "hyperv"

    def __init__(self, ui_callback=None, config=None):
        super().__init__(ui_callback=ui_callback)
        self.config = config or {}

    # --- PowerShell plumbing ---
    ARGS = ("-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "-")

    @staticmethod
    def _stdin(script):
        # any error stops the script and fails the call: a check that can't run must never pass
        body = "$ErrorActionPreference = 'Stop'\n" + script
        decode = f"[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{_b64(body)}'))"
        return f"try {{ iex ({decode}) }} catch {{ [Console]::Error.WriteLine($_); exit 1 }}\n".encode()

    def _ps_sync(self, script, timeout=60):
        """For the synchronous inventory calls; the same as _ps otherwise."""
        try:
            done = subprocess.run(
                [HOST_POWERSHELL, *self.ARGS], input=self._stdin(script), capture_output=True, timeout=timeout,
                **NO_WINDOW,
            )  # fmt: skip
        except (OSError, subprocess.TimeoutExpired) as e:
            raise RuntimeError(f"PowerShell: {e}") from e
        if done.returncode != 0:
            raise RuntimeError(done.stderr.decode(errors="replace").strip() or f"exit {done.returncode}")
        return done.stdout.decode(errors="replace")

    def _ps_json_sync(self, script):
        out = self._ps_sync(script).strip()
        return json.loads(out) if out else None

    async def _ps(self, script, timeout=120):
        """Runs a host PowerShell script; returns stdout. RuntimeError with stderr when it fails."""
        line = self._stdin(script)
        proc = await asyncio.create_subprocess_exec(
            HOST_POWERSHELL,
            *self.ARGS,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            **NO_WINDOW,
        )
        try:
            out, err = await asyncio.wait_for(proc.communicate(line), timeout)
        except asyncio.TimeoutError:
            proc.kill()
            raise RuntimeError("PowerShell timed out") from None
        if proc.returncode != 0:
            raise RuntimeError(err.decode(errors="replace").strip() or f"PowerShell exited with {proc.returncode}")
        return out.decode(errors="replace")

    async def _ps_json(self, script, timeout=120):
        out = (await self._ps(script, timeout)).strip()
        return json.loads(out) if out else None

    def _cred_file(self, vm_name):
        if not valid_vm_name(vm_name):
            raise ValueError(f"Invalid VM name {vm_name!r}")
        return paths.vm_storage_dir() / "hyperv" / f"{vm_name}.json"

    def credentials(self, vm_name):
        f = self._cred_file(vm_name)
        if not f.is_file():
            return None
        data = json.loads(f.read_text(encoding="utf-8"))
        return data.get("user"), data.get("password")

    def set_credentials(self, vm_name, user, password):
        f = self._cred_file(vm_name)
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(json.dumps({"user": user, "password": password}), encoding="utf-8")
        if os.name != "nt":
            os.chmod(f, 0o600)

    def _cred_script(self, vm_name):
        creds = self.credentials(vm_name)
        if not creds or not creds[0]:
            raise GuestCommandError(f"No guest account for {vm_name}: run 'yemu vm credentials {vm_name}' first.")
        user, password = creds
        return (
            f"$pw = ConvertTo-SecureString {psq(password)} -AsPlainText -Force\n"
            f"$cred = New-Object System.Management.Automation.PSCredential({psq(user)}, $pw)\n"
        )

    # --- inventory ---
    def available(self):
        return os.name == "nt" and os.path.isfile(HOST_POWERSHELL)

    def list_vms(self):
        try:
            names = self._ps_json_sync("@(Get-VM | Select-Object -ExpandProperty Name) | ConvertTo-Json")
        except (RuntimeError, json.JSONDecodeError) as e:
            self.logger.error(f"Hyper-V: could not list VMs: {e}")
            return []
        names = [names] if isinstance(names, str) else names or []
        return sorted(n for n in names if valid_vm_name(n))

    def list_snapshots(self, vm_name):
        script = f"@(Get-VMSnapshot -VMName {psq(vm_name)} | Select-Object -ExpandProperty Name) | ConvertTo-Json"
        try:
            names = self._ps_json_sync(script)
        except (RuntimeError, json.JSONDecodeError):
            return []
        return [names] if isinstance(names, str) else names or []

    async def vm_state(self, vm_name):
        try:
            state = (await self._ps(f"(Get-VM -Name {psq(vm_name)}).State")).strip()
        except RuntimeError:
            return "unknown"
        return "running" if state == "Running" else "stopped" if state in ("Off", "Saved", "Paused") else "unknown"

    def guest_os(self, vm_name):
        return "windows"  # PowerShell Direct only reaches Windows guests

    async def find_internet_facing_networks(self, vm_name):
        found = await self._ps_json(ISOLATION.format(vm=psq(vm_name)))
        return [found] if isinstance(found, str) else found or []

    async def verify_environment(self, vm_name):
        try:
            bad = await self.find_internet_facing_networks(vm_name)
        except RuntimeError as e:
            return False, f"Hyper-V: {e}"
        if bad:
            return False, "Network adapters not on a Private switch: " + "; ".join(bad)
        if not self.credentials(vm_name):
            return False, f"No guest account for {vm_name}: run 'yemu vm credentials {vm_name}'."
        return True, "Every network adapter is on a Private switch or disconnected."

    # --- lifecycle ---
    async def start_vm(self, vm_name, display=False, capture=None):
        try:
            bad = await self.find_internet_facing_networks(vm_name)
        except RuntimeError as e:
            self._notify_ui(f"Hyper-V: {e}", "CRITICAL")
            return False
        if bad:
            self._notify_ui(
                "Refusing to start: these adapters can reach the host's network: " + "; ".join(bad)
                + f". Connect them to a Private switch (for example '{PRIVATE_SWITCH}').",
                "CRITICAL",
            )  # fmt: skip
            return False
        try:
            await self._ps(f"Start-VM -Name {psq(vm_name)}", timeout=300)
        except RuntimeError as e:
            self._notify_ui(f"Hyper-V could not start {vm_name}: {e}", "CRITICAL")
            return False
        if display:
            await self.open_gui(vm_name)
        return True

    async def stop_vm(self, vm_name):
        try:
            await self._ps(f"Stop-VM -Name {psq(vm_name)} -TurnOff -Force -ErrorAction SilentlyContinue", timeout=120)
        except RuntimeError as e:
            self.logger.warning(f"Hyper-V: stopping {vm_name}: {e}")
        return True

    async def revert_to_snapshot(self, vm_name, snapshot_name="clean-baseline"):
        await self.stop_vm(vm_name)
        try:
            await self._ps(
                f"Restore-VMSnapshot -VMName {psq(vm_name)} -Name {psq(snapshot_name)} -Confirm:$false", timeout=600
            )
            return True
        except RuntimeError as e:
            raise RuntimeError(f"Failed to revert to checkpoint: {e}") from e

    async def create_snapshot(self, vm_name, snapshot_name="clean-baseline", description="Clean state"):
        vm, name = psq(vm_name), psq(snapshot_name)
        try:
            # a standard checkpoint keeps the memory too, so a restore resumes in seconds instead of booting
            await self._ps(
                f"Set-VM -Name {vm} -CheckpointType Standard\n"
                f"Get-VMSnapshot -VMName {vm} -Name {name} -ErrorAction SilentlyContinue | Remove-VMSnapshot\n"
                f"Checkpoint-VM -Name {vm} -SnapshotName {name}",
                timeout=900,
            )
            return True
        except RuntimeError as e:
            self.logger.error(f"Failed to create checkpoint: {e}")
            return False

    async def wait_for_guest_agent(self, vm_name, timeout=300):
        loop = asyncio.get_running_loop()
        end = loop.time() + timeout
        while loop.time() < end:
            try:
                if (await self.run_command(vm_name, "'ok'", timeout=30)).strip() == "ok":
                    return True
            except GuestCommandError as e:
                if "No guest account" in str(e):
                    self._notify_ui(str(e), "CRITICAL")
                    return False
            await asyncio.sleep(5)
        return False

    async def open_gui(self, vm_name):
        try:
            await asyncio.create_subprocess_exec("vmconnect.exe", "localhost", vm_name)
            return True
        except OSError as e:
            self._notify_ui(f"Could not open the VM's console: {e}", "WARN")
            return False

    # --- guest I/O ---
    async def run_command(self, vm_name, command, shell="powershell", timeout=60):
        if shell and "powershell" not in str(shell).lower():
            raise GuestCommandError("the Hyper-V backend runs PowerShell in the guest only")
        script = self._cred_script(vm_name) + GUEST_RUN.format(
            script=psq(_b64(command)), vm=psq(vm_name), timeout=int(timeout)
        )
        try:
            return await self._ps(script, timeout=timeout + 60)
        except RuntimeError as e:
            if "YEMU-TIMEOUT" in str(e):
                raise GuestCommandError(f"timed out after {timeout}s in the guest: {command[:80]}") from e
            raise GuestCommandError(f"PowerShell Direct failed: {e}") from e

    async def inject_file(self, vm_name, local_path, guest_path):
        script = self._cred_script(vm_name) + (
            f"$s = New-PSSession -VMName {psq(vm_name)} -Credential $cred\n"
            f"try {{ Copy-Item -ToSession $s -Path {psq(local_path)} -Destination {psq(guest_path)} -Force }}\n"
            "finally { Remove-PSSession $s }"
        )
        try:
            await self._ps(script, timeout=1800)
            return True
        except RuntimeError as e:
            self._notify_ui(f"Copying into the guest failed: {e}", "CRITICAL")
            return False

    async def pull_file(self, vm_name, guest_path, local_path, max_bytes=None):
        limit = int(max_bytes) if max_bytes else -1
        part = f"{local_path}.part"
        script = self._cred_script(vm_name) + (
            f"$s = New-PSSession -VMName {psq(vm_name)} -Credential $cred\n"
            "try {\n"
            f"  $len = Invoke-Command -Session $s -ScriptBlock {{ param($p) (Get-Item -LiteralPath $p).Length }}"
            f" -ArgumentList {psq(guest_path)}\n"
            f"  if ({limit} -ge 0 -and $len -gt {limit}) {{ Write-Error 'YEMU-TOO-BIG'; exit 4 }}\n"
            f"  Copy-Item -FromSession $s -LiteralPath {psq(guest_path)} -Destination {psq(part)} -Force\n"
            "} finally { Remove-PSSession $s }"
        )
        try:
            await self._ps(script, timeout=1800)
            if max_bytes and Path(part).stat().st_size > max_bytes:  # it grew after the check
                raise RuntimeError("YEMU-TOO-BIG")
            os.replace(part, local_path)
            return True
        except (RuntimeError, OSError) as e:
            Path(part).unlink(missing_ok=True)
            self.logger.warning(f"Hyper-V: could not copy {guest_path} out of {vm_name}: {e}")
            return False

    # --- provisioning: build the VM in Hyper-V Manager; YEMU only isolates it ---
    async def ensure_network(self, network_name=PRIVATE_SWITCH, nat=False):
        if nat:
            raise NotImplementedError("YEMU never gives a Hyper-V analysis VM a switch that reaches the host")
        await self._ps(
            f"if (-not (Get-VMSwitch -Name {psq(network_name)} -ErrorAction SilentlyContinue)) "
            f"{{ New-VMSwitch -Name {psq(network_name)} -SwitchType Private | Out-Null }}"
        )
        return True

    async def create_disk(self, disk_path, size_gb, backing_file=None):
        raise NotImplementedError("create Hyper-V VMs in Hyper-V Manager, then run 'yemu vm credentials'")

    async def define_vm(self, spec):
        raise NotImplementedError("create Hyper-V VMs in Hyper-V Manager, then run 'yemu vm credentials'")

    async def switch_network(self, vm_name, from_network, to_network):
        await self.ensure_network(to_network)
        await self._ps(
            f"Get-VMNetworkAdapter -VMName {psq(vm_name)} | Connect-VMNetworkAdapter -SwitchName {psq(to_network)}"
        )
        return True
