"""
Backend-neutral VM preparation, shared by the GUI (Prepare New VM) and `yemu vm create`.

Flow: download a cloud image -> build a cloud-init seed -> create an overlay disk ->
boot on the NAT provisioning network so the guest can install its tools ->
move the VM to the isolated analysis network -> snapshot "clean-baseline".
Windows: the evaluation ISO and an Autounattend.xml install it unattended instead; Procmon and YARA are
copied in once the guest agent answers.
"""

import asyncio
import os
import zipfile

from yemu import paths
from yemu.core import lived_in, sysmon, vm_records
from yemu.core.vm_backend import POWERSHELL, PROVISION_NETWORK, VM_NAME_RULE, GuestCommandError, VMSpec, valid_vm_name
from yemu.core.vm_catalog import ANALYST, CATALOG, DONE_MARKER
from yemu.core.vm_provisioner import VMProvisioner
from yemu.core.windows_guest import run_script_file

LINUX_DISTROS = tuple(CATALOG)
TOOLS_CHECK = "command -v strace && command -v tcpdump && command -v yara && echo YEMU_TOOLS_OK"
DESKTOP_CHECK = "systemctl is-active display-manager lightdm 2>/dev/null | grep -qx active && echo YEMU_DESKTOP_OK"
PROVISION_TIMEOUT = 2 * 3600  # a desktop install under software emulation can take an hour or more
WINDOWS_INSTALL_TIMEOUT = 3 * 3600  # Windows Setup, its reboots and the first logon
WINDOWS_DISK_GB = 128  # thin; samples take a disk under 80 GB for a VM
WINDOWS_TOOLS = r"C:\yemu-tools"
WINDOWS_DEBLOAT = paths.PACKAGE_DIR / "guest" / "windows-debloat.ps1"
# Defender would quarantine samples, so real-time scanning goes off and every drive is excluded (exclusions
# still apply where Tamper Protection keeps the real-time switch on); no Windows Update on a snapshot VM; a
# VM that was powered off mid-run boots normally instead of stopping at the recovery screen
WINDOWS_SETUP = r"""
$ErrorActionPreference = 'SilentlyContinue'
Set-MpPreference -DisableRealtimeMonitoring $true -DisableBehaviorMonitoring $true -DisableIOAVProtection $true `
    -DisableScriptScanning $true -MAPSReporting 0 -SubmitSamplesConsent 2
Get-PSDrive -PSProvider FileSystem | ForEach-Object { Add-MpPreference -ExclusionPath $_.Root }
Stop-Service wuauserv; Set-Service wuauserv -StartupType Disabled
bcdedit /set '{default}' bootstatuspolicy IgnoreAllFailures | Out-Null
bcdedit /set '{default}' recoveryenabled No | Out-Null
# yara64 needs the Visual C++ runtime, which a fresh install lacks
Start-Process C:\yemu-tools\vc_redist.x64.exe -ArgumentList '/install','/quiet','/norestart' -Wait
& C:\yemu-tools\yara64.exe --version | Out-Null; $yara = $LASTEXITCODE
# the fake internet (yemu/guest/fakenet.py) runs on Python's embeddable build
Expand-Archive C:\yemu-tools\python-embed.zip C:\yemu-tools\python -Force
Remove-Item C:\yemu-tools\python-embed.zip
New-NetFirewallRule -DisplayName 'YEMU fake internet' -Direction Inbound -Action Allow `
    -Program C:\yemu-tools\python\python.exe | Out-Null
& C:\yemu-tools\python\python.exe -c 'import asyncio'; $python = $LASTEXITCODE
# Sysmon (yemu/core/sysmon.py): each run loads YEMU's configuration again, and installs it if it's missing
& C:\yemu-tools\Sysmon64.exe -accepteula -i C:\yemu-tools\sysmon.xml 2>&1 | Out-Null
if ((Test-Path C:\yemu-tools\Procmon64.exe) -and $yara -eq 0 -and $python -eq 0) { 'YEMU_TOOLS_OK' }
if ((Get-MpComputerStatus).RealTimeProtectionEnabled) { 'DEFENDER_STILL_ON' }
"""


def recommended(distro):
    """(memory in MB, CPUs, disk in GB) for a new VM."""
    ram, cpus, disk = (6144, 4, WINDOWS_DISK_GB) if distro == "windows" else (3072, 2, 20)
    return ram, min(cpus, max(2, os.cpu_count() or 2)), disk


class ProvisioningError(RuntimeError):
    pass


async def _guest(backend, vm_name, command, shell="/bin/sh", timeout=60):
    """A guest command's output, or "" when the agent can't run it yet (the guest is still booting)."""
    try:
        return await backend.run_command(vm_name, command, shell=shell, timeout=timeout)
    except GuestCommandError:
        return ""


def _extract(zip_path, member, dest_dir):
    """One file out of a downloaded zip, by its base name."""
    with zipfile.ZipFile(zip_path) as zf:
        name = next(n for n in zf.namelist() if os.path.basename(n).lower() == member.lower())
        out = os.path.join(dest_dir, member)
        with zf.open(name) as src, open(out, "wb") as dst:
            dst.write(src.read())
    return out


async def _setup_windows(backend, vm_name, tools, report, debloat=True):
    report("Installing Process Monitor, Sysmon and YARA in the Windows guest...")
    await _guest(backend, vm_name, f"New-Item -ItemType Directory -Force {WINDOWS_TOOLS} | Out-Null", POWERSHELL)
    for path in tools:
        if not await backend.inject_file_via_agent(vm_name, path, f"{WINDOWS_TOOLS}\\{os.path.basename(path)}"):
            raise ProvisioningError(f"Could not copy {os.path.basename(path)} into the guest.")
    try:  # from a file: 26H2's Defender won't start a PowerShell that turns it off on its command line
        out = await run_script_file(backend, vm_name, WINDOWS_SETUP, "setup.ps1", timeout=600)
    except GuestCommandError as e:
        raise ProvisioningError(f"Setting up the Windows guest failed: {e}") from e
    if "YEMU_TOOLS_OK" not in out:
        raise ProvisioningError(
            "The analysis tools could not be installed in the Windows guest (yara64 or Python fails)."
        )
    if "DEFENDER_STILL_ON" in out:
        report("Defender real-time protection is still on (Tamper Protection); every drive is excluded instead.")
    if not debloat:
        return
    report("Removing consumer apps, telemetry and background maintenance so the VM boots faster...")
    script = rf"{WINDOWS_TOOLS}\debloat.ps1"
    if not await backend.inject_file_via_agent(vm_name, str(WINDOWS_DEBLOAT), script):
        raise ProvisioningError("Could not copy the debloat script into the guest.")
    out = await _guest(backend, vm_name, f"Set-ExecutionPolicy -Scope Process Bypass; & '{script}'", POWERSHELL, 1800)
    if "YEMU_DEBLOAT_OK" not in out:
        report("The debloat script did not finish; the VM works but boots slower.")


async def provision_vm(
    backend,
    vm_name,
    distro="ubuntu",
    desktop=True,
    ram_mb=None,
    cpus=None,
    disk_gb=None,
    analysis_network="malware-analysis",
    snapshot_name="clean-baseline",
    agent_timeout=900,
    progress=None,
    provisioner=None,
    windows_iso=None,
    debloat=True,
    windows_version=None,
    presets=lived_in.DEFAULT_PRESETS,
    furnish=True,
):
    """
    Create a ready-to-analyse VM. progress(message, fraction) is called as it goes
    (fraction is None for pure log lines). Returns the guest console password.
    ram_mb, cpus, disk_gb: None takes the recommended() size.
    windows_iso: a local Windows 11 ISO to install from instead of downloading the evaluation.
    windows_version: which evaluation to download (VMProvisioner.WINDOWS_ISOS); None installs the newest.
    debloat: Windows only; run yemu/guest/windows-debloat.ps1 before the snapshot (on by default).
    presets: software to install (lived_in.PRESETS); furnish: give the guest an owner, documents and history.
    """
    presets = lived_in.presets(presets)
    provisioner = provisioner or VMProvisioner()
    sizes = zip((ram_mb, cpus, disk_gb), recommended(distro), strict=True)
    ram_mb, cpus, disk_gb = (best if given is None else given for given, best in sizes)

    def report(msg, fraction=None):
        if progress:
            progress(msg, fraction)

    if not valid_vm_name(vm_name):
        raise ProvisioningError(VM_NAME_RULE)
    windows = distro == "windows"
    if distro not in LINUX_DISTROS and not windows:
        raise ProvisioningError(f"Distro '{distro}' is not supported on the {backend.name} backend")

    report(f"Preparing {vm_name} ({distro}) on the {backend.name} backend...", 0.02)
    report(f"Ensuring isolated network '{analysis_network}'...")
    if not await backend.ensure_network(analysis_network, nat=False):
        raise ProvisioningError("Failed to ensure isolated network.")
    report(f"Ensuring provisioning network '{PROVISION_NETWORK}' (NAT)...")
    if not await backend.ensure_network(PROVISION_NETWORK, nat=True):
        raise ProvisioningError("Failed to ensure provisioning network.")
    report("Networks ready.", 0.05)

    def download_progress(done, total):
        if total:
            report(None, 0.05 + 0.3 * done / total)

    if windows:
        # Windows 11 needs 4 GB of memory and 64 GB of disk (the LabConfig bypass lets Setup skip the check, not run
        # below it); the disk is 128 GB because samples take one under 80 GB for a VM. It's thin: it takes space as
        # the guest writes, not up front
        ram_mb, disk_gb = max(ram_mb, 4096), max(disk_gb, WINDOWS_DISK_GB)
    spec = VMSpec(
        name=vm_name,
        disk_path=backend.vm_disk_path(vm_name),
        ram_mb=ram_mb,
        cpus=cpus,
        network=PROVISION_NETWORK,
        os_type="windows" if distro == "windows" else "linux",
    )
    backing = None
    windows_tools: list[str] = []
    if distro in LINUX_DISTROS:
        report(f"Downloading {distro} cloud image (cached after the first run)...")
        url = CATALOG[distro].image_url
        backing = await asyncio.to_thread(provisioner.download_file, url, None, download_progress)
        report("Generating cloud-init seed...", 0.36)
        spec.cloud_init_path = await asyncio.to_thread(
            provisioner.create_cloud_init_iso, vm_name, provisioner.get_default_user_data(distro, desktop)
        )
    else:
        if windows_iso:
            spec.iso_path = windows_iso
        else:
            version = (windows_version or provisioner.WINDOWS_LATEST).upper()
            if version not in provisioner.WINDOWS_ISOS:
                raise ProvisioningError(
                    f"Unknown Windows version {version}: choose from {', '.join(provisioner.WINDOWS_ISOS)}."
                )
            gb = provisioner.WINDOWS_ISOS[version].size / 1e9
            report(f"Downloading the Windows 11 {version} evaluation ISO ({gb:.1f} GB, cached after the first run)...")
            spec.iso_path = await asyncio.to_thread(provisioner.download_windows, version, download_progress)
        report("Downloading VirtIO tools and analysis tools...")
        spec.virtio_win_path = await asyncio.to_thread(provisioner.download_virtio_win)
        spec.windows_auto_path = await asyncio.to_thread(
            provisioner.create_windows_auto_iso, vm_name, backend.name == "libvirt"
        )
        procmon_zip = await asyncio.to_thread(provisioner.download_procmon)
        sysmon_zip = await asyncio.to_thread(provisioner.download_sysmon)
        yara_zip = await asyncio.to_thread(provisioner.download_yara_windows)
        tools_dir = os.path.join(provisioner.download_dir, "windows-tools")
        os.makedirs(tools_dir, exist_ok=True)
        windows_tools = [
            _extract(procmon_zip, "Procmon64.exe", tools_dir),
            _extract(sysmon_zip, "Sysmon64.exe", tools_dir),
            str(sysmon.CONFIG),
            _extract(yara_zip, "yara64.exe", tools_dir),
            await asyncio.to_thread(provisioner.download_vc_redist),
            await asyncio.to_thread(provisioner.download_python_embed),
        ]
    report("Downloads complete.", 0.4)

    report("Creating VM disk...")
    disk = await backend.create_disk(spec.disk_path, disk_gb, backing_file=backing)
    if not disk:
        raise ProvisioningError("Failed to create disk image.")
    spec.disk_path = disk
    if not await backend.define_vm(spec):
        raise ProvisioningError("Failed to define VM.")
    vm_records.record(vm_name, evaluation=windows and not windows_iso)  # the evaluation counts from the install
    report("VM defined.", 0.45)

    if windows:
        report("Installing Windows unattended on the provisioning network (30-90 minutes; watch it with VNC)...")
        agent_timeout = max(agent_timeout, WINDOWS_INSTALL_TIMEOUT)
    else:
        report("Booting on the provisioning network (installing guest tools, 3-10 minutes)...")
    if not await backend.start_vm(vm_name):
        raise ProvisioningError("Failed to start VM.")
    if not await backend.wait_for_guest_agent(vm_name, timeout=agent_timeout):
        raise ProvisioningError("Guest agent timeout. Installation may have failed (check the VM console).")
    report("Guest agent is up.", 0.7)

    if windows:
        await _setup_windows(backend, vm_name, windows_tools, report, debloat)

    if distro in LINUX_DISTROS:
        what = "tools and the XFCE desktop" if desktop else "tools"
        report(f"Installing {what} in the guest (this takes a while; log: /var/log/yemu-provision.log)...")
        waited = refused = 0
        while "done" not in (out := await _guest(backend, vm_name, f"echo ok; [ -f {DONE_MARKER} ] && echo done")):
            # the agent answers pings but won't run commands: blocked by its config or confined by SELinux
            refused = 0 if "ok" in out else refused + 20
            if refused >= 900:
                raise ProvisioningError("The guest agent is up but refuses to run commands (guest-exec is blocked).")
            if waited >= PROVISION_TIMEOUT:
                raise ProvisioningError(f"The guest was still installing after {PROVISION_TIMEOUT // 60} minutes.")
            await asyncio.sleep(20)
            waited += 20
            if waited % 300 == 0:
                last = (await _guest(backend, vm_name, "tail -n 1 /var/log/yemu-provision.log")).strip()
                report(f"Still installing ({waited // 60} min): {last[:120]}")
        failed = (await _guest(backend, vm_name, f"cat {DONE_MARKER}.err 2>/dev/null")).strip()
        if failed:
            tail = (await _guest(backend, vm_name, "tail -n 15 /var/log/yemu-provision.log")).strip()
            raise ProvisioningError(f"Guest setup failed: {failed.splitlines()[0][:200]}\n{tail}")
        if "YEMU_TOOLS_OK" not in await _guest(backend, vm_name, TOOLS_CHECK):
            raise ProvisioningError("strace/tcpdump/yara could not be installed in the guest.")
        try:
            await backend.set_user_password(vm_name, ANALYST, provisioner.guest_password)
        except GuestCommandError as e:
            raise ProvisioningError(f"Could not set the analyst's password: {e}") from e
    report("Guest tools installed.", 0.75)
    try:
        await lived_in.furnish(backend, vm_name, distro, presets, provisioner, report, desktop, furnish)
    except GuestCommandError as e:
        report(f"Furnishing the guest failed ({e}); it works, but looks less used.")
    report("Guest furnished.", 0.8)
    await _isolate_and_snapshot(backend, vm_name, distro, desktop, analysis_network, snapshot_name, report)
    report(f"{vm_name} is ready.", 1.0)
    return provisioner.guest_password


async def furnish_vm(
    backend,
    vm_name,
    presets=lived_in.DEFAULT_PRESETS,
    furnish=True,
    snapshot_name="clean-baseline",
    analysis_network="malware-analysis",
    provisioner=None,
    progress=None,
):
    """Furnishes an existing VM (`yemu vm furnish`): from its clean snapshot, on the provisioning network, then
    back on the isolated one and snapshotted again under the same name."""
    provisioner = provisioner or VMProvisioner()
    presets = lived_in.presets(presets)

    def report(msg, fraction=None):
        if progress:
            progress(msg, fraction)

    if vm_name not in backend.list_vms():
        raise ProvisioningError(f"There is no VM called {vm_name}.")
    windows = backend.guest_os(vm_name) == "windows"
    report(f"Reverting {vm_name} to '{snapshot_name}'...", 0.05)
    if not await backend.revert_to_snapshot(vm_name, snapshot_name):
        raise ProvisioningError(f"{vm_name} has no '{snapshot_name}' snapshot.")
    if not await backend.ensure_network(PROVISION_NETWORK, nat=True):
        raise ProvisioningError("Failed to ensure provisioning network.")
    if not await backend.switch_network(vm_name, analysis_network, PROVISION_NETWORK):
        raise ProvisioningError("Failed to move the VM onto the provisioning network.")
    try:
        report("Starting it on the provisioning network...", 0.1)
        if not await backend.start_vm(vm_name):
            raise ProvisioningError("Failed to start VM.")
        if not await backend.wait_for_guest_agent(vm_name, timeout=900 if windows else 300):
            raise ProvisioningError("Guest agent timeout.")
        distro = "windows" if windows else await _linux_distro(backend, vm_name)
        desktop = windows or "YEMU_DESKTOP_OK" in await _guest(backend, vm_name, DESKTOP_CHECK)
        await lived_in.furnish(backend, vm_name, distro, presets, provisioner, report, desktop, furnish)
        report("Guest furnished.", 0.8)
        await _isolate_and_snapshot(backend, vm_name, distro, desktop, analysis_network, snapshot_name, report)
    except BaseException:
        # never leave it on the NAT network: the next run would have internet access
        await backend.switch_network(vm_name, PROVISION_NETWORK, analysis_network)
        await backend.revert_to_snapshot(vm_name, snapshot_name)
        raise
    report(f"{vm_name} is furnished.", 1.0)


async def _linux_distro(backend, vm_name):
    """The catalog distro the guest's /etc/os-release names (ID, then ID_LIKE), Ubuntu's package names if none."""
    release = await _guest(backend, vm_name, ". /etc/os-release; echo $ID $ID_LIKE")
    for word in release.lower().replace("-", " ").split():
        for key in lived_in.LINUX_PACKAGES:
            if word.startswith(key) or (key == "ubuntu" and word == "debian"):
                return key
    return "ubuntu"


async def _isolate_and_snapshot(backend, vm_name, distro, desktop, analysis_network, snapshot_name, report):
    windows = distro == "windows"
    report(f"Moving VM onto isolated network '{analysis_network}'...")
    if not await backend.switch_network(vm_name, PROVISION_NETWORK, analysis_network):
        raise ProvisioningError("Failed to move VM onto the isolated network.")
    if not await backend.start_vm(vm_name):
        raise ProvisioningError("Failed to restart VM on the isolated network.")
    if not await backend.wait_for_guest_agent(vm_name, timeout=900 if windows else 300):
        raise ProvisioningError("Guest agent timeout after network switch.")
    exposed = await backend.find_internet_facing_networks(vm_name)
    if exposed:
        raise ProvisioningError(f"VM is still internet-facing after the switch: {', '.join(exposed)}")
    report("VM is isolated.", 0.9)
    if distro in LINUX_DISTROS and desktop:
        report("Waiting for the desktop to start...")
        for _ in range(30):
            if "YEMU_DESKTOP_OK" in await _guest(backend, vm_name, DESKTOP_CHECK):
                break
            await asyncio.sleep(5)
        else:
            raise ProvisioningError("The desktop (lightdm) did not start after the reboot.")

    report(f"Taking '{snapshot_name}' snapshot...")
    if not await backend.create_snapshot(vm_name, snapshot_name, "Automated baseline"):
        raise ProvisioningError("Failed to take baseline snapshot.")
