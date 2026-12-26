"""
The analysis pipeline for Windows guests: the sample runs as the logged-in `analyst` (through a scheduled
task, so it gets the desktop session and a limited token) while Process Monitor records everything; the
Procmon log is then reduced to the sample's process tree on the host. Sysmon runs alongside: it feeds the live
view and adds what Procmon doesn't show (yemu/core/sysmon.py). Guest commands are PowerShell, run by the guest
agent as SYSTEM.
"""

import asyncio
import os
import re
import secrets
import tempfile
import time
from datetime import datetime

from yemu import paths
from yemu.core import openers, sysmon
from yemu.core.vm_backend import POWERSHELL, GuestCommandError

CMD = r"C:\Windows\System32\cmd.exe"
TOOLS = r"C:\yemu-tools"
PROCMON = TOOLS + r"\Procmon64.exe"
YARA = TOOLS + r"\yara64.exe"
SYSMON = TOOLS + r"\Sysmon64.exe"
SYSMON_CONFIG = TOOLS + r"\sysmon.xml"
# Installs Sysmon (VMs provisioned before YEMU had it) or loads YEMU's configuration into it; then the newest record
SIGNING_ROOTS = paths.PACKAGE_DIR / "guest" / "signing-roots.pem"
# trusts the certificates in SIGNING_ROOTS, then deletes the file; the VM is reverted after the run
TRUST_ROOTS = r"""
$store = New-Object Security.Cryptography.X509Certificates.X509Store 'Root', 'LocalMachine'
$store.Open('ReadWrite')
foreach ($m in [regex]::Matches([IO.File]::ReadAllText({file}), '(?s)-----BEGIN CERTIFICATE-----(.+?)-----END')) {
    $raw = [Convert]::FromBase64String(($m.Groups[1].Value -replace '\s', ''))
    $store.Add((New-Object Security.Cryptography.X509Certificates.X509Certificate2 (, $raw)))
}
$store.Close(); Remove-Item -LiteralPath {file}
"""
SYSMON_START = r"""
if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) { & "$env:windir\Sysmon64.exe" -c {config} 2>&1 | Out-Null }
else { & {exe} -accepteula -i {config} 2>&1 | Out-Null }
for ($n = 0; $n -lt 20 -and (Get-Service Sysmon64 -ErrorAction SilentlyContinue).Status -ne 'Running'; $n++) {
    Start-Sleep -Milliseconds 500
}
"status=$((Get-Service Sysmon64 -ErrorAction SilentlyContinue).Status)"
$log = 'Microsoft-Windows-Sysmon/Operational'
"last=$((Get-WinEvent -LogName $log -MaxEvents 1 -ErrorAction SilentlyContinue).RecordId)"
"""
# Logging stopped or wiped during the run: Sysmon's service, and the System log's 104 and Security's 1102 (a log
# was cleared) since the sample started
LOGGING_CHECK = r"""
$since = (Get-Date).AddSeconds(-{seconds})
"status=$((Get-Service Sysmon64 -ErrorAction SilentlyContinue).Status)"
foreach ($e in @(Get-WinEvent -FilterHashtable @{LogName='System'; Id=104; StartTime=$since} -EA SilentlyContinue)) {
    "cleared=$($e.Properties[2].Value)" }
if (@(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=1102; StartTime=$since} -EA SilentlyContinue)) {
    'cleared=Security' }
"""
MAX_TRACE_MB = 512
SCAN_TIMEOUT = 300  # per process: a browser-sized process against the full rule set takes minutes
PRELUDE = "$ProgressPreference = 'SilentlyContinue'; [Console]::OutputEncoding = [Text.Encoding]::UTF8; "
SCRIPT_HOSTS = {
    ".ps1": ("powershell.exe", "-NoProfile -ExecutionPolicy Bypass -File {}"),
    ".bat": ("cmd.exe", "/c {}"),
    ".cmd": ("cmd.exe", "/c {}"),
    ".js": ("wscript.exe", "{}"),
    ".jse": ("wscript.exe", "{}"),
    ".vbs": ("wscript.exe", "{}"),
    ".vbe": ("wscript.exe", "{}"),
    ".wsf": ("wscript.exe", "{}"),
    ".hta": ("mshta.exe", "{}"),
    ".msi": ("msiexec.exe", "/i {} /qn"),
    ".dll": ("rundll32.exe", "{},#1"),
}
# PIDs started on the sample (its path is in their command line) plus all their descendants, still running
# or on a program that appeared since (Explorer, a task or a service may start those), and, once the tree uses
# msiexec, the Windows Installer service, which does the installing
TREE_IDS = (  # $ids: the sample's processes and everything they started
    "$all = Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, CommandLine, ExecutablePath, "
    "Name; $since = (Get-Item -LiteralPath {sample} -EA SilentlyContinue).CreationTime; "
    "$ids = @($all | Where-Object { ($_.CommandLine -and $_.CommandLine.ToLower().Contains({sample})) -or "
    "($since -and $_.ExecutablePath -and $_.ExecutablePath -notmatch "
    "'^C:\\\\(Windows|yemu-tools|ProgramData\\\\Microsoft\\\\Windows Defender)\\\\' -and "
    "(Get-Item -LiteralPath $_.ExecutablePath -EA SilentlyContinue).CreationTime -gt $since) } "
    "| ForEach-Object ProcessId); "
    "do { $n = $ids.Count; "
    "$msi = @($all | Where-Object { $ids -contains $_.ProcessId -and $_.Name -eq 'msiexec.exe' }); "
    "$ids = @($ids + @($all | Where-Object { $ids -contains $_.ParentProcessId -or "
    "($msi -and $_.CommandLine -match 'msiexec\\.exe\"?\\s+/V\\s*$') } | ForEach-Object ProcessId) "
    "| Select-Object -Unique) } while ($ids.Count -gt $n); "
)
TREE_PIDS = TREE_IDS + "$ids -join ' '"
# The sample's outgoing TCP connection attempts since a record id, from the firewall audit (event 5156/5157):
# unlike Procmon it also sees the ones that fail, such as a hard-coded address nothing answers
ATTEMPTS = TREE_IDS + (
    "$x = \"*[System[(EventID=5156 or EventID=5157) and EventRecordID > {last}]]\"; $top = {last}; "
    "foreach ($e in @(Get-WinEvent -LogName Security -FilterXPath $x -EA SilentlyContinue)) { "
    "$top = [Math]::Max($top, $e.RecordId); $d = @{}; "
    "([xml]$e.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }; "
    "if ($d.Direction -eq '%%14593' -and $d.Protocol -eq '6' -and $ids -contains [int]$d.ProcessID) { "
    "\"$($d.DestAddress) $($d.DestPort) $($d.ProcessID) $($d.Application)\" } }; \"last $top\""
)
# Puts Defender in the state the analysis asked for. The snapshot has every drive excluded and real-time
# protection off where Windows allows it; the service starts up to a minute after boot, and Tamper Protection
# (which only a person can switch off, in Windows Security) keeps real-time protection on whatever a script says
DEFENDER = r"""
for ($n = 0; $n -lt 45 -and -not (Get-MpComputerStatus).AMServiceEnabled; $n++) { Start-Sleep 2 }
foreach ($d in (Get-PSDrive -PSProvider FileSystem).Root) {
    if ({scan}) { Remove-MpPreference -ExclusionPath $d } else { Add-MpPreference -ExclusionPath $d }
}
Add-MpPreference -ExclusionPath {tools}
$off = -not {realtime}
Set-MpPreference -DisableRealtimeMonitoring $off -DisableBehaviorMonitoring $off -DisableIOAVProtection $off `
    -DisableScriptScanning $off
Start-Sleep 2
$s = Get-MpComputerStatus
"service=$($s.AMServiceEnabled) realtime=$($s.RealTimeProtectionEnabled) tamper=$($s.IsTamperProtected)"
"""
# What Defender found during the run: threat name, then the files or processes it named
DEFENDER_FINDINGS = (
    "Get-MpThreatDetection | ForEach-Object { $t = Get-MpThreat -ThreatID $_.ThreatID; "
    "\"$($t.ThreatName)`t$(@($_.Resources) -join ' | ')\" }"
)
# Answers one more address during the run: it becomes the guest's own, then fakenet.py picks up the control line
OPEN_ADDRESS = r"""
$i = (Get-NetIPConfiguration | Where-Object { $_.IPv4Address } | Select-Object -First 1).InterfaceIndex
New-NetIPAddress -InterfaceIndex $i -IPAddress {ip} -PrefixLength 32 -ErrorAction SilentlyContinue | Out-Null
for ($n = 0; $n -lt 40 -and (Get-NetIPAddress -IPAddress {ip}).AddressState -ne 'Preferred'; $n++) {
    Start-Sleep -Milliseconds 250
}
Add-Content -Path {control} -Value {line}
"""
PYTHON = TOOLS + r"\python\python.exe"
# Windows has no nft to redirect traffic, so the fake addresses become the guest's own and fakenet.py listens on
# them. Adding one turns DHCP off and drops the leased address, so that goes back as a static one; a SkipAsSource
# address can't even be reached locally. Names resolve through the fake DNS on 127.0.0.1.
FAKENET = r"""
$c = Get-NetIPConfiguration | Where-Object { $_.IPv4Address } | Select-Object -First 1
$i = $c.InterfaceIndex; $a = $c.IPv4Address[0]
Set-NetIPInterface -InterfaceIndex $i -Dhcp Disabled -DadTransmits 0
$nic = @{ InterfaceIndex = $i; ErrorAction = 'SilentlyContinue' }
New-NetIPAddress @nic -IPAddress $a.IPAddress -PrefixLength $a.PrefixLength | Out-Null
foreach ($ip in @({ips})) { New-NetIPAddress @nic -IPAddress $ip -PrefixLength 32 | Out-Null }
# a new address is "tentative" for a moment, and nothing can bind to it until it's usable
for ($n = 0; $n -lt 40; $n++) {
    if (-not (Get-NetIPAddress @nic -AddressFamily IPv4 | Where-Object AddressState -ne Preferred)) { break }
    Start-Sleep -Milliseconds 250
}
Set-DnsClientServerAddress -InterfaceIndex $i -ServerAddresses 127.0.0.1
Clear-DnsClientCache
# a connect to an address no name resolved to needs a route out to be seen at all: the isolated network refuses
# it, and the firewall audit records who tried (QEMU's gateway is .2, libvirt's .1)
$gw = $c.IPv4DefaultGateway.NextHop
$last = if ($a.IPAddress -like '10.0.2.*') { 2 } else { 1 }
if (-not $gw) { $o = $a.IPAddress.Split('.'); $gw = "$($o[0]).$($o[1]).$($o[2]).$last" }
New-NetRoute -DestinationPrefix 0.0.0.0/0 @nic -NextHop $gw | Out-Null
auditpol /set /subcategory:'{0CCE9226-69AE-11D9-BED3-505054503030}' /success:enable /failure:enable | Out-Null
Start-Process {python} -WindowStyle Hidden -ArgumentList {args}
for ($n = 0; $n -lt 40 -and -not (Test-Path {ready}); $n++) { Start-Sleep -Milliseconds 250 }
if (Test-Path {ready}) { 'unbound: ' + (Get-Content {ready} -Raw); 'ok' }
"""
# answered when [fakenet].tcp_ports is empty: Windows can't redirect every port, so the ones malware favours
COMMON_PORTS = (
    21, 22, 23, 25, 53, 80, 81, 110, 143, 443, 465, 587, 993, 995, 1080, 1433, 1604, 2222, 3128, 3306, 3389, 4443,
    4444, 4782, 5000, 5552, 5555, 6606, 6666, 6667, 7000, 7777, 8000, 8008, 8080, 8081, 8443, 8888, 9001, 9050,
    9999, 12345, 31337,
)  # fmt: skip
ANALYST_LOGGED_ON = "@(Get-Process explorer -IncludeUserName | Where-Object UserName -like '*\\analyst').Count"


def q(value):
    """A PowerShell single-quoted string."""
    return "'" + str(value).replace("'", "''") + "'"


def pe_kind(path):
    """'exe', 'dll' or '' (not a PE file)."""
    with open(path, "rb") as f:
        head = f.read(4096)
    if head[:2] != b"MZ" or len(head) < 64:
        return ""
    pe = int.from_bytes(head[0x3C:0x40], "little")
    if head[pe : pe + 4] != b"PE\0\0":
        return "exe"  # an MZ stub without a readable PE header still goes to the loader
    return "dll" if int.from_bytes(head[pe + 22 : pe + 24], "little") & 0x2000 else "exe"


def setup_paths(run):
    """Windows paths for this run; a PE without a matching extension gets one, or Windows won't run it."""
    run.workdir = rf"C:\yemu-{secrets.token_hex(4)}"
    name = run.guest_sample.rsplit("/", 1)[-1]
    kind = pe_kind(run.sample_path)
    if kind and not name.lower().endswith(f".{kind}"):
        name += f".{kind}"
    run.kind = "windows"
    run.guest_sample = rf"{run.workdir}\{name}"
    run.guest_rules = rf"{run.workdir}\rules.yarc"
    run.trace = rf"{run.workdir}\trace"
    run.fakenet_log = rf"{run.workdir}\fakenet.log"
    run.fakenet_control = rf"{run.workdir}\fakenet.ctl"


def launch(sample):
    """(program, arguments) that run the sample the way a user opening it would."""
    host = SCRIPT_HOSTS.get(os.path.splitext(sample)[1].lower())
    return (host[0], host[1].format(f'"{sample}"')) if host else (sample, "")


def signer_name(subject):
    """'CN=Simon Tatham, O=Simon Tatham, C=GB' -> 'Simon Tatham' (empty when unsigned or not valid)."""
    subject = subject.strip()
    m = re.search(r'(?:^|,)\s*CN=("(?:[^"]|"")*"|[^,]*)', subject, re.IGNORECASE)
    name = m.group(1).strip() if m else subject
    if name.startswith('"') and name.endswith('"') and len(name) > 1:
        name = name[1:-1].replace('""', '"')
    return name[:120]


async def run_script_file(backend, vm_name, script, name, timeout=60):
    """Run a PowerShell script from a file in the guest's tools folder instead of from the command line: newer
    Defender (Windows 11 26H2) refuses to start a PowerShell whose command line switches its protection off."""
    fd, local = tempfile.mkstemp(suffix=".ps1")
    try:
        with os.fdopen(fd, "w", encoding="utf-8-sig") as f:  # the BOM: Windows PowerShell 5.1 reads it as UTF-8
            f.write(script)
        target = rf"{TOOLS}\{name}"
        if not await backend.inject_file_via_agent(vm_name, local, target):
            raise GuestCommandError(f"could not copy {name} into the guest")
    finally:
        os.remove(local)
    command = f"{PRELUDE}Set-ExecutionPolicy -Scope Process Bypass -Force; & {q(target)}"
    return await backend.run_command(vm_name, command, shell=POWERSHELL, timeout=timeout)


# How the task that starts the sample ended: 0x41301 while it runs, 0x41303 before it starts. A program that starts and
# stays up is seen as running twice in a row
TASK_RESULT = (
    "$up = 0; for ($n = 0; $n -lt 20 -and $up -lt 4; $n++) { Start-Sleep -Milliseconds 250; "
    "$r = (Get-ScheduledTaskInfo -TaskName {task}).LastTaskResult; "
    "if ($r -eq 0x41301) { $up++ } elseif ($r -ne 0x41303) { break } }; $r"
)
NEEDS_ELEVATION = 0x800702E4
NOT_STARTED = {
    NEEDS_ELEVATION: "it needs administrator rights",
    0x800700C1: "it isn't a valid program for this Windows",
    0x800700D8: "it is made for another kind of processor or Windows",
    0x800700E1: "the antivirus in the VM blocked it",
}


class WindowsGuest:
    def __init__(self, orch, run):
        self.orch, self.run = orch, run

    async def ps(self, script, timeout=60):
        vm = self.orch.vm_manager
        return await vm.run_command(self.run.guest_os, PRELUDE + script, shell=POWERSHELL, timeout=timeout)

    async def tree_pids(self):
        out = await self.ps(TREE_PIDS.replace("{sample}", q(self.run.guest_sample.lower())))
        return [p for p in out.split() if p.isdigit()]

    # ------------------------------------------------------------------ stages
    async def inject(self):
        from yemu.core.stages.common import AnalysisAborted

        run, w = self.run, q(self.run.workdir)
        # SYSTEM and Administrators own the folder; the sample (a limited token) can read itself, not the log
        await self.ps(
            f"New-Item -ItemType Directory -Force {w} | Out-Null; "
            f"icacls {w} /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "
            "'*S-1-5-32-545:(OI)(CI)RX' | Out-Null"
        )
        from yemu.core.stages.common import check_guest_space

        free = (await self.ps(f"(Get-Item {w}).PSDrive.Free")).strip()
        check_guest_space(run, int(free) if free.isdigit() else None)
        if not await self.orch.vm_manager.inject_file_via_agent(run.guest_os, run.sample_path, run.guest_sample):
            raise AnalysisAborted("Failed to copy the sample into the VM.")
        digest = await self.ps(f"(Get-FileHash -Algorithm SHA256 -LiteralPath {q(run.guest_sample)}).Hash")
        if digest.strip().lower() != run.sha256:
            raise AnalysisAborted("The sample copied into the VM does not match the original (SHA-256 differs).")
        run.signer = await self.signed_by(run.guest_sample)
        if run.signer:
            self.orch._notify_ui(f"The sample is validly signed by {run.signer}")

    async def signed_by(self, path):
        """Who validly signed a file in the guest ('' when nobody did)."""
        check = (
            f"$s = Get-AuthenticodeSignature -LiteralPath {q(path)}; \"$($s.Status)|$($s.SignerCertificate.Subject)\""
        )
        status, _, subject = (await self.ps(check)).strip().partition("|")
        if subject and status not in ("Valid", "HashMismatch"):
            # maybe only its root certificate is missing: Windows would download that, and the VM is offline
            pem = TOOLS + r"\signing-roots.pem"
            if await self.orch.vm_manager.inject_file_via_agent(self.run.guest_os, str(SIGNING_ROOTS), pem):
                await self.ps(TRUST_ROOTS.replace("{file}", q(pem)))
                status, _, subject = (await self.ps(check)).strip().partition("|")
        return signer_name(subject) if status == "Valid" else ""

    async def signed_alike(self, files):
        """Which of these files the sample's own publisher validly signed too: what an installer puts down."""
        if not self.run.signer or not files:
            return set()
        listed = ", ".join(q(f) for f in files)
        answer = await self.ps(
            f"foreach ($f in {listed}) {{ $s = Get-AuthenticodeSignature -LiteralPath $f; "
            "if ($s.Status -eq 'Valid') { \"$f|$($s.SignerCertificate.Subject)\" } }",
            timeout=120,
        )
        rows = (line.partition("|") for line in answer.splitlines())
        return {f for f, _, subject in rows if signer_name(subject) == self.run.signer}

    async def manual(self):
        """The VM stays up for hands-on analysis: give the analyst account a fresh password."""
        password = secrets.token_urlsafe(9)
        await self.orch.vm_manager.set_user_password(self.run.guest_os, "analyst", password)
        return "analyst", password

    async def start_sysmon(self):
        """Sysmon on, with YEMU's configuration; run.sysmon_from is the record to read from (None: no Sysmon)."""
        run, vm = self.run, self.orch.vm_manager
        run.sysmon_from = None
        exe = await self.ps(f"Test-Path {q(SYSMON)}")
        if exe.strip() != "True":
            local = await sysmon.binary()
            if not local or not await vm.inject_file_via_agent(run.guest_os, local, SYSMON):
                self.orch._notify_ui("Sysmon isn't available; Process Monitor records the run on its own.", "WARN")
                return
        if not await vm.inject_file_via_agent(run.guest_os, str(sysmon.CONFIG), SYSMON_CONFIG):
            self.orch._notify_ui("Could not copy Sysmon's configuration into the VM; skipping Sysmon.", "WARN")
            return
        script = SYSMON_START.replace("{exe}", q(SYSMON)).replace("{config}", q(SYSMON_CONFIG))
        state = dict(p.split("=", 1) for p in (await self.ps(script, timeout=120)).split() if "=" in p)
        if state.get("status") != "Running":
            self.orch._notify_ui("Sysmon did not start; Process Monitor records the run on its own.", "WARN")
            return
        run.sysmon_from = int(state["last"]) if state.get("last", "").isdigit() else 0

    async def execute(self, start_sample=True):
        """Start Procmon, then the sample; start_sample=False (an interactive session) leaves that to the analyst."""
        run = self.run
        try:
            await self.start_sysmon()
        except GuestCommandError as e:
            self.orch._notify_ui(f"Sysmon could not be started: {e}", "WARN")
        self.orch._notify_ui("Executing sample with Procmon monitoring..." if start_sample else "Starting Procmon...")
        await self.wait_for_logon()
        await self.start_procmon(run.trace + ".pml")
        run.boot_id = await self.boot_id()
        await self.orch._disk_manifest(run)
        from yemu.core import interactivity

        await interactivity.prepare_windows(self.orch, run)  # before the launch: a sample can ask for rights at once
        # the live view starts at the newest Sysmon record now: what came before isn't the sample's
        head = f"(Get-WinEvent -LogName '{sysmon.LOG}' -MaxEvents 1 -ErrorAction SilentlyContinue).RecordId; "
        if not start_sample:
            if run.sysmon_from is not None:
                self._live_from(await self.ps(head))
            return
        if opener := openers.find(self.orch.config, "windows", run.guest_sample):  # [[analysis.openers]]
            self.orch._notify_ui(f"Opening the sample with {openers.describe(opener)} ([[analysis.openers]])")
            program, arguments = openers.windows_launch(opener, run.guest_sample)
        else:
            program, arguments = launch(run.guest_sample)
        task = q(f"yemu-{secrets.token_hex(4)}")
        # Windows Installer asks for administrator rights halfway, which a silent install can't answer: it would give up
        level = "Highest" if run.guest_sample.lower().endswith(".msi") else "Limited"
        start = (
            f"$a = New-ScheduledTaskAction -Execute {q(program)} -WorkingDirectory {q(run.workdir)}"
            + (f" -Argument {q(arguments)}; " if arguments else "; ")
            + "$p = New-ScheduledTaskPrincipal -UserId 'analyst' -LogonType Interactive -RunLevel {level}; "
            "$s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries "
            "-ExecutionTimeLimit ([TimeSpan]::Zero); "
            f"Register-ScheduledTask -TaskName {task} -Action $a -Principal $p -Settings $s -Force | Out-Null; "
            f"Start-ScheduledTask -TaskName {task}"
        )
        out = await self.ps((head if run.sysmon_from is not None else "") + start.replace("{level}", level))
        self.orch._launched(run)
        self._live_from(out)
        # a program that asks for administrator rights is refused by the scheduler; opened by hand, it would show a
        # prompt, and the person it is aimed at clicks Yes
        if (result := await self._task_result(task)) == NEEDS_ELEVATION:
            self.orch._notify_ui("The sample asks for administrator rights; starting it again with them.")
            await self.ps(start.replace("{level}", "Highest"))
            run.launched = asyncio.get_running_loop().time()
            result = await self._task_result(task)
        if why := NOT_STARTED.get(result):
            run.not_started = why
            self.orch._notify_ui(f"Windows did not start the sample: {why}.", "WARN")

    async def _task_result(self, task):
        out = (await self.ps(TASK_RESULT.replace("{task}", task))).strip()
        return int(out) if out.isdigit() else None

    def _live_from(self, out):
        words = out.split()
        if words and words[0].isdigit():
            self.run.sysmon_live_from = max(int(words[0]), self.run.sysmon_from or 0)

    async def wait_for_logon(self):
        """The sample starts in the analyst's desktop session, so wait for the automatic logon to finish."""
        for _ in range(60):
            if (await self.ps(ANALYST_LOGGED_ON)).strip() not in ("", "0"):
                return
            await asyncio.sleep(2)
        self.orch._notify_ui("The analyst account isn't logged on; the sample may fail to start.", "WARN")

    async def start_procmon(self, backing):
        procmon = q(PROCMON)
        # not /WaitForIdle: it hangs on most installs. Capturing means the driver is loaded and the log is there
        capturing = await self.ps(
            # numeric addresses: the fake ones are the guest's own, which Procmon would show as its computer name
            "$k = 'HKCU:\\Software\\Sysinternals\\Process Monitor'; New-Item $k -Force | Out-Null; "
            "New-ItemProperty $k -Name ResolveAddresses -Value 0 -PropertyType DWord -Force | Out-Null; "
            f"Start-Process {procmon} -ArgumentList '/AcceptEula','/Quiet','/Minimized','/BackingFile',"
            f"{q(backing)}; $on = $false; for ($n = 0; $n -lt 120 -and -not $on; $n++) {{ "
            f"Start-Sleep -Milliseconds 250; $on = (Test-Path {q(backing)}) -and "
            "[bool](fltmc filters | Select-String PROCMON) }; $on",
            timeout=120,
        )
        if capturing.strip() != "True":
            self.orch._notify_ui("Procmon's driver did not load; the sample's behaviour may be missing.", "WARN")

    async def boot_id(self):
        """When the guest last booted: it changes when Windows restarts."""
        return (await self.ps("(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToFileTimeUtc()")).strip()

    async def wait_for_exit(self):
        loop, wait = asyncio.get_running_loop(), self.run.execution_wait
        await asyncio.sleep(3)  # the task takes a moment to start the process
        from yemu.core import interactivity, reboot

        # an email's stages are opened one after another: the tree can be empty between two of them
        while loop.time() < self.run.launched + wait:
            try:
                if not (await self.tree_pids() or not await interactivity.stages_done(self.orch, self.run)):
                    return
            except (GuestCommandError, OSError, asyncio.TimeoutError):
                if await reboot.came_back(self.orch, self.run):  # the sample restarted Windows itself
                    await reboot.watch_after(self.orch, self.run, "The sample restarted Windows")
                    return
                raise
            await asyncio.sleep(3)

    async def start_fakenet(self, ips, ports, script, settings):
        """Serve the fake internet from the guest; the command's output ends in 'ok' once it listens."""
        log = self.run.fakenet_log
        listen = ",".join(f"{ip}:{port}" for ip in ips for port in ports or COMMON_PORTS)
        args = ",".join(q(a) for a in (script, log, settings, "127.0.0.1:53", listen))
        script = FAKENET.replace("{ips}", ",".join(q(ip) for ip in ips)).replace("{python}", q(PYTHON))
        return await self.ps(script.replace("{args}", args).replace("{ready}", q(log + ".ready")))

    async def restart_fakenet(self, ips, ports, script, settings):
        """The fake internet again after Windows restarted (its log is appended to, so nothing earlier is lost)."""
        await self.ps(f"Remove-Item -Force -ErrorAction SilentlyContinue {q(self.run.fakenet_log + '.ready')}")
        return await self.start_fakenet(ips, ports, script, settings)

    async def set_defender(self, realtime, scan):
        """Real-time protection and scanning of the drives on or off; returns what Defender reports afterwards."""
        flag = {True: "$true", False: "$false"}
        script = DEFENDER.replace("{scan}", flag[bool(scan)]).replace("{realtime}", flag[bool(realtime)])
        script = script.replace("{tools}", q(TOOLS))
        out = await run_script_file(self.orch.vm_manager, self.run.guest_os, script, "defender.ps1", timeout=180)
        return dict(p.split("=", 1) for p in out.split() if "=" in p)

    async def defender_findings(self):
        """Defender's detections as YARA-style matches, so they score and show with the other hits."""
        found = []
        for line in (await self.ps(DEFENDER_FINDINGS, timeout=60)).splitlines():
            name, _, resources = line.strip().partition("\t")
            if name:
                meta = {"score": "90", "description": "Microsoft Defender detection"}
                target = re.sub(r"(^| \| )\w+:_", r"\1", resources)  # Defender writes a file as file:_C:\...
                found.append(
                    {"rule": f"Defender: {name}", "meta": meta, "tags": ["defender"], "strings": [], "pid": "N/A",
                     "target": target, "source": "defender"}
                )  # fmt: skip
        return found

    async def attempts(self, last):
        """([(ip, port, pid, program)], newest record id): the sample's TCP connection attempts since `last`."""
        script = ATTEMPTS.replace("{sample}", q(self.run.guest_sample.lower())).replace("{last}", str(int(last)))
        found, top = [], last
        for line in (await self.ps(script)).splitlines():
            parts = line.strip().split(" ", 3)
            if len(parts) == 2 and parts[0] == "last" and parts[1].isdigit():
                top = int(parts[1])
            elif len(parts) == 4 and parts[1].isdigit():
                found.append((parts[0], int(parts[1]), parts[2], parts[3]))
        return found, top

    async def open_address(self, ip, ports, relay=False):
        """Answer ip on these ports from now on: with the fake internet, or (relay) through the host relay."""
        line = ("relay " if relay else "listen ") + ",".join(f"{ip}:{port}" for port in ports)
        script = OPEN_ADDRESS.replace("{ip}", q(ip)).replace("{control}", q(self.run.fakenet_control))
        await self.ps(script.replace("{line}", q(line)))

    async def process_info(self, pids):
        """pid -> (name, exe, cmdline) in one WMI query. Best effort: WMI can stall on a process that is exiting,
        and a missing name must not cost the scan its matches."""
        pids = sorted(p for p in pids if p.isdigit())
        if not pids:
            return {}
        where = " OR ".join(f"ProcessId={p}" for p in pids)
        try:
            out = await self.ps(
                f"Get-CimInstance Win32_Process -Filter '{where}' -OperationTimeoutSec 20 | "
                'ForEach-Object { "$($_.ProcessId)`t$($_.Name)`t$($_.ExecutablePath)`t$($_.CommandLine)" }'
            )
        except GuestCommandError as e:
            self.orch._notify_ui(f"Could not look up the matched processes: {e}", "WARN")
            return {}
        rows = (line.split("\t", 3) for line in out.splitlines())
        return {r[0]: (r[1], r[2], r[3]) for r in rows if len(r) == 4}

    async def memory_scan(self):
        run, orch = self.run, self.orch
        orch._notify_ui("Running in-guest YARA memory scan...")
        pids = (await self.tree_pids())[: orch.MAX_SCAN_PIDS]
        if not pids:
            orch._notify_ui("The sample's processes had already exited; nothing left in memory to scan.")
            return
        if not await orch.push_rules(run):
            return
        errors = rf"{run.workdir}\yara.err"
        scan = f"{YARA} -C --print-meta --print-strings {run.guest_rules}"
        output = []
        for pid in pids:  # one at a time, so a process that hangs or dies only loses its own scan
            try:
                output.append(
                    await orch.vm_manager.run_command(
                        run.guest_os, f"{scan} {pid} 2>>{errors}", shell=CMD, timeout=SCAN_TIMEOUT
                    )
                )
            except GuestCommandError as e:
                orch._notify_ui(f"Memory scan of PID {pid} failed: {e}", "WARN")
        err = (await self.ps(f"Get-Content -TotalCount 3 {q(errors)} -ErrorAction SilentlyContinue")).strip()
        if err:
            orch._notify_ui(f"YARA reported errors in the guest: {err}", "WARN")
        run.memory_matches = orch.yara_engine.parse_yara_cli_output("\n".join(output))
        info = await self.process_info({str(m.get("pid", "")) for m in run.memory_matches})
        for match in run.memory_matches:
            match["source"] = "memory"
            name, exe, cmd = info.get(str(match.get("pid", "")), ("", "", ""))
            match.update(
                process_name=name or "[unreadable]", exe_path=exe or "[unreadable]", cmdline=cmd or "[unreadable]"
            )
            orch._notify_ui(f"YARA Memory Match: {match['rule']} (PID: {match['pid']})", "WARN")
        await orch.bus.publish(run.analysis_id, [("yara", 0, "WARN", m) for m in run.memory_matches])

    async def stop_procmon(self):
        """Procmon writes its log out when it's told to stop."""
        await self.ps(f"Start-Process {q(PROCMON)} -ArgumentList '/Terminate' -Wait", timeout=300)

    async def _procmon_log(self, name, local_name):
        """Converts one Procmon log to CSV in the guest and copies it out (zipped)."""
        run, procmon = self.run, q(PROCMON)
        pml, csv_path, archive = run.trace + name + ".pml", run.trace + name + ".csv", run.trace + name + ".zip"
        await self.ps(
            f"Start-Process {procmon} -Wait -ArgumentList '/AcceptEula','/Quiet','/Minimized',"
            f"'/OpenLog',{q(pml)},'/SaveAs',{q(csv_path)}; "
            f"Compress-Archive -Force -LiteralPath {q(csv_path)} -DestinationPath {q(archive)}",
            timeout=900,
        )
        local = str(paths.captures_dir() / f"{run.analysis_id}-{local_name}.zip")
        if not await self.orch.vm_manager.pull_file(run.guest_os, archive, local, max_bytes=MAX_TRACE_MB << 20):
            raise RuntimeError(f"could not copy the Procmon log{name} out of the guest")
        return local

    async def collect(self):
        run, orch = self.run, self.orch
        await self.stop_procmon()
        args = {"sample": run.guest_sample, "day": run.guest_now or datetime.now().isoformat(), "skew": run.clock_skew}
        try:
            run.events = await orch._parse("procmon", {"zip": await self._procmon_log("", "procmon"), **args})
        except Exception:
            if not run.rebooted:
                raise
            # a restart the sample caused can leave the log from before it unreadable; the one after still counts
            orch._notify_ui("Procmon's log from before the restart could not be read.", "WARN")
            run.events = []
        if run.rebooted:
            from yemu.core import reboot

            roots = reboot.roots(run.events, run.guest_sample)
            after = await orch._parse(
                "procmon",
                {
                    "zip": await self._procmon_log(reboot.AFTER, "procmon-after-reboot"),
                    **args,
                    "day": run.reboot_now or args["day"],
                    "skew": run.reboot_skew,
                    "roots": roots,
                    "after_reboot": True,
                },
            )
            run.events = run.events + after
            started = len({e["pid"] for e in after if e.get("type") == "process"})
            orch._notify_ui(
                f"After the restart: {started} process(es) of the sample's started again"
                if started
                else "After the restart: nothing the sample left behind started.",
                "WARN" if started else "INFO",
            )
        await self.collect_sysmon()
        await orch._disk_diff(run)

    async def collect_sysmon(self):
        """What only Sysmon saw, merged into the events; and whether logging was stopped or wiped."""
        run, orch = self.run, self.orch
        if run.sysmon_from is None:
            return
        log = run.trace + ".sysmon.xml"
        local = str(paths.captures_dir() / f"{run.analysis_id}-sysmon.xml")
        found: list[dict] = []
        try:
            await self.ps(
                f"{sysmon.query(run.sysmon_from, sysmon.MAX_EVENTS)} | Set-Content -Encoding utf8 {q(log)}", timeout=600
            )
            if await orch.vm_manager.pull_file(run.guest_os, log, local, max_bytes=MAX_TRACE_MB << 20):
                found = (await orch._parse("sysmon", {"path": local, "sample": run.guest_sample,
                                                      "skew": run.clock_skew}))["events"]  # fmt: skip
            else:
                orch._notify_ui("Could not copy Sysmon's log out of the VM.", "WARN")
        except Exception as e:  # noqa: BLE001  (Procmon's events stand on their own)
            orch._notify_ui(f"Sysmon's log could not be read: {e}", "WARN")
        found += await self.logging_tampered()
        run.events = sysmon.merge(run.events, found)

    async def logging_tampered(self):
        """Findings for Sysmon stopped, or an event log cleared, since the sample started."""
        loop = asyncio.get_running_loop()
        seconds = int(loop.time() - (self.run.launched or loop.time())) + 60
        try:
            out = await self.ps(LOGGING_CHECK.replace("{seconds}", str(seconds)))
        except GuestCommandError:
            return []
        found = []
        for line in out.splitlines():
            key, _, value = line.strip().partition("=")
            if key == "status" and value != "Running":
                found.append({"action": "stopped", "path": sysmon.SERVICE, "detail": value or "removed"})
            elif key == "cleared" and value:
                found.append({"action": "cleared", "path": value[:80], "detail": "event log cleared"})
        return [{"type": "logging", "pid": "", "timestamp": time.time(), "source": "windows", **f} for f in found]
