"""
Restarting a Windows guest mid-run (T4.4): persistence only shows itself when Windows starts again. After the
sample's wait, YEMU stops Procmon (its log is written out), restarts Windows, and once the analyst is logged on
again starts a second Procmon log and the fake internet, and watches for [analysis].reboot_wait seconds. That log
is followed from what the sample left behind: the programs and scripts it wrote, and what it put in autostart
places. A restart the sample causes itself is picked up the same way.

On WHPX, QEMU exits when the guest restarts and the backend starts it again (qemu_backend.restarts_on_reboot);
the host capture carries on in a second file, joined at the end.
"""

import asyncio
import re

from yemu.core.vm_backend import GuestCommandError

AFTER = "-after-reboot"  # the second Procmon log's suffix
BACK_TIMEOUT = 900  # seconds for Windows to shut down, start again and log on
COLLECT_TIMEOUT = 300  # ... and to answer again when it restarts while the logs are being collected
# what the sample can leave for Windows to start: programs, scripts and shortcuts
STARTABLE = re.compile(
    r"([^\\/:*?\"<>|\s]{3,80}\.(?:exe|dll|scr|com|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|lnk|msi|cpl|pif))\b", re.I
)
# programs Windows always starts, which a Run key may name without being the sample's
COMMON = {
    "explorer.exe", "rundll32.exe", "regsvr32.exe", "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe",
    "cscript.exe", "mshta.exe", "conhost.exe", "svchost.exe", "msiexec.exe", "userinit.exe", "ctfmon.exe",
}  # fmt: skip


def wanted(orch, run):
    return bool(run.windows and not run.run_gui and orch.config["analysis"].get("reboot"))


def extra_time(orch, run):
    """Seconds a run's time limit grows by: a restart, the logon and the watch after it. Not known to be Windows
    before the VM is up, so any run of a Windows VM gets it when restarts are on."""
    cfg = orch.config["analysis"]
    if not cfg.get("reboot") or run.run_gui or orch.vm_manager.guest_os(run.guest_os) != "windows":
        return 0
    return BACK_TIMEOUT + int(cfg.get("reboot_wait", 120))


def roots(events, sample):
    """File names the second log follows: what the sample's tree wrote that Windows can start, and what it put in
    autostart registry values. A process whose command line names one of them is the sample's again."""
    from yemu.core.heuristics import WIN_PERSISTENCE_KEYS, _has

    names = {sample.replace("/", "\\").rsplit("\\", 1)[-1].lower()}
    for ev in events:
        path = (ev.get("path") or "").lower()
        if ev.get("type") == "file" and ev.get("action") in ("write", "rename") and not ev.get("result"):
            names.update(m.lower() for m in STARTABLE.findall(path.rsplit("\\", 1)[-1]))
        elif ev.get("type") == "registry" and ev.get("action") == "set" and _has(path, WIN_PERSISTENCE_KEYS):
            names.update(m.lower() for m in STARTABLE.findall(ev.get("data") or ""))
    return sorted(n for n in names - COMMON if len(n) >= 5)[:200]


async def restart(orch, run):
    """Restarts Windows after the sample's wait, then watches what starts."""
    orch._notify_ui("Restarting Windows, to see what the sample left to start at logon...")
    await run.windows.stop_procmon()
    try:
        await run.windows.ps("shutdown.exe /r /t 0 /f", timeout=30)
    except (GuestCommandError, OSError, asyncio.TimeoutError):
        pass  # the agent can go away before it answers
    if not await came_back(orch, run):
        orch._notify_ui("Windows did not come back after the restart; collecting what was seen before it.", "WARN")
        run.rebooted = False
        return
    await watch_after(orch, run, "Windows restarted")


async def came_back(orch, run, timeout=None):
    """True once the guest answers again after a restart (a new boot time); False if it hasn't by the timeout or
    never went down."""
    if not run.boot_id:
        return False
    loop = asyncio.get_running_loop()
    deadline = loop.time() + (BACK_TIMEOUT if timeout is None else timeout)
    while loop.time() < deadline:
        # on WHPX this also starts QEMU again: it exits when the guest restarts
        if await orch.vm_manager.wait_for_guest_agent(run.guest_os, timeout=max(5, int(deadline - loop.time()))):
            try:
                now = await run.windows.boot_id()
            except (GuestCommandError, OSError, asyncio.TimeoutError):
                now = ""
            if now and now != run.boot_id:
                return True
        await asyncio.sleep(3)
    return False


async def watch_after(orch, run, why):
    """Monitoring again after a restart: Procmon's second log, the fake internet, then the wait."""
    run.rebooted = True
    run.boot_id = await run.windows.boot_id()
    orch._notify_ui(f"{why}; monitoring again after the logon...")
    await run.windows.wait_for_logon()
    await run.windows.start_procmon(run.trace + AFTER + ".pml")
    # a cold start reads the clock afresh: the second log's times are corrected with their own offset
    before = run.clock_skew, run.guest_now
    await orch._guest_clock(run)
    run.reboot_skew, run.reboot_now = run.clock_skew, run.guest_now
    run.clock_skew, run.guest_now = before
    if run.fakenet_start:
        ready = await run.windows.restart_fakenet(*run.fakenet_start)
        if not ready.strip().endswith("ok"):
            orch._notify_ui("The fake internet did not start again after the restart.", "WARN")
    wait = int(orch.config["analysis"].get("reboot_wait", 120))
    orch._notify_ui(f"Watching for {wait} s after the restart...")
    await asyncio.sleep(wait)
