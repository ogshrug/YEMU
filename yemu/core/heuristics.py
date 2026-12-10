"""
Turns raw behaviour events into scored findings with human-readable reasons.

Only activity attributable to the sample's process tree (strace) counts; guest OS
background traffic seen in the PCAP is reported as IOCs but never scored.
"""

import ipaddress
import os
import re

from yemu.core.behaviour_monitor import WRITE_FLAGS

SENSITIVE_READ = (
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/root/.ssh",
    "/.ssh/",
    "/.aws/credentials",
    "/.bash_history",
    "/.gnupg",
    "/etc/ssh/ssh_host_",
)
PERSISTENCE = (
    "/etc/cron",
    "/var/spool/cron",
    "/etc/systemd/system",
    "/lib/systemd/system",
    "/.config/systemd/user",
    "/etc/init.d",
    "/etc/rc.local",
    "/etc/profile",
    "/.bashrc",
    "/.bash_profile",
    "/.profile",
    "/etc/ld.so.preload",
    "/.ssh/authorized_keys",
    "/etc/xdg/autostart",
    "/.config/autostart",
)
SUSPICIOUS_EXEC = {
    "curl",
    "wget",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "python",
    "python3",
    "perl",
    "base64",
    "chmod",
    "crontab",
    "systemctl",
    "useradd",
    "passwd",
    "iptables",
    "nohup",
    "setsid",
    "dd",
    "shred",
}
SHELLS = {"sh", "bash", "dash", "zsh", "ash"}
# deleting these is routine: scratch space, dpkg's bookkeeping, and caches that package triggers rebuild
PRIVATE = ("/tmp/", "/proc/", "/dev/", "/run/", "/var/lib/dpkg/", "/var/cache/debconf/", "/usr/share/mime/")
DPKG_TEMP = (".dpkg-new", ".dpkg-tmp", ".dpkg-old", ".dpkg-dist")


# the address the guest's fake internet gives every name (TEST-NET-3); a connection to it went "out"
FAKE_IP = "203.0.113.1"


def _is_public(ip, fake=frozenset((FAKE_IP,))):
    try:
        return ip in fake or ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


CREATES = re.compile(r"O_CREAT")

# Windows guests (Procmon events); paths are compared lower-case
WIN_PERSISTENCE_KEYS = (
    r"\currentversion\run",  # Run, RunOnce, RunServices
    r"\currentversion\policies\explorer\run",
    r"\currentversion\winlogon",
    r"\currentcontrolset\services",
    r"\image file execution options",
    r"\currentversion\explorer\shell folders",
    r"\currentversion\windows\appinit_dlls",
    r"\environment\userinitmprlogonscript",
    r"\software\classes\clsid",
)
# written by Windows itself on behalf of whatever runs (Background/Desktop Activity Moderator), not autostarts
WIN_OS_BOOKKEEPING = (r"\currentcontrolset\services\bam", r"\currentcontrolset\services\dam")
WIN_PERSISTENCE_PATHS = (r"\start menu\programs\startup", r"\windows\system32\tasks", r"\windows\tasks")
WIN_SENSITIVE = (
    r"\appdata\local\google\chrome\user data",
    r"\appdata\local\microsoft\edge\user data",
    r"\appdata\roaming\mozilla\firefox\profiles",
    r"\microsoft\credentials",
    r"\microsoft\protect",
    r"\windows\system32\config\sam",
    r"\windows\system32\config\security",
    r"\.ssh",
    r"\wallet",
)
WIN_DEFENSE_KEYS = (r"\policies\microsoft\windows defender", r"\currentversion\policies\system\enablelua")
LOLBINS = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
    "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "vssadmin.exe", "wmic.exe", "bcdedit.exe", "schtasks.exe",
    "reg.exe", "net.exe", "net1.exe", "whoami.exe", "msiexec.exe", "installutil.exe", "regasm.exe", "curl.exe",
    "wevtutil.exe", "sc.exe", "taskkill.exe", "netsh.exe", "attrib.exe", "icacls.exe", "takeown.exe",
}  # fmt: skip
# scratch space a sample may freely clean up after itself
WIN_PRIVATE = (r"\appdata\local\temp", r"\windows\temp", r"\windows\prefetch", r"c:\yemu-")


def analyse(events, kind="", fake_ips=()):
    """
    events: parsed behaviour events (dicts from BehaviourMonitor), in time order. kind: the sample type
    ("deb" for a package, whose install scripts and launchers are shell by design; "windows" for Procmon
    events). fake_ips: addresses the fake internet answered with, which count as reaching out.
    Returns {"network_alerts", "persistence_detected", "syscall_alerts", "reasons": [...]}.
    """
    reasons = []
    seen = set()
    suspicious = 0
    persistence = False
    public_dests = set()
    created: set[str] = set()  # files the sample's processes made during the run; deleting those is housekeeping

    def add(kind, text):
        nonlocal suspicious
        if (kind, text) in seen:
            return
        seen.add((kind, text))
        reasons.append({"kind": kind, "text": text})
        if kind in ("suspicious", "persistence"):
            suspicious += 1

    windows = kind == "windows"
    fake = frozenset({FAKE_IP, *fake_ips})
    for ev in events:
        etype, path = ev.get("type"), ev.get("path") or ""
        if windows:
            persistence = _windows_event(ev, etype, path.lower(), add, created) or persistence
            if etype == "network" and ev.get("action") == "connect" and _is_public(ip := ev.get("dst_ip", ""), fake):
                public_dests.add(dest := f"{ip}:{ev.get('dst_port', '?')}")
                add("network", f"Connected to {dest} ({ev.get('process_name', '?')})")
            continue
        raw = ev.get("raw", "")
        if etype == "file" and ev.get("source") in ("fsdiff", "diskdiff"):
            continue  # the filesystem diff includes the guest OS's own changes, so it is shown but never scored
        if (
            etype == "file"
            and ev.get("result")
            and not (ev["result"] in ("EACCES", "EPERM") and any(p in path for p in SENSITIVE_READ))
        ):
            continue  # a failed call touched nothing; only a denied try at a sensitive file still counts
        if etype == "file":
            writes = ev.get("action") in ("write", "delete", "rename", "link", "chmod", "mkdir") or bool(
                WRITE_FLAGS.search(raw)
            )
            if ev.get("action") in ("rename", "link", "mkdir") or CREATES.search(raw):
                created.add(path)
            if any(p in path for p in PERSISTENCE) and writes:
                persistence = True
                add("persistence", f"Modified persistence location {path}")
            elif any(p in path for p in SENSITIVE_READ):
                add("suspicious", f"Accessed sensitive file {path}")
            elif ev.get("action") == "delete" and path:
                # a relative name came with a directory fd strace can't resolve, so where it was is unknown
                if path[0] != "/" or path.startswith(PRIVATE) or path.endswith(DPKG_TEMP) or path in created:
                    continue
                add("suspicious", f"Deleted {path}")
        elif etype == "process" and ev.get("action") == "execute" and not ev.get("result"):  # failed exec ran nothing
            name = os.path.basename(path)
            if name in SUSPICIOUS_EXEC:
                add("suspicious", f"Ran {name}: {ev.get('cmdline', '')[:160]}")
            elif name in SHELLS and ev.get("ppid") not in ("unknown", None) and kind != "deb":
                add("suspicious", f"Spawned a shell: {ev.get('cmdline', '')[:160]}")
        elif etype == "network" and ev.get("action") == "connect":
            ip = ev.get("dst_ip", "")
            if _is_public(ip, fake):
                dest = f"{ip}:{ev.get('dst_port', '?')}"
                public_dests.add(dest)
                add("network", f"Connected to {dest} ({ev.get('process_name', '?')})")

    return {
        "network_alerts": len(public_dests),
        "persistence_detected": persistence,
        "syscall_alerts": suspicious,
        "reasons": reasons,
    }


def _windows_event(ev, etype, low, add, created):
    """Scores one Procmon event; True when it set up persistence."""
    if ev.get("result") and not (etype == "file" and ev["result"] == "ACCESS DENIED" and _has(low, WIN_SENSITIVE)):
        return False
    path = ev.get("path") or ""
    if etype == "registry" and ev.get("action") in ("set", "create"):
        if _has(low, WIN_PERSISTENCE_KEYS) and not _has(low, WIN_OS_BOOKKEEPING):
            add("persistence", f"Set autostart registry key {path}")
            return True
        if _has(low, WIN_DEFENSE_KEYS):
            add("suspicious", f"Changed a security setting in the registry: {path}")
    elif etype == "file":
        action = ev.get("action")
        if action == "write" and ev.get("created") or action == "rename":
            created.add(low)
        if action in ("write", "rename") and _has(low, WIN_PERSISTENCE_PATHS):
            add("persistence", f"Wrote to an autostart location: {path}")
            return True
        if _has(low, WIN_SENSITIVE):
            add("suspicious", f"Accessed browser or credential data: {path}")
        elif action == "delete" and low not in created and not _has(low, WIN_PRIVATE):
            add("suspicious", f"Deleted {path}")
    elif etype == "process" and ev.get("action") == "execute":
        name = low.rsplit("\\", 1)[-1]
        if name in LOLBINS:
            add("suspicious", f"Ran {name}: {ev.get('cmdline', '')[:160]}")
    return False


def _has(low, needles):
    return any(n in low for n in needles)
