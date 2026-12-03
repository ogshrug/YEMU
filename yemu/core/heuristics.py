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


def _is_public(ip):
    try:
        return ip == FAKE_IP or ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


CREATES = re.compile(r"O_CREAT")


def analyse(events, kind=""):
    """
    events: parsed behaviour events (dicts from BehaviourMonitor), in time order. kind: the sample type
    ("deb" for a package, whose install scripts and launchers are shell by design).
    Returns {"network_alerts", "persistence_detected", "syscall_alerts", "reasons": [...]}.
    """
    reasons = []
    seen = set()
    suspicious = 0
    persistence = False
    public_dests = set()
    created = set()  # files the sample's processes made during the run; deleting those is housekeeping

    def add(kind, text):
        nonlocal suspicious
        if (kind, text) in seen:
            return
        seen.add((kind, text))
        reasons.append({"kind": kind, "text": text})
        if kind in ("suspicious", "persistence"):
            suspicious += 1

    for ev in events:
        etype, path = ev.get("type"), ev.get("path") or ""
        raw = ev.get("raw", "")
        if etype == "file" and ev.get("source") == "fsdiff":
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
            if _is_public(ip):
                dest = f"{ip}:{ev.get('dst_port', '?')}"
                public_dests.add(dest)
                add("network", f"Connected to {dest} ({ev.get('process_name', '?')})")

    return {
        "network_alerts": len(public_dests),
        "persistence_detected": persistence,
        "syscall_alerts": suspicious,
        "reasons": reasons,
    }
