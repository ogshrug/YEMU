"""
Turns raw behaviour events into scored findings with human-readable reasons.

Only activity attributable to the sample's process tree (strace) counts; guest OS
background traffic seen in the PCAP is reported as IOCs but never scored.
"""

import ipaddress
import os
import posixpath
import re

from yemu.core import attack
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
PRIVATE = (
    "/tmp/", "/proc/", "/dev/", "/run/", "/var/lib/dpkg/", "/var/cache/", "/usr/share/mime/", "/.cache/",
)  # fmt: skip
# the system's own login code: sudo and PAM read sudoers and shadow to check the user's password
AUTH_HELPERS = {"sudo", "su", "unix_chkpwd", "pkexec", "polkit-agent-helper-1", "passwd", "chage", "login", "sshd"}
DPKG_TEMP = (".dpkg-new", ".dpkg-tmp", ".dpkg-old", ".dpkg-dist")


# the address the guest's fake internet gives every name (TEST-NET-3); a connection to it went "out"
FAKE_IP = "203.0.113.1"


def _is_public(ip, fake=frozenset((FAKE_IP,))):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    # fec0::/10 (site-local, QEMU's guest DNS) is deprecated but Python still calls it global
    return ip in fake or (addr.is_global and not getattr(addr, "is_site_local", False))


CREATES = re.compile(r"O_CREAT")
HIDE_ATTR = re.compile(r"(?i)\+[hs]\b")
# a user program started under a kernel thread's name ([kworker/0:2]): real kernel threads never exec
KERNEL_THREAD = re.compile(r"\[(kworker|kthreadd|ksoftirqd|migration|rcu_|kswapd|watchdog)[^]]*\]")
# a Windows path on a command line (stops at quotes and at rundll32's ",Entry")
WIN_PATH = re.compile(r'[a-z]:\\[^"*?<>|,\r\n]*[^"*?<>|,\r\n\s]')
# Squiblydoo (regsvr32 /i:http://... scrobj.dll) and mshta http://...: a script run straight from a URL
REMOTE_SCRIPT = re.compile(r"(?i)\b(regsvr32|mshta)(?:\.exe)?\b.*?\bhttps?://")
UPLOAD = re.compile(
    r"(?:--data(?:-binary|-raw|-urlencode)?|-d|-F|--form)\s+(?:[^\s=]*=)?@(\S+)|(?:-T|--upload-file|--post-file=?)\s*(\S+)"
)
# the Windows Installer service: it hides its own folder and checks certificates online, whatever it installs
INSTALLER_SERVICE = re.compile(r"^\"?[a-z]:\\windows\\system32\\msiexec\.exe\"?\s+/V\s*$", re.I)
PACKAGE_MANAGERS = {"apt", "apt-get", "dpkg", "unattended-upgrade"}
VOLATILE = ("/dev/shm/", "/run/shm/")
# chains that are decisive on their own; the rest need company to make a sample malicious
STRONG_CHAINS = {
    "shell_network", "exfiltration", "ssh_key", "mass_delete", "encrypt_replace", "masquerade", "lsass",
    "survives_reboot",
}  # fmt: skip
# chains an ordinary installer makes too; they don't count for a validly signed file (threat_scorer.py)
INSTALLER_CHAINS = {"download_exec", "download_persist", "server_list", "self_copy"}
HISTORY = ("/.bash_history", "/.zsh_history", "/.python_history", "/.lesshst", "/.viminfo", "/recently-used.xbel")
STDIN_SHELLS = {"sh", "bash", "dash", "zsh", "sh -s", "bash -s", "/bin/sh", "/bin/bash", "sh -", "bash -"}
MASS_DELETE = 5  # deleting this many of the user's files (not ones the sample made, not caches) is destruction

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
# (nor is Winsock's list of programs that opened a socket, or the entry Edge makes for itself when anything opens it)
WIN_OS_BOOKKEEPING = (
    r"\currentcontrolset\services\bam", r"\currentcontrolset\services\dam",
    r"\services\winsock2\parameters\appid_catalog", r"\currentversion\run\microsoftedgeautolaunch_",
)  # fmt: skip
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
# a browser reading its own profile is not a stealer: (the program, where its profiles are)
WIN_BROWSERS = (
    (r"\program files (x86)\microsoft\edge", r"\microsoft\edge\user data"),
    (r"\program files\google\chrome\application" + "\\", r"\google\chrome\user data"),
    (r"\program files\mozilla firefox" + "\\", r"\mozilla\firefox" + "\\"),
)
EDGE = WIN_BROWSERS[0][0]  # every Windows guest has it
# files a loader (regsvr32, rundll32, wscript, ...) or a program can run; a folder on a command line isn't one
RUNNABLE = re.compile(r"\.[a-z0-9]{1,5}$")
WIN_DEFENSE_KEYS = (r"\policies\microsoft\windows defender", r"\currentversion\policies\system\enablelua")
LOLBINS = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
    "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "vssadmin.exe", "wmic.exe", "bcdedit.exe", "schtasks.exe",
    "reg.exe", "net.exe", "net1.exe", "whoami.exe", "msiexec.exe", "installutil.exe", "regasm.exe", "curl.exe",
    "wevtutil.exe", "sc.exe", "taskkill.exe", "netsh.exe", "attrib.exe", "icacls.exe", "takeown.exe",
}  # fmt: skip
# these run a file they are given, whatever it is called
LOADERS = {"rundll32.exe", "regsvr32.exe", "wscript.exe", "cscript.exe", "mshta.exe", "powershell.exe", "pwsh.exe"}
# scratch space a sample may freely clean up after itself
# \windows\systemtemp: SYSTEM's temp folder since 24H2, where PowerShell drops and deletes __PSScriptPolicyTest_*
# \package cache: where installers keep their packages, and drop the old ones after an update
WIN_PRIVATE = (
    r"\appdata\local\temp", r"\windows\temp", r"\windows\systemtemp", r"\windows\prefetch", r"c:\yemu-",
    r"c:\programdata\package cache" + "\\",
)  # fmt: skip
WIN_DELETES = re.compile(r"(?i)\b(?:del|erase|remove-item)\b")


# sites where stealers (Vidar, Lumma, ...) keep their server's address in a public profile. A program for one of them
# contacts that one; going from one to another is looking for a server
DEAD_DROPS = {
    "Telegram": ("t.me", "telegram.me"),
    "Steam": ("steamcommunity.com",),
}
# services that tell a caller its public address: one is common enough, several in a run is how stealers do it
IP_LOOKUPS = (
    "ip-api.com", "ipify.org", "ipinfo.io", "checkip.dyndns.org", "checkip.amazonaws.com", "reallyfreegeoip.org",
    "freegeoip.app", "icanhazip.com", "ifconfig.me", "ipwho.is", "ipwhois.app", "geoplugin.net", "api.myip.com",
    "whatismyipaddress.com", "ipecho.net", "ident.me",
)  # fmt: skip
SERVER_LIST = 6  # unrelated names asked for by an unsigned sample: a list of servers, tried one after the other
# asked for by Windows' own code inside any program: Microsoft's, and certificate checks
OS_NAMES = (
    "microsoft.com", "windows.com", "windowsupdate.com", "msftncsi.com", "msftconnecttest.com", "live.com",
    "office.com", "digicert.com", "symcb.com", "symcd.com", "verisign.com", "sectigo.com", "globalsign.com", "arpa",
)  # fmt: skip
QUIET_EXIT = 15  # seconds: a program that ended by itself sooner than this, without doing anything
# how every IRC client starts, bots like Tsunami among them
IRC_LOGIN = re.compile(r"(?:PASS [^\r\n]*\r?\n)?(?:NICK \S+\r?\n|USER \S+ \S+ \S+ :)")
# folders anyone can write to; the system's own programs never run from them
WRITABLE = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/home/")
SYSTEM_PROGRAM = re.compile(r"/(?:usr/)?(?:s?bin|lib(?:64|exec)?)/")
REFUSED = 4  # autostart places tried without the rights to: an installer gives up at the first
FROM_MEMORY = re.compile(r'execveat\(\d+, "", \[')  # a program run through a file descriptor, with no path
# files anyone can put up for others to download, straight to the file: not where software comes from
SHARED_FILE = re.compile(
    r"https?://((?:www\.|dl\.)?dropbox\.com|dl\.dropboxusercontent\.com|drive\.google\.com|cdn\.discordapp\.com"
    r"|media\.discordapp\.net|files\.catbox\.moe|litter\.catbox\.moe|transfer\.sh|(?:www\.)?mediafire\.com"
    r"|pastebin\.com|paste\.ee|rentry\.co|temp\.sh|file\.io|tmpfiles\.org|store\d+\.gofile\.io)"
    r"/(?:s/|scl/|u/|uc\?|attachments/|raw/|r/|d/|dl/|file/|[\w-]+\.\w{2,4}$)", re.I
)  # fmt: skip
AUTOIT_SCRIPT = re.compile(r"[^\s\"]+\.(?:a3x|au3)\b", re.I)


def contacted(rows):
    """The host names in the fake internet's requests (log rows, or stored events)."""
    return {str(r[k]).lower().rstrip(".") for r in rows for k in ("query", "sni", "host") if r.get(k)}


def irc_logins(rows):
    """The servers the run logged in to with the IRC protocol, by the first bytes the fake internet got."""
    out = set()
    for r in rows:
        try:
            first = bytes.fromhex(str(r.get("first_bytes") or "").replace(" ", "")).decode("latin-1")
        except ValueError:
            continue
        if IRC_LOGIN.match(first):
            out.add(f"{r.get('dst_ip', '?')}:{r.get('dst_port', '?')}")
    return sorted(out)


def _under(name, hosts):
    return any(name == h or name.endswith("." + h) for h in hosts)


def _dead_drops(names):
    return [site for site, hosts in DEAD_DROPS.items() if any(_under(n, hosts) for n in names)]


def analyse(events, kind="", fake_ips=(), names=(), irc=()):
    """
    events: parsed behaviour events (dicts from BehaviourMonitor), in time order. kind: the sample type
    ("deb" for a package, whose install scripts and launchers are shell by design; "windows" for Procmon
    events). fake_ips: addresses the fake internet answered with, which count as reaching out. names: the host names
    asked for during the run. irc: the servers it logged in to as an IRC client (irc_logins).
    Returns {"network_alerts", "persistence_detected", "syscall_alerts", "behaviour_chains", "reasons": [...]}.
    Chains are combinations benign software rarely shows (downloaded and ran a file, a shell talking to the
    internet, ...); each counts once.
    """
    reasons = []
    seen = set()
    suspicious = 0
    persistence = False
    public_dests = set()
    created: set[str] = set()  # files the sample's processes made during the run; deleting those is housekeeping
    downloaded: set[str] = set()  # files written by a process that had itself reached the internet
    online: set[str] = set()  # pids of the sample's processes that connected to a public address
    created_by: dict[str, set[str]] = {}  # pid -> files it made
    chains: dict[str, str] = {}
    took_secrets = False
    tools: set[str] = set()
    replaced = 0  # files deleted after a renamed copy (X -> X.locked) appeared: encrypted in place
    stdin_shell = False  # a shell reading its commands from a pipe (`... | sh`)
    hid_file = False  # Windows: attrib +h / +s
    hidden: set[str] = set()  # Windows: files made hidden or system
    pids: set[str] = set()  # Windows: every process of the sample's seen so far
    installer: set[str] = set()  # Windows: the Installer service, started by Windows and not by the sample
    packaging: set[str] = set()  # pids of apt and dpkg and everything they start
    persist_paths: set[str] = set()  # Windows: autostart files and keys the sample wrote
    started, copies = "", 0  # Windows: the sample's command line, and how often it started itself with the same one
    asked: set[str] = set()  # Windows: names the sample's processes looked up
    began, idle, quiet_exit = None, True, False  # Windows: when the sample started, and if it did anything at all
    refused: set[str] = set()  # Linux: autostart places it tried to write to without the rights
    sample = None  # the first program run is the sample itself

    def add(kind, text, techniques):
        nonlocal suspicious
        if (kind, text) in seen:
            return
        seen.add((kind, text))
        reasons.append({"kind": kind, "text": text, "attack": list(techniques)})
        if kind == "suspicious":  # persistence has its own weight
            suspicious += 1

    def chain(key, text):
        if key not in chains:
            chains[key] = text
            reasons.append({"kind": "chain", "text": text, "attack": list(attack.CHAINS[key])})

    windows = kind == "windows"
    fake = frozenset({FAKE_IP, *fake_ips})

    def made(path, pid):
        created.add(path)
        created_by.setdefault(pid, set()).add(path)
        if pid in online:
            downloaded.add(path)

    def went_online(pid):
        online.add(pid)
        downloaded.update(created_by.get(pid, ()))  # wget -O opens its output file before it connects

    for ev in events:
        etype, path = ev.get("type"), ev.get("path") or ""
        if path and not windows and not path.startswith("/"):
            path = posixpath.normpath(path)  # ./.bot and .bot are one file (relative to an unknown cwd)
        if windows:
            if ev.get("source") == "diskdiff":
                continue  # the guest's own changes are in it too: shown, never scored (as below for Linux)
            low = path.lower()
            after = ev.get("after_reboot")
            pid = str(ev.get("pid") or "")
            if pid not in pids:
                pids.add(pid)
                if INSTALLER_SERVICE.search(ev.get("cmdline") or "") and str(ev.get("ppid") or "") not in pids:
                    installer.add(pid)
            if pid in installer and (etype in ("network", "process") or ev.get("action") == "hide"):
                continue
            if etype == "process" and ev.get("action") == "execute" and sample is None and not after:
                sample, started = (
                    low,
                    ev.get("cmdline", ""),
                )  # YEMU's own launch of the sample (cmd.exe /c, powershell.exe -File, ...): not scored
                began = (ev.get("pid"), ev.get("timestamp"))
                continue
            if etype == "process" and ev.get("action") == "exit":
                if began and ev.get("pid") == began[0] and began[1] and ev.get("timestamp"):
                    quiet_exit = idle and not ev.get("code") and 0 <= ev["timestamp"] - began[1] < QUIET_EXIT
                continue
            if etype == "network" and ev.get("action") == "dns" and ev.get("source") == "sysmon":
                asked.add(str(ev.get("query") or "").lower().rstrip("."))
            # the fake internet's requests are the whole guest's; opening files and loading modules is just starting up
            started_up = etype == "module" or ev.get("action") in ("open", None)
            if not started_up and not ev.get("result") and ev.get("source") != "fakenet":
                idle = False
            if after and etype == "process" and ev.get("action") == "execute" and not ev.get("result"):
                what = ev.get("cmdline") or path
                chain("survives_reboot", f"Started again after the reboot: {what[:160]}")
            cmdline = ev.get("cmdline", "")
            executes = etype == "process" and ev.get("action") == "execute" and not ev.get("result")
            if (
                executes
                and cmdline
                and cmdline == started
                and (name := _program(low)) == _program(sample)
                and name not in LOLBINS
            ):
                copies += 1
                if copies == 2:
                    chain("self_copies", "Started copies of itself again and again, as packed malware does to unpack")
            if executes and sample and WIN_DELETES.search(cmdline) and _names(cmdline.lower(), _program(sample)):
                chain("self_delete", f"Deleted itself: {cmdline[:160]}")
            hides = etype == "file" and ev.get("action") == "hide" and not ev.get("result")
            if executes and low.endswith("\\attrib.exe") and HIDE_ATTR.search(cmdline):
                hidden.update(WIN_PATH.findall(cmdline.lower()))
                hides = True
            elif hides:
                hidden.add(low)
            if hides:
                hid_file = True
                if hidden & persist_paths:
                    chain("hidden_persist", f"Set up autostart, then hid it ({path})")
            if executes and _fetches(low, cmdline):
                # bitsadmin /transfer, certutil -urlcache, curl -o: the file named is a download, though the
                # transfer itself (BITS runs in a service) may not be in the sample's process tree
                downloaded.update(WIN_PATH.findall(cmdline.lower())[-1:])
            if executes and "\\program files" not in low and (m := AUTOIT_SCRIPT.search(cmdline)):
                chain("autoit", f"Ran an AutoIt script it brought along: {m.group(0)[:120]}")
            if executes and (m := REMOTE_SCRIPT.search(cmdline)):
                chain("remote_script", f"Ran a script straight from the internet with {m.group(1)}: {cmdline[:120]}")
            if etype == "process" and ev.get("action") in ("inject", "access", "tamper"):
                _sysmon_event(ev, low, chain)
                continue
            if etype == "logging":
                what = (
                    "stopped" if ev.get("action") == "stopped" else "cleared" if ev.get("action") == "cleared" else ""
                )
                if what:
                    chain("logging", f"Event logging was {what} during the run ({ev.get('path', '')})")
                continue
            if etype in ("file", "registry") and _browsers_own(ev, low, created):
                continue
            before = len(created)
            if _windows_event(ev, etype, low, add, created, tools):
                persistence = True
                persist_paths.add(low)
                if downloaded:
                    chain("download_persist", f"Downloaded a file, then set up autostart ({path})")
                if hid_file:
                    chain("hidden_persist", f"Hid a file, then set up autostart ({path})")
            if etype == "file" and not ev.get("result") and _sensitive(low):
                took_secrets = True
            if len(created) > before:
                created_by.setdefault(ev.get("pid"), set()).add(low)
                if ev.get("pid") in online:
                    downloaded.add(low)
            if executes:
                # the program itself, or a file it was given (rundll32 x.dll,Entry; regsvr32 x.dll; wscript x.vbs)
                named = [p for p in WIN_PATH.findall(cmdline.lower()) if RUNNABLE.search(p) or _program(low) in LOADERS]
                ran = {low, *(named[:-1] if _fetches(low, cmdline) else named)}  # the last is where a download goes
                if ran & downloaded:
                    chain("download_exec", f"Downloaded {min(ran & downloaded)} and ran it")
                if ran & hidden:
                    chain("hidden_exec", f"Hid {min(ran & hidden)} and ran it")
            if etype == "network" and ev.get("action") == "connect" and _is_public(ip := ev.get("dst_ip", ""), fake):
                public_dests.add(dest := f"{ip}:{ev.get('dst_port', '?')}")
                add("network", f"Connected to {dest} ({ev.get('process_name', '?')})", attack.NETWORK)
                went_online(ev.get("pid"))
                if took_secrets:
                    chain("exfiltration", f"Read browser or credential data, then connected to {dest}")
            continue
        raw = ev.get("raw", "")
        if etype == "process" and ev.get("ppid") in packaging:
            packaging.add(ev.get("pid"))  # forks and execs under apt and dpkg
        if etype == "file" and ev.get("source") in ("fsdiff", "diskdiff"):
            continue  # the filesystem diff includes the guest OS's own changes, so it is shown but never scored
        if (
            etype == "file"
            and ev.get("result")
            and not (ev["result"] in ("EACCES", "EPERM") and any(p in path for p in SENSITIVE_READ))
            and not (ev.get("action") == "delete" and sample and path == sample)
        ):
            if (
                ev.get("action") == "write"
                and ev["result"] in ("EACCES", "EPERM", "EROFS")
                and ev.get("pid") not in packaging
                and any(p in path for p in PERSISTENCE)
            ):
                refused.add(path)
            # a failed call touched nothing; a denied try at a sensitive file still counts, and so does a try at
            # deleting itself (YEMU's work folder is root's, so an unprivileged sample can't)
            continue
        if etype == "file":
            writes = ev.get("action") in ("write", "delete", "rename", "link", "chmod", "mkdir") or bool(
                WRITE_FLAGS.search(raw)
            )
            if ev.get("action") in ("rename", "link", "mkdir") or CREATES.search(raw):
                made(path, ev.get("pid"))
            if ev.get("action") == "chmod" and path in downloaded and _executable(ev.get("mode") or _raw_mode(raw)):
                chain("download_exec", f"Downloaded {path} and made it executable")
            if ev.get("action") == "delete" and sample and path == sample:
                chain("self_delete", f"Deleted itself ({path})")
            if ev.get("action") == "delete" and any(c.startswith(path + ".") for c in created):
                replaced += 1
                if replaced >= 2:
                    chain("encrypt_replace", f"Replaced {path} and other files with renamed copies (encrypted?)")
            if path.endswith(HISTORY) and ev.get("action") in ("delete", "link"):
                chain("history_wipe", f"Wiped a history file ({path})")
                continue
            if any(p in path for p in PERSISTENCE) and writes:
                persistence = True
                add("persistence", f"Modified persistence location {path}", attack.for_path(path, attack.PERSISTENCE))
                if downloaded:
                    chain("download_persist", f"Downloaded a file, then set up autostart ({path})")
                if path.endswith("/.ssh/authorized_keys"):
                    chain("ssh_key", f"Added an SSH key that lets someone log in ({path})")
            elif any(p in path for p in SENSITIVE_READ):
                if ev.get("process_name") in AUTH_HELPERS:
                    continue
                add("suspicious", f"Accessed sensitive file {path}", attack.for_path(path, attack.SENSITIVE))
                took_secrets = True
            elif ev.get("action") == "delete" and path:
                # a relative name came with a directory fd strace can't resolve, so where it was is unknown
                if path[0] != "/" or path.startswith(PRIVATE) or path.endswith(DPKG_TEMP) or _made(path, created):
                    continue
                add("suspicious", f"Deleted {path}", attack.DELETE)
        elif etype == "process" and ev.get("action") == "execute" and not ev.get("result"):  # failed exec ran nothing
            if not path.startswith("/"):  # execve keeps ./x as given; the file events have it resolved
                path = next((c for c in created if c.endswith("/" + path)), path)
            name = os.path.basename(path)
            if sample is None and name != "env":  # YEMU starts the sample through env (for HOME)
                sample = path
            if path in downloaded:
                chain("download_exec", f"Downloaded {path} and ran it")
            if path in created and _hidden(path):
                chain("hidden_exec", f"Dropped and ran a hidden or in-memory file: {path}")
            # each tool counts once: an updater calling curl twice is no more suspicious than once
            cmdline = ev.get("cmdline", "")
            if name in ("curl", "wget") and (sent := _uploads(cmdline)) and sent in created and _hidden(sent):
                chain("upload_hidden", f"Collected data into a hidden file and uploaded it ({sent})")
            interactive = name in SHELLS and cmdline.strip() in STDIN_SHELLS and path != sample
            if interactive and ev.get("ppid") in online:
                chain("shell_network", f"Handed a network connection an interactive shell ({cmdline[:60]})")
            stdin_shell = stdin_shell or interactive
            if FROM_MEMORY.search(raw):
                if SYSTEM_PROGRAM.match(cmdline):
                    chain("masquerade", f"Ran a program from memory disguised as a system one ({cmdline[:60]})")
                else:
                    chain("hidden_exec", f"Ran a program straight from memory, with no file on disk ({cmdline[:60]})")
            if KERNEL_THREAD.match(cmdline or _argv0(raw)):
                chain("masquerade", f"Ran {path} disguised as a kernel thread ({cmdline[:40]})")
            if _installs_autostart(name, cmdline):
                persistence = True
                add("persistence", f"Set up autostart: {cmdline[:160]}", attack.AUTOSTART_TOOLS.get(name, []))
                if downloaded:
                    chain("download_persist", f"Downloaded a file, then set up autostart ({cmdline[:80]})")
            if name in PACKAGE_MANAGERS or ev.get("ppid") in packaging:
                # apt and dpkg run the distribution's hooks and maintainer scripts (systemctl, sh -c ...): their
                # tools are the package's, not the sample's. Their files, network and autostart still count
                packaging.add(ev.get("pid"))
            elif name in SUSPICIOUS_EXEC and name not in tools:
                tools.add(name)
                add("suspicious", f"Ran {name}: {cmdline[:160]}", attack.TOOLS.get(name, []))
            elif name in SHELLS and ev.get("ppid") not in ("unknown", None) and kind != "deb" and "shell" not in tools:
                tools.add("shell")
                add("suspicious", f"Spawned a shell: {ev.get('cmdline', '')[:160]}", attack.TOOLS["shell"])
        elif etype == "network" and ev.get("action") == "connect":
            ip = ev.get("dst_ip", "")
            if _is_public(ip, fake):
                dest = f"{ip}:{ev.get('dst_port', '?')}"
                public_dests.add(dest)
                add("network", f"Connected to {dest} ({ev.get('process_name', '?')})", attack.NETWORK)
                went_online(ev.get("pid"))
                if ev.get("process_name") in SHELLS:
                    chain("shell_network", f"A shell ({ev['process_name']}) connected to {dest}: a reverse shell")
                if took_secrets:
                    chain("exfiltration", f"Read sensitive files, then connected to {dest}")

    if stdin_shell and tools & {"curl", "wget", "base64"}:
        how = " and ".join(sorted(tools & {"curl", "wget", "base64"}))
        chain("pipe_to_shell", f"Fed code from {how} straight into a shell")
    if len(refused) >= REFUSED:
        chain("persist_tries", f"Tried {len(refused)} autostart places it has no rights to ({min(refused)}, ...)")
    if len(sites := _dead_drops(names)) > 1:
        chain("dead_drop", f"Looked on {' and '.join(sites)}, where stealers hide their server's address")
    if irc:
        chain("irc", f"Logged in to an IRC server, as bots do to get their orders ({', '.join(irc)[:160]})")
    if lookups := sorted(n for n in asked if _under(n, IP_LOOKUPS)):
        if len(lookups) > 1:
            chain("ip_lookup", f"Asked several services for its own public address ({', '.join(lookups)[:160]})")
        else:
            add("suspicious", f"Asked {lookups[0]} for its own public address", attack.CHAINS["ip_lookup"])
    domains = {".".join(n.split(".")[-2:]) for n in asked if "." in n and not _under(n, OS_NAMES)}
    if len(domains) >= SERVER_LIST:
        chain("server_list", f"Went through a list of {len(domains)} servers ({', '.join(sorted(domains)[:4])}, ...)")
    deleted = [r for r in reasons if r["kind"] == "suspicious" and r["text"].startswith("Deleted ")]
    if len(deleted) >= MASS_DELETE:
        chain("mass_delete", f"Deleted {len(deleted)} of the user's files and folders")
    return {
        "network_alerts": len(public_dests),
        "persistence_detected": persistence,
        "syscall_alerts": suspicious,
        "behaviour_chains": sum(k not in STRONG_CHAINS for k in chains),
        "strong_chains": sum(k in STRONG_CHAINS for k in chains),
        "installer_chains": sum(k in INSTALLER_CHAINS for k in chains),  # of behaviour_chains
        "quiet_exit": quiet_exit,
        "reasons": reasons,
    }


def add_evasion(findings):
    """A windowed program that names analysis tools or virtual machines (capa), and ended by itself within seconds
    without doing anything: it saw the sandbox. Command-line tools do end at once, and signed ones are left alone."""
    static = findings.get("static") or {}
    looks = [
        c["name"] for c in (findings.get("capa") or {}).get("capabilities", [])
        if str(c.get("namespace", "")).startswith(("anti-analysis/anti-vm", "anti-analysis/anti-debugging"))
        or c.get("name") == "reference analysis tools strings"
    ]  # fmt: skip
    if findings.get("quiet_exit") and looks and "(GUI)" in static.get("type", "") and not static.get("authenticode"):
        text = f"Looked for a sandbox and quit without doing anything ({looks[0]})"
        findings["behaviour_chains"] = findings.get("behaviour_chains", 0) + 1
        findings["reasons"].append({"kind": "chain", "text": text, "attack": list(attack.CHAINS["evasion"])})


def _add_chain(findings, key, text):
    kind = "strong_chains" if key in STRONG_CHAINS else "behaviour_chains"
    findings[kind] = findings.get(kind, 0) + 1
    if key in INSTALLER_CHAINS:
        findings["installer_chains"] = findings.get("installer_chains", 0) + 1
    findings["reasons"].append({"kind": "chain", "text": text, "attack": list(attack.CHAINS[key])})


def install_failed(events, sample):
    """The error code an .msi sample's installation ended with (0: it isn't one, it worked, or it wants a restart)."""
    if not str(sample or "").lower().endswith(".msi"):
        return 0
    first: dict = next((e for e in events if e.get("type") == "process" and e.get("action") == "execute"), {})
    codes = [
        e.get("code")
        for e in events
        if e.get("type") == "process" and e.get("action") == "exit" and e.get("pid") == first.get("pid")
    ]
    code = int(codes[0] or 0) if codes else 0
    return code if code not in (1641, 3010) else 0


def add_self_copy(findings, dropped, sha256, sample):
    """dropped: the programs the run left on the disk. A copy of the sample somewhere else, under another name, is
    how malware moves in. A program that installs itself goes to a folder with its own name."""
    own = re.split(r"[\\/]", sample)[-1].lower()
    for d in dropped:
        parts = re.split(r"[\\/]", d.get("path") or "")
        name = parts[-1].lower()
        if d.get("sha256") != sha256 or len(parts) < 2 or name == own or parts[-2].lower() == name.rsplit(".", 1)[0]:
            continue
        _add_chain(findings, "self_copy", f"Copied itself to {d['path']}")
        return


def add_shared_payload(findings, names):
    """names: the host names asked for during the run. A program with a direct link to somebody's shared file, that
    went to that site when it ran, is a downloader. The site's own programs are left alone."""
    urls = ((findings.get("static") or {}).get("indicators") or {}).get("urls") or []
    signer = str(findings.get("signer") or "").lower()
    for url in urls:
        m = SHARED_FILE.match(url)
        if m and (host := m.group(1).lower()) in names and host.split(".")[-2] not in signer:
            _add_chain(findings, "shared_payload", f"Went to {host} for a file somebody shared there ({url[:120]})")
            return


def add_disguise(findings, processes):
    """processes: (exe, command line) of the sample's live Linux processes. A program in a folder anyone can write to
    that calls itself /usr/sbin/sshd or [kworker/0:2] hides from whoever looks at the process list."""
    if any("T1036.004" in (r.get("attack") or ()) for r in findings["reasons"]):
        return  # it was started under such a name: already counted
    for exe, cmdline in processes:
        claimed = cmdline.split(" ", 1)[0]
        if exe.startswith((*WRITABLE, "/memfd:")) and (KERNEL_THREAD.match(cmdline) or SYSTEM_PROGRAM.match(claimed)):
            text = f"Ran {exe} disguised as a system program ({cmdline[:60]})"
            findings["strong_chains"] = findings.get("strong_chains", 0) + 1
            findings["reasons"].append({"kind": "chain", "text": text, "attack": list(attack.CHAINS["masquerade"])})
            return


def _program(low):
    return low.rsplit("\\", 1)[-1]


def _names(cmdline, program):
    return bool(re.search(rf"(?<![\w.-]){re.escape(program)}(?![\w.-])", cmdline))


def _sensitive(low):
    """Browser data, credentials and wallets; not Windows' own files that share a name (WalletService.dll)."""
    if low.startswith("c:\\windows\\") and "\\system32\\config\\" not in low:
        return False
    return _has(low, WIN_SENSITIVE)


def _browsers_own(ev, low, created):
    """What an installed browser does to its own profile, or Edge to itself: opening a page starts all of that."""
    exe = str(ev.get("exe_path") or "").lower()
    if EDGE in exe and exe not in created:
        return not _sensitive(low) or WIN_BROWSERS[0][1] in low
    return any(program in exe and profile in low for program, profile in WIN_BROWSERS)


def _sysmon_event(ev, low, chain):
    """What only Sysmon sees, from the sample's tree: another process's memory, threads and image."""
    me, target = ev.get("process_name") or "the sample", ev.get("path") or "another process"
    action = ev.get("action")
    if action == "access" and low.endswith("\\lsass.exe"):
        chain("lsass", f"Opened lsass.exe, which holds the logged-on users' credentials ({me})")
    elif action == "inject":
        chain("injection", f"Started a thread in another process: {me} into {target}")
    elif action == "tamper":
        chain("tamper", f"A process's image was replaced in memory ({ev.get('detail') or 'tampering'}): {target}")


def _windows_event(ev, etype, low, add, created, tools):
    """Scores one Procmon event; True when it set up persistence."""
    if ev.get("result") and not (etype == "file" and ev["result"] == "ACCESS DENIED" and _sensitive(low)):
        return False
    path = ev.get("path") or ""
    if etype == "registry" and ev.get("action") in ("set", "create"):
        if _has(low, WIN_PERSISTENCE_KEYS) and not _has(low, WIN_OS_BOOKKEEPING):
            add("persistence", f"Set autostart registry key {path}", attack.for_path(low, attack.PERSISTENCE))
            return True
        if _has(low, WIN_DEFENSE_KEYS):
            add("suspicious", f"Changed a security setting in the registry: {path}", attack.DEFENSE_REGISTRY)
    elif etype == "file":
        action = ev.get("action")
        if action == "write" and ev.get("created") or action == "rename":
            created.add(low)
        if action in ("write", "rename") and _has(low, WIN_PERSISTENCE_PATHS):
            add("persistence", f"Wrote to an autostart location: {path}", attack.for_path(low, attack.PERSISTENCE))
            return True
        if _sensitive(low):
            add("suspicious", f"Accessed browser or credential data: {path}", attack.for_path(low, attack.SENSITIVE))
        elif action == "delete" and low not in created and not _has(low, WIN_PRIVATE):
            add("suspicious", f"Deleted {path}", attack.DELETE)
    elif etype == "process" and ev.get("action") == "execute":
        name = _program(low)
        cmdline = ev.get("cmdline", "")
        if _installs_autostart(name, cmdline):
            add("persistence", f"Set up autostart: {cmdline[:160]}", attack.AUTOSTART_TOOLS.get(name, []))
            return True
        if name in LOLBINS and name not in tools:
            tools.add(name)
            add("suspicious", f"Ran {name}: {cmdline[:160]}", attack.TOOLS.get(name, []))
    return False


def _hidden(path):
    return os.path.basename(path).startswith(".") or path.startswith(VOLATILE)


def _uploads(cmdline):
    """The local file curl or wget sends (-d @f, --data-binary @f, -F x=@f, -T f, --post-file=f), normalised."""
    m = UPLOAD.search(cmdline)
    sent = m and (m.group(1) or m.group(2))
    return posixpath.normpath(sent) if sent else ""


def _fetches(low, cmdline):
    """A Windows download tool given a URL and a file to save it to."""
    name, words = low.rsplit("\\", 1)[-1], cmdline.lower()
    if "http://" not in words and "https://" not in words:
        return False
    if name == "bitsadmin.exe":
        return "/transfer" in words or "/addfile" in words
    if name == "certutil.exe":
        return "-urlcache" in words or "/urlcache" in words
    return name == "curl.exe" and (" -o" in words or "--output" in words)


def _made(path, created):
    """True when the sample made this file or one of the folders it sits in (tidying its own install)."""
    while path not in ("", "/"):
        if path in created:
            return True
        path = path.rsplit("/", 1)[0]
    return False


def _installs_autostart(name, cmdline):
    """Programs that set up autostart through a service rather than by writing the file themselves: the cron
    daemon, systemd and the Windows Task Scheduler and service manager write it, outside the traced tree."""
    words = cmdline.lower().split()
    if name == "crontab":
        return not ({"-l", "-r"} & set(words))  # installs a table (from a file or stdin), not lists or removes one
    if name == "systemctl":
        return "enable" in words
    if name in ("schtasks.exe", "schtasks"):
        return "/create" in words
    if name in ("sc.exe", "sc"):
        return "create" in words or "config" in words
    return name == "at"


def _raw_mode(raw):
    m = re.search(r",\s*(0[0-7]+)\)", raw)
    return m.group(1) if m else ""


def _argv0(raw):
    m = re.search(r'execve\("[^"]*", \["((?:[^"\\]|\\.)*)"', raw)
    return m.group(1) if m else ""


def _executable(mode):
    try:
        return int(mode, 8) & 0o111 != 0
    except ValueError:
        return False


def _has(low, needles):
    return any(n in low for n in needles)
