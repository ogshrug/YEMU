"""
User settings loaded from paths.config_file() (config.toml). Every key is optional;
missing keys fall back to DEFAULTS. A file that can't be parsed, or a value with the wrong
type or an unknown choice, raises ConfigError. `yemu config --init` writes a commented template.
"""

import copy
import ipaddress
import json
import logging
import os
import tempfile
from typing import Any

try:
    import tomllib
except ImportError:  # Python < 3.11
    try:
        import tomli as tomllib  # type: ignore[no-redef]
    except ImportError:
        tomllib = None  # type: ignore[assignment]

from yemu import paths
from yemu.core.relay import proxy_problem
from yemu.core.vm_backend import BACKENDS

logger = logging.getLogger(__name__)


class ConfigError(ValueError):
    """config.toml can't be read, or a value has the wrong type or an unknown choice."""


DEFAULTS: dict[str, dict[str, Any]] = {
    "vm": {
        "backend": "auto",  # auto | libvirt | qemu | mock
        "default_vm": "ubuntu-clean",
        "default_snapshot": "clean-baseline",
        "agent_timeout": 300,  # seconds to wait for qemu-guest-agent
        # software new VMs get (browser, pdf, archive, office) and whether they are made to look used: an owner,
        # documents, recent files and browser history (yemu vm create; yemu vm furnish for an existing VM)
        "presets": ["browser", "pdf", "archive"],
        "furnish": True,
    },
    "qemu": {
        "bin_dir": "",  # folder with qemu-system-x86_64 / qemu-img; empty = PATH + usual dirs
        "accel": "auto",  # auto | whpx | kvm | hvf | tcg
        "extra_args": [],
        "disguise": True,  # report a real PC's firmware, board, disk and CPU instead of QEMU's names
        "memory_snapshots": True,  # KVM/TCG: snapshot the running guest, so runs start it in seconds, not a boot
    },
    "network": {
        "name": "malware-analysis",
        "allow_internet": False,  # run samples on a VM whose network can reach out (never QEMU's NAT)
        "fake_internet": True,  # answer the sample's DNS and TCP in the guest, and log what it asked for
    },
    "fakenet": {  # what the fake internet answers ([network].fake_internet turns it on)
        "answer_ip": "203.0.113.1",  # every name without an override resolves here (TEST-NET-3)
        "unknown_names": "fake",  # fake: resolve to answer_ip | nxdomain: only overridden names resolve
        "dns_ttl": 60,
        "dns_overrides": [],  # [{name = "*.evil.example", ip = "10.6.6.6"}]; ip = "" answers NXDOMAIN
        "tcp_ports": [],  # TCP ports sent to the fake servers; empty = every port
        "http_status": 200,
        "http_content_type": "text/html",
        "http_headers": [],  # extra response headers, "Name: value"
        "http_body": "",
        "http_rules": [],  # [{host = "*", path = "/gate*", status = 200, content_type = "", body = ""}], first match
        # decrypt: answer as the server the client asked for, with a certificate from a CA made for the run (which the
        # guest trusts), and log the request | close: drop TLS after the ClientHello | hold: keep it until read_timeout
        "tls": "decrypt",
        # Windows guests, a connection to an address no name resolved to: ask (in the desktop app) | answer | fail
        "unknown_ips": "ask",
        # offered when asked: send that one connection to the real internet through this proxy (socks5://host:port,
        # http://host:port) or "direct" (the host's own network, e.g. a VPN); "" = never
        "relay_proxy": "",
        "banners": [],  # [{port = 25, text = "220 mail.example ESMTP\r\n"}], sent as soon as a client connects
        "read_timeout": 10,  # seconds to wait for a client's first bytes
        "capture_bytes": 64,  # bytes of each request body / raw TCP payload kept in the log
        "max_log_mb": 5,
    },
    "internet": {  # the ways out an internet run can take; the run itself asks for one (yemu analyze --internet)
        "tor_proxy": "socks5://127.0.0.1:9050",  # a Tor you run: the Tor service; Tor Browser listens on 9150
        "proxy": "",  # socks5://host:port or http://host:port
        "vpn": "",  # the name of your VPN's network adapter: connections are tied to it
        # names that get no answer: the guest system's own updates and telemetry, which would use up the run's limits.
        # Connectivity checks and certificate lists aren't here, because samples depend on them
        "refuse_names": [
            "*.dsp.mp.microsoft.com",
            "*.dsx.mp.microsoft.com",
            "*.delivery.mp.microsoft.com",
            "*.update.microsoft.com",
            "definitionupdates.microsoft.com",  # Defender's definitions: over 200 MB
            "*.api.iris.microsoft.com",
            "edge.microsoft.com",
            "*.edge.microsoft.com",
            "storeedge.microsoft.com",
            "edge-consumer-static.azureedge.net",
            "config.edge.skype.com",
            "client.wns.windows.com",
            "*.events.data.microsoft.com",
            "settings-win.data.microsoft.com",
            "ecs.office.com",
            "officeclient.microsoft.com",
            "odc.officeapps.live.com",
            "*.ubuntu.com",
            "*.snapcraft.io",
            "*.fedoraproject.org",
            "*.opensuse.org",
            "*.archlinux.org",
        ],
    },
    "analysis": {
        "execution_wait": 60,  # longest the sample runs; logs are collected as soon as everything it started exits
        "timeout": 900,  # hard limit for a whole analysis; the VM is powered off after it
        "simulate_user": True,  # move and click the mouse while the sample runs (samples that wait for a user)
        # open an email's attachments, follow the links in it and its documents, open what they download, and click
        # through installer and security dialogs (Windows), as the person a sample is aimed at would
        "interactivity": True,
        "screenshot_interval": 5,  # seconds between screenshots of the guest's screen while it runs; 0: none
        "max_screenshots": 30,  # per analysis; one more is taken when the sample exits
        "parallel": 1,  # analyses of one VM at a time; past the first, each runs on a throwaway clone (QEMU)
        "max_sample_mb": 1024,  # refuse larger samples; 0: no limit (the VM's free space is still checked)
        "max_events": 20000,  # behaviour events stored per analysis (the rest are counted, not stored)
        "max_pcap_mb": 200,  # captures larger than this are not copied back to the host
        # the sample, guest logs and captures are parsed in a separate locked-down process (yemu/core/isolate.py)
        "isolate_parsers": True,
        "parser_timeout": 300,  # seconds per parser run
        "parser_memory_mb": 2048,
        "disk_diff": True,  # compare the guest's files before and after the run; scan the programs it dropped
        # capa: what the sample's code can do, mapped to MITRE ATT&CK (PE and ELF; runs while the VM does)
        "capa": True,
        "capa_timeout": 300,  # seconds; big programs take minutes to disassemble
        "capa_memory_mb": 4096,
        # Linux guests: how the sample's syscalls are followed. "ebpf" (bpftrace) is invisible to the sample, which
        # strace's ptrace is not (TracerPid); "auto" uses it when the guest has bpftrace 0.20 or newer
        "tracer": "auto",
        "run_as_root": False,  # run samples as root in the guest instead of the analyst account
        # Windows guests: Microsoft Defender's real-time protection, and whether it may scan (and quarantine) the
        # sample; both off by default so it can't remove the sample before it runs
        "windows_defender": False,
        "windows_defender_scan": False,
        # passwords tried, in order, on a password-protected zip or 7z sample (the usual ones for shared malware)
        "archive_passwords": ["infected", "malware", "virus"],
        # [[analysis.openers]]: ext, os (linux/windows), program, args ({file} = the sample): what opens a file type
        "openers": [],
        # the guest's time zone (an IANA name such as Europe/Berlin) and locale (de-DE) for each run; empty: as built
        "guest_timezone": "",
        "guest_locale": "",
        # Windows guests: restart Windows once after the sample's wait and watch reboot_wait seconds more, to see
        # what it left to start at logon (Run keys, startup folder, scheduled tasks, services)
        "reboot": False,
        "reboot_wait": 120,
    },
    "scoring": {
        # weights calibrated against tests/corpus (yemu calibrate run); bump SCORING_VERSION when defaults change
        "weights_version": 3,
        "yara_match": 80,  # times the surest rule's confidence squared (rated 90: 65)
        "yara_many_bonus": 10,
        "yara_many_threshold": 3,
        "suspicious_syscall_each": 5,
        "suspicious_syscall": 20,
        "network_c2": 15,  # connected to a public address (installers and updaters do too)
        "file_persistence": 20,
        "behaviour_chain": 45,  # each: downloaded and ran a file, dropped and ran a hidden file, deleted itself, ...
        "behaviour_chain_strong": 60,  # each: reverse shell, secrets read then sent, SSH key planted, mass deletion
        "threat_intel_network": 60,  # the sample contacted an IP, domain or URL on an abuse.ch list
        "threat_intel_sample": 70,  # the sample's own hash is on an abuse.ch list
        "threat_intel_signed": 15,  # ... but the sample is validly signed (a real tool a campaign shipped)
        "forged_signature": 35,  # a Windows file whose signature was made for another file
        "static_signal": 15,  # each (at most 2): signs in the file itself benign software rarely shows
        "malware_config": 70,  # a known family's configuration decoded from the sample, a dropped file or a dump
        "memory_injection": 35,  # the sample's processes hold code in memory no file backs (memory forensics)
        "memory_rootkit": 60,  # a process hidden from the kernel's list, or a hooked system call
        "sigma_match": 30,  # once: a Sigma rule rated high or critical matched the sample's events
        "suricata_alert": 15,  # once: a Suricata alert of severity 1, outside ET's INFO, POLICY and HUNTING rules
        # a validly signed sample: the most that going online, autostart and suspicious actions add together, since
        # installers and updaters do all of those
        "signed_ordinary_max": 25,
        "suspicious_threshold": 30,
        "malicious_threshold": 70,
    },
    "intel": {
        # known-bad indicators from abuse.ch, downloaded and matched locally (yemu/core/threat_intel.py)
        "enabled": True,
        "feeds": ["feodo", "threatfox", "urlhaus"],  # ThreatFox and URLhaus need auth_key
        "auth_key": "",  # free at https://auth.abuse.ch; YEMU_ABUSECH_KEY overrides it
        "auto_update": True,
        "update_interval_hours": 24,
        "max_download_mb": 200,
    },
    "enrichment": {
        # online lookups of the sample's SHA-256 (never the file), off by default: turned on, the hash leaves this
        # machine. yemu/core/enrichment.py
        "malwarebazaar": False,  # uses [intel].auth_key
        "virustotal": False,
        "virustotal_key": "",  # free at virustotal.com; YEMU_VIRUSTOTAL_KEY overrides it
        "virustotal_min_detections": 5,  # engines that must flag the sample for it to count as known malware
        "timeout": 20,  # seconds per lookup
    },
    "url": {
        # analyzing a URL fetches it from this computer (yemu/core/url_fetch.py), never from a private address
        "proxy": "",  # socks5://host:port or http://host:port to fetch through; empty or "direct": this computer
        "user_agent": "",  # empty: a current Chrome on Windows
        "max_redirects": 10,  # HTTP redirects plus pages that send the browser on
        "max_mb": 100,
        "timeout": 30,  # seconds per request
        "follow_downloads": True,  # a page's meta refresh, script redirect or download link is followed
    },
    "memory": {
        # memory forensics (yemu/core/memory_forensics.py): the guest's RAM at the end of the run, read with
        # Volatility 3 (installed separately: pip install volatility3)
        "enabled": True,  # runs when Volatility 3 is found
        "volatility": "",  # the vol program to run; empty: this Python's volatility3, then vol on PATH
        "timeout": 900,  # seconds for all of Volatility's checks
        "keep_dump": False,  # keep the dump (as big as the guest's RAM) in <data>/captures/<id>-memory
        # Linux guests: copy the sample's suspicious memory regions (executable and writable, or executable with no
        # file behind them) out at the end of the run, YARA-scan them, keep them in <data>/captures/<id>-dumps
        "process_dumps": True,
        # kept dumps, and any an interrupted run left: "auto" deletes those older than cleanup_days (at start-up and
        # before each analysis); "manual" leaves them until you delete them (Settings, or `yemu cleanup dumps`)
        "cleanup": "auto",
        "cleanup_days": 7,
        "symbols_index": "",  # banner -> ISF index for Linux kernels; empty: Abyss-W4tcher/volatility3-symbols
    },
    "suricata": {
        # network signatures over the run's PCAP (yemu/core/suricata.py); Suricata is installed separately
        "enabled": True,  # runs when Suricata and its rules are found
        "path": "",  # the suricata program; empty: the PATH, then C:\\Program Files\\Suricata
        "rules": "",  # the folder with suricata.rules; empty: <data>/suricata/rules (yemu update suricata)
        "timeout": 300,  # seconds per pass
        "memory_mb": 3072,
    },
    "sigma": {
        # SigmaHQ's community rules over the run's events (yemu/core/sigma.py); `yemu update sigma` fetches them
        "enabled": True,  # runs when the rules have been fetched; scored by [scoring].sigma_match
    },
    "rules": {
        # every source is synced into its own set and loaded; entries are
        # {source = "yara-forge", package = core | extended | full, ref} (curated weekly bundle) or
        # {source = "github-repo", repo_url, branch, ref}; ref pins a release tag / commit, empty = latest
        "sources": [{"source": "yara-forge", "package": "core", "ref": ""}],
        "max_download_mb": 100,
        "auto_update": True,  # re-sync in the background when the rules are older than the interval
        "update_interval_days": 7,
    },
    "updates": {
        "check_on_startup": True,  # the desktop app checks GitHub for a newer YEMU release
        "include_prereleases": False,
        "check_interval_hours": 24,
    },
    "ui": {
        "theme": "system",  # system | light | dark
        "accent": "terracotta",  # terracotta | deep-teal | violet | cyan
    },
}

TEMPLATE = r"""# YEMU configuration. Every key is optional; defaults are shown.

[vm]
backend = "auto"            # auto | libvirt | qemu | mock
default_vm = "ubuntu-clean"
default_snapshot = "clean-baseline"
agent_timeout = 300
presets = ["browser", "pdf", "archive"]  # software new VMs get: browser, pdf, archive, office
furnish = true              # new VMs get an owner, documents, recent files and browser history

[qemu]
bin_dir = ""                # e.g. 'C:\Program Files\qemu'; empty = PATH + usual install dirs
accel = "auto"              # auto | whpx | kvm | hvf | tcg
extra_args = []
disguise = true             # the guest sees a real PC's firmware, board, disk and CPU names, not QEMU's
memory_snapshots = true     # KVM/TCG: the snapshot keeps the running guest's RAM, so a run starts without a boot

[network]
name = "malware-analysis"
allow_internet = false      # true: run samples on a libvirt NAT network (QEMU NAT is always refused)
fake_internet = true        # answer DNS/TCP in the guest with a fake internet and log the requests

[fakenet]                   # what the fake internet answers ; the app's Fake internet page edits it
answer_ip = "203.0.113.1"   # names without an override resolve here
unknown_names = "fake"      # fake | nxdomain (only overridden names resolve)
dns_ttl = 60
tcp_ports = []              # ports sent to the fake servers; empty = every TCP port
http_status = 200
http_content_type = "text/html"
http_headers = []           # e.g. ["Server: nginx"]
http_body = ""
tls = "decrypt"             # decrypt (HTTPS, with a CA the guest trusts for the run) | close | hold
unknown_ips = "ask"         # Windows: a hard-coded address: ask (desktop app) | answer | fail
relay_proxy = ""            # when asked, offer the real internet through socks5://host:port, http://... or direct
read_timeout = 10
capture_bytes = 64          # bytes of each request body / raw payload kept in the log
max_log_mb = 5
# [[fakenet.dns_overrides]]
# name = "*.evil.example"   # wildcards allowed
# ip = "10.6.6.6"           # "" = NXDOMAIN
# [[fakenet.http_rules]]
# host = "*"
# path = "/gate*"
# status = 200
# content_type = "text/plain"
# body = "OK"
# [[fakenet.banners]]
# port = 25
# text = "220 mail.example ESMTP\r\n"

[internet]                  # ways out for a run started with --internet; the sample then reaches the real internet
tor_proxy = "socks5://127.0.0.1:9050"   # your own Tor (Tor Browser listens on 9150)
proxy = ""                  # socks5://host:port or http://host:port
vpn = ""                    # your VPN's network adapter, by name (Windows: Network Connections; Linux: ip link)
# refuse_names = ["*.delivery.mp.microsoft.com"]   # names that get no answer; default: the guest system's own updates
#                           # and telemetry (Windows Update, Edge, apt, snap). [] looks up everything

[analysis]
execution_wait = 60         # most seconds the sample runs; collection starts early once it exits
timeout = 900               # seconds; the VM is powered off when it expires
simulate_user = true        # move and click the mouse while the sample runs; some samples wait for a user
interactivity = true        # open attachments, follow links, open downloads, click through dialogs (Windows)
screenshot_interval = 5     # seconds between screenshots of the guest while the sample runs; 0 = none
max_screenshots = 30        # per analysis, plus one when the sample exits
parallel = 1                # analyses of one VM at a time; past the first, each runs on a throwaway
                            # clone of its snapshot (QEMU backend; each clone needs the VM's RAM)
max_sample_mb = 1024        # refuse larger samples; 0 = no limit (YEMU still checks the VM has room)
max_events = 20000
max_pcap_mb = 200
isolate_parsers = true      # parse the sample, guest logs and captures in a locked-down process
parser_timeout = 300
parser_memory_mb = 2048
disk_diff = true            # compare the guest's files before and after; copy out and scan dropped programs
capa = true                 # capabilities of the sample's code, mapped to MITRE ATT&CK (PE and ELF files)
capa_timeout = 300          # seconds; capa disassembles the sample, which takes minutes for big programs
capa_memory_mb = 4096
tracer = "auto"             # auto, ebpf or strace: eBPF (bpftrace) is invisible to the sample, ptrace is not
run_as_root = false         # true: run samples as root in the guest (they can then tamper with the monitoring)
windows_defender = false    # Windows guests: Defender's real-time protection on during the run
windows_defender_scan = false  # Windows guests: Defender may scan (and quarantine) the sample
archive_passwords = ["infected", "malware", "virus"]  # tried on a password-protected zip or 7z sample
guest_timezone = ""         # per run, e.g. "Europe/Berlin"; empty: the VM's own
guest_locale = ""           # per run, e.g. "de-DE" (Windows: culture and keyboard; Linux: LANG)
reboot = false              # Windows guests: restart once after the sample's wait, to see what starts at logon
reboot_wait = 120           # seconds watched after that restart's logon
# What opens a file type in the guest, in place of running it (Linux) or its usual program (Windows). {file} is
# the sample's path, quoted for you. One block per type and guest; also on the Settings page.
# [[analysis.openers]]
# ext = ".pdf"
# os = "linux"
# program = "evince"
# args = "{file}"

[scoring]
weights_version = 3         # YEMU upgrades weights still at an older version's defaults, then sets this
yara_match = 80             # times the surest rule's confidence squared: rated 90 gives 65, rated 30 gives 7
yara_many_bonus = 10
yara_many_threshold = 3
suspicious_syscall_each = 5
suspicious_syscall = 20
network_c2 = 15            # connected to a public address (installers and updaters do too)
file_persistence = 20
behaviour_chain = 45        # each combination benign software rarely shows (see README, Scoring)
behaviour_chain_strong = 60 # each decisive one: reverse shell, secrets read then sent, SSH key planted, mass deletion
threat_intel_network = 60   # contacted an IP, domain or URL on an abuse.ch list
threat_intel_sample = 70    # the sample's own hash is on an abuse.ch list
threat_intel_signed = 15    # listed, but validly signed (Windows): a real tool a campaign shipped
forged_signature = 35       # a Windows file whose signature was made for another file
static_signal = 15          # each (at most 2): injection imports, ELF without section headers, UPX-packed ELF, ...
malware_config = 70         # a known malware family's configuration (C2s, keys) decoded and checked
memory_injection = 35       # memory forensics: the sample's processes hold code no file backs (injected, unpacked)
memory_rootkit = 60         # memory forensics: a process hidden from the kernel's list, or a hooked system call
sigma_match = 30            # once: a Sigma rule rated high or critical matched the sample's events
suricata_alert = 15         # once: a Suricata alert of severity 1, outside ET's INFO, POLICY and HUNTING rules
signed_ordinary_max = 25    # validly signed (Windows): the most that network, autostart and actions add together
suspicious_threshold = 30
malicious_threshold = 70

# Known-bad IPs, domains, URLs and hashes from abuse.ch, downloaded and matched on this machine (nothing from an
# analysis is sent anywhere). Feodo Tracker needs no key; ThreatFox and URLhaus need a free Auth-Key from
# https://auth.abuse.ch (or set YEMU_ABUSECH_KEY).
[intel]
enabled = true
feeds = ["feodo", "threatfox", "urlhaus"]
auth_key = ""
auto_update = true
update_interval_hours = 24
max_download_mb = 200

[enrichment]
# online hash lookups, off by default: only the sample's SHA-256 is sent, never the file
malwarebazaar = false       # uses [intel].auth_key
virustotal = false
virustotal_key = ""         # or YEMU_VIRUSTOTAL_KEY
virustotal_min_detections = 5
timeout = 20

[url]
# analyzing a URL fetches it from this computer, never from a private address
proxy = ""                  # socks5://host:port or http://host:port; empty or "direct": this computer
user_agent = ""             # empty: a current Chrome on Windows
max_redirects = 10
max_mb = 100
timeout = 30
follow_downloads = true     # follow a page's meta refresh, script redirect or download link

[memory]
# memory forensics: the guest's RAM at the end of the run, read with Volatility 3 (pip install volatility3)
enabled = true              # runs when Volatility 3 is found
volatility = ""             # the vol program; empty: this Python's volatility3 module, then vol on PATH
timeout = 900               # seconds for all of Volatility's checks
keep_dump = false           # keep the dump (as big as the guest's RAM) in <data>/captures/<id>-memory
process_dumps = true        # Linux: copy the sample's suspicious memory regions out and YARA-scan them
cleanup = "auto"            # "auto": delete kept or left-over dumps older than cleanup_days; "manual": keep them
cleanup_days = 7
symbols_index = ""          # Linux kernel symbols index (banners_plain.json); empty: Abyss-W4tcher/volatility3-symbols

[suricata]
# network signatures (ET Open) over the run's PCAP; install Suricata, then `yemu update suricata` for the rules
enabled = true              # runs when Suricata and its rules are found
path = ""                   # the suricata program; empty: the PATH, then C:\Program Files\Suricata
rules = ""                  # folder with suricata.rules; empty: YEMU's own, filled by `yemu update suricata`
timeout = 300               # seconds per pass
memory_mb = 3072

[sigma]
# SigmaHQ's community rules over the run's events; `yemu update sigma` fetches and converts them
enabled = true              # scored by [scoring].sigma_match

[rules]
max_download_mb = 100       # per source
auto_update = true          # re-sync in the background when older than the interval
update_interval_days = 7

# One [[rules.sources]] table per rule set. Every source is synced into its own folder and loaded.
[[rules.sources]]
source = "yara-forge"       # yara-forge (curated weekly bundle) | github-repo
package = "core"            # core | extended | full
ref = ""                    # pin a release tag; empty = latest

# [[rules.sources]]
# source = "github-repo"
# repo_url = "https://github.com/Yara-Rules/rules"
# branch = "master"
# ref = ""                  # pin a commit / tag; empty = latest

[updates]
check_on_startup = true     # desktop app checks GitHub for a newer YEMU release
include_prereleases = false
check_interval_hours = 24

[ui]
theme = "system"            # system | light | dark
accent = "terracotta"       # terracotta | deep-teal | violet | cyan
"""


# [rules] keys of the single rule source that older versions wrote, and the defaults they had then
LEGACY_RULE_KEYS = {
    "source": "yara-forge",
    "package": "core",
    "repo_url": "https://github.com/Yara-Rules/rules",
    "branch": "master",
    "ref": "",
}


def _convert_legacy_rules(data):
    """Turn the old single-source [rules] keys into a one-entry [[rules.sources]] list."""
    rules = data.get("rules")
    if not isinstance(rules, dict) or "sources" in rules or not any(k in rules for k in LEGACY_RULE_KEYS):
        return
    old = {**LEGACY_RULE_KEYS, **{k: rules.pop(k) for k in list(rules) if k in LEGACY_RULE_KEYS}}
    if old["source"] == "github-repo":
        entry = {"source": "github-repo", "repo_url": old["repo_url"], "branch": old["branch"], "ref": old["ref"]}
    else:
        entry = {"source": old["source"], "package": old["package"], "ref": old["ref"]}
    rules["sources"] = [entry]
    logger.info(f"Converted the single [rules] source to [[rules.sources]]: {entry}")


CHOICES = {
    ("vm", "backend"): BACKENDS,
    ("qemu", "accel"): ("auto", "whpx", "kvm", "hvf", "tcg"),
    ("ui", "theme"): ("system", "light", "dark"),
    ("ui", "accent"): ("terracotta", "deep-teal", "violet", "cyan"),
    ("fakenet", "unknown_names"): ("fake", "nxdomain"),
    ("fakenet", "tls"): ("decrypt", "close", "hold"),
    ("fakenet", "unknown_ips"): ("ask", "answer", "fail"),
    ("analysis", "tracer"): ("auto", "ebpf", "strace"),
    ("memory", "cleanup"): ("auto", "manual"),
}
FAKENET_RANGES = {
    "dns_ttl": (0, 86400),
    "http_status": (100, 599),
    "read_timeout": (1, 300),
    "capture_bytes": (0, 4096),
    "max_log_mb": (1, 100),
}
TYPE_NAMES = {bool: "true or false", int: "a whole number", str: "a string", list: "a list"}


def _same_type(value, default):
    if isinstance(default, bool) or isinstance(value, bool):
        return isinstance(value, bool) and isinstance(default, bool)  # TOML true is not 1, and 1 is not true
    return isinstance(value, type(default))


def _validate(cfg, path):
    from yemu.core.yara_sync import SOURCES

    for section, defaults in DEFAULTS.items():
        if not isinstance(cfg[section], dict):
            raise ConfigError(f"{path}: [{section}] must be a table, got {cfg[section]!r}")
        for key, default in defaults.items():
            value = cfg[section][key]
            if not _same_type(value, default):
                raise ConfigError(f"{path}: [{section}].{key} must be {TYPE_NAMES[type(default)]}, got {value!r}")
    for (section, key), choices in CHOICES.items():
        if cfg[section][key] not in choices:
            raise ConfigError(f"{path}: [{section}].{key} = {cfg[section][key]!r} is not one of {', '.join(choices)}")
    if not 0 <= cfg["analysis"]["screenshot_interval"] <= 3600 or not 0 <= cfg["analysis"]["max_screenshots"] <= 500:
        raise ConfigError(f"{path}: [analysis].screenshot_interval must be 0 to 3600, max_screenshots 0 to 500")
    if not 1 <= cfg["memory"]["cleanup_days"] <= 365:
        raise ConfigError(f"{path}: [memory].cleanup_days must be 1 to 365, got {cfg['memory']['cleanup_days']}")
    if not 1 <= cfg["analysis"]["parallel"] <= 16:
        raise ConfigError(f"{path}: [analysis].parallel must be 1 to 16, got {cfg['analysis']['parallel']}")
    if not 30 <= cfg["analysis"]["reboot_wait"] <= 1800:
        raise ConfigError(f"{path}: [analysis].reboot_wait must be 30 to 1800 seconds")
    if not all(isinstance(p, str) and p for p in cfg["analysis"]["archive_passwords"]):
        raise ConfigError(f"{path}: [analysis].archive_passwords must be a list of non-empty strings")
    from yemu.core import openers

    if problem := openers.problem(cfg["analysis"]["openers"]):
        raise ConfigError(f"{path}: [[analysis.openers]] {problem}")
    from yemu.core import lived_in

    try:
        lived_in.presets(cfg["vm"]["presets"])
        lived_in.check_timezone(cfg["analysis"]["guest_timezone"])
        lived_in.check_locale(cfg["analysis"]["guest_locale"])
    except (ValueError, AttributeError, TypeError) as e:
        raise ConfigError(f"{path}: {e}") from e
    if not 1 <= cfg["enrichment"]["virustotal_min_detections"] <= 100:
        raise ConfigError(f"{path}: [enrichment].virustotal_min_detections must be 1 to 100")
    if not 1 <= cfg["enrichment"]["timeout"] <= 120:
        raise ConfigError(f"{path}: [enrichment].timeout must be 1 to 120 seconds")
    if problem := internet_problem(cfg["internet"]):
        raise ConfigError(f"{path}: {problem}")
    u = cfg["url"]
    if not 0 <= u["max_redirects"] <= 30 or not 1 <= u["max_mb"] <= 2048 or not 1 <= u["timeout"] <= 300:
        raise ConfigError(f"{path}: [url].max_redirects must be 0 to 30, max_mb 1 to 2048, timeout 1 to 300")
    m = cfg["memory"]
    if not 60 <= m["timeout"] <= 7200:
        raise ConfigError(f"{path}: [memory].timeout must be 60 to 7200 seconds, got {m['timeout']}")
    if m["symbols_index"] and not m["symbols_index"].startswith("https://"):
        raise ConfigError(f"{path}: [memory].symbols_index must be an https:// URL")
    if problem := proxy_problem(u["proxy"]):
        raise ConfigError(f"{path}: [url].proxy: {problem}")
    problem = fakenet_problem(cfg["fakenet"])
    if problem:
        raise ConfigError(f"{path}: [fakenet] {problem}")
    from yemu.core.threat_intel import FEEDS

    unknown = [f for f in cfg["intel"]["feeds"] if f not in FEEDS]
    if unknown:
        raise ConfigError(f"{path}: [intel].feeds has unknown feeds {unknown}; known: {', '.join(FEEDS)}")
    for n, entry in enumerate(cfg["rules"]["sources"], 1):
        if not isinstance(entry, dict) or entry.get("source") not in SOURCES:
            raise ConfigError(
                f"{path}: [[rules.sources]] entry {n} must be a table with source = {' or '.join(SOURCES)}"
            )


def _guest_ip(value, allow_empty=False):
    """A usable answer address: IPv4, not loopback/unspecified (127/8 bypasses the redirect)."""
    if allow_empty and value == "":
        return True
    try:
        ip = ipaddress.IPv4Address(value)
    except (ipaddress.AddressValueError, ValueError, TypeError):
        return False
    return not (ip.is_loopback or ip.is_unspecified or ip.is_multicast)


def internet_problem(i):
    """What is wrong with an [internet] table, or ""."""
    for key in ("tor_proxy", "proxy"):
        if problem := "needs a proxy, not direct" if i[key] == "direct" else proxy_problem(i[key]):
            return f"[internet].{key}: {problem}"
    if not isinstance(i["vpn"], str):
        return "[internet].vpn must be the name of a network adapter"
    if not isinstance(i["refuse_names"], list) or not all(isinstance(n, str) and n for n in i["refuse_names"]):
        return "[internet].refuse_names must be a list of names"
    return ""


def fakenet_problem(f):
    """What is wrong with a [fakenet] table, or "" when it is usable (also used by the settings page)."""
    if not _guest_ip(f["answer_ip"]):
        return f"answer_ip {f['answer_ip']!r} must be an IPv4 address outside 127.0.0.0/8"
    if problem := proxy_problem(f["relay_proxy"]):
        return f"relay_proxy: {problem}"
    for key, (lo, hi) in FAKENET_RANGES.items():
        if not lo <= f[key] <= hi:
            return f"{key} must be between {lo} and {hi}"
    for n, o in enumerate(f["dns_overrides"], 1):
        if not isinstance(o, dict) or not isinstance(o.get("name"), str) or not o["name"].strip():
            return f"DNS override {n} needs a name"
        if not _guest_ip(o.get("ip", ""), allow_empty=True):
            return f"DNS override {o['name']!r}: {o.get('ip')!r} is not a usable IPv4 address"
    if not all(isinstance(p, int) and not isinstance(p, bool) and 1 <= p <= 65535 for p in f["tcp_ports"]):
        return "tcp_ports must be port numbers (1-65535)"
    for h in f["http_headers"]:
        if not isinstance(h, str) or ":" not in h or "\r" in h or "\n" in h:
            return f"HTTP header {h!r} must be one 'Name: value' line"
    for n, r in enumerate(f["http_rules"], 1):
        if not isinstance(r, dict):
            return f"HTTP rule {n} must be a table"
        status = r.get("status", 200)
        if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
            return f"HTTP rule {n}: status must be 100-599"
        if not all(isinstance(r.get(k, ""), str) for k in ("host", "path", "content_type", "body")):
            return f"HTTP rule {n}: host, path, content_type and body must be strings"
    ports = set()
    for n, b in enumerate(f["banners"], 1):
        port = b.get("port") if isinstance(b, dict) else None
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            return f"banner {n} needs a port (1-65535)"
        if not isinstance(b.get("text", ""), str) or port in ports:
            return f"banner for port {port} must be text, once per port"
        ports.add(port)
    return ""


def _merge(base, override):
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _merge(base[key], value)
        elif key in base:
            base[key] = value
        else:
            logger.warning(f"Unknown config key ignored: {key}")
    return base


# what the installer's privacy page may change (packaging/windows/yemu.iss writes install-defaults.toml)
INSTALL_CHOICES = {("updates", "check_on_startup"), ("rules", "auto_update"), ("intel", "auto_update")}


def _install_defaults(cfg):
    """Applies the installer's choices to cfg. A broken file is skipped, never fatal: the user didn't write it."""
    path = paths.install_defaults_file()
    if path is None or not path.exists() or tomllib is None:
        return
    try:
        with open(path, "rb") as f:
            data = tomllib.load(f)
    except (OSError, ValueError) as e:
        logger.warning(f"Ignoring {path}: {e}")
        return
    for section, key in INSTALL_CHOICES:
        value = data.get(section, {}).get(key) if isinstance(data.get(section), dict) else None
        if isinstance(value, bool):
            cfg[section][key] = value


def load(path=None):
    cfg = copy.deepcopy(DEFAULTS)
    _install_defaults(cfg)
    path = path or paths.config_file()
    if not path.exists():
        return cfg
    if tomllib is None:
        logger.warning("tomllib/tomli not available; using default config")
        return cfg
    try:
        with open(path, "rb") as f:
            data = tomllib.load(f)
    except (OSError, ValueError) as e:  # TOMLDecodeError is a ValueError
        raise ConfigError(f"Cannot read {path}: {e}") from e
    _convert_legacy_rules(data)
    _upgrade_scoring(data)
    _validate(_merge(cfg, data), path)
    return cfg


SCORING_VERSION = 3
# each version's defaults that a later one changed: a weight still at its old default follows the new one
OLD_SCORING = {
    1: {"yara_match": 40, "network_c2": 30, "file_persistence": 10, "behaviour_chain": 30, "threat_intel_network": 40},
    2: {},  # 3 added sigma_match and suricata_alert; no default changed
}


def _upgrade_scoring(data):
    """Moves weights left at an older default to the current one, once; values the user changed are kept."""
    scoring = data.get("scoring")
    if not isinstance(scoring, dict):
        return
    version = scoring.get("weights_version", 1)
    if not isinstance(version, int) or version >= SCORING_VERSION:
        return
    for old in range(version, SCORING_VERSION):
        for key, value in OLD_SCORING.get(old, {}).items():
            if scoring.get(key) == value:
                scoring[key] = DEFAULTS["scoring"][key]
    scoring["weights_version"] = SCORING_VERSION


def write_template(path=None, overwrite=False):
    path = path or paths.config_file()
    if path.exists() and not overwrite:
        return path, False
    text = TEMPLATE
    chosen = copy.deepcopy(DEFAULTS)
    _install_defaults(chosen)  # keep what the installer's privacy page turned off
    for (section, key), line in TEMPLATE_CHOICE_LINES.items():
        if not chosen[section][key]:
            text = text.replace(line, line.replace("= true", "= false"), 1)
    _write(path, text)
    return path, True


def _write(path, text):
    """Replaces the file whole, so a crash can't leave half of it, and readable by this user only: it can hold API
    keys and proxy passwords."""
    path = path.resolve()  # a link (dotfiles kept elsewhere) stays one
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}-")  # mkstemp's files are mode 0600
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


# the template's line for each INSTALL_CHOICES key (each unique in TEMPLATE)
TEMPLATE_CHOICE_LINES = {
    ("updates", "check_on_startup"): "check_on_startup = true ",
    ("rules", "auto_update"): "auto_update = true          # re-sync",
    ("intel", "auto_update"): "auto_update = true\nupdate_interval_hours = 24",
}


def _toml_value(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(_toml_value(v) for v in value) + "]"
    return json.dumps(str(value))  # JSON string escaping is valid TOML basic-string escaping


def _is_table_list(value):
    return isinstance(value, list) and bool(value) and all(isinstance(v, dict) for v in value)


def dumps(cfg):
    """Serialise a config dict (tables of scalars/lists, and lists of tables) to TOML."""
    lines = ["# YEMU configuration (written by YEMU; `yemu config --init --force` restores the commented template)"]
    for section, values in cfg.items():
        lines.append("")
        lines.append(f"[{section}]")
        for key, value in values.items():
            if not _is_table_list(value):
                lines.append(f"{key} = {_toml_value(value)}")
        # arrays of tables ([[section.key]]) must come after the section's plain keys
        for key, value in values.items():
            if _is_table_list(value):
                for entry in value:
                    lines.append("")
                    lines.append(f"[[{section}.{key}]]")
                    lines.extend(f"{k} = {_toml_value(v)}" for k, v in entry.items())
    return "\n".join(lines) + "\n"


def save(cfg, path=None):
    path = path or paths.config_file()
    _write(path, dumps(cfg))
    return path


def redacted(cfg):
    """A copy of cfg that is safe to print: no Auth-Key or API key, no proxy password."""
    from yemu.core.relay import redact_proxy

    out = copy.deepcopy(cfg)
    if out.get("intel", {}).get("auth_key"):
        out["intel"]["auth_key"] = "***"
    if out.get("url", {}).get("proxy"):
        out["url"]["proxy"] = redact_proxy(out["url"]["proxy"])
    if out.get("enrichment", {}).get("virustotal_key"):
        out["enrichment"]["virustotal_key"] = "***"
    for key in ("tor_proxy", "proxy"):
        if out.get("internet", {}).get(key):
            out["internet"][key] = redact_proxy(out["internet"][key])
    if out.get("fakenet", {}).get("relay_proxy"):
        out["fakenet"]["relay_proxy"] = redact_proxy(out["fakenet"]["relay_proxy"])
    return out
