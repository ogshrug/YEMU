"""What the orchestrator and its stages share: guest commands, limits and small helpers."""

import hashlib
import re
import shlex
from typing import TYPE_CHECKING, Any

from yemu import paths
from yemu.core import (
    heuristics,
)

q = shlex.quote
FAKENET_SCRIPT = paths.PACKAGE_DIR / "guest" / "fakenet.py"
STRACE_LOG = re.compile(r"^strace\.(\d+)$")
MAX_SCAN_PIDS = 10
MAX_STRACE_MB = 1024
STRACE = "strace -ff -ttt -s 256"  # -ttt: epoch times, which don't wrap at midnight
# what the eBPF tracer needs from the guest (yemu/guest/trace.bt): prints "ok", or why it can't run there
EBPF_CHECK = (
    r"set -- $(bpftrace --version 2>/dev/null | sed -n 's/.*v\([0-9]*\)\.\([0-9]*\).*/\1 \2/p'); "
    'if [ -z "$1" ]; then echo "bpftrace is not installed"; '
    'elif [ "$1" -eq 0 ] && [ "$2" -lt 20 ]; then echo "bpftrace $1.$2 is older than 0.20"; '
    'elif [ "$(uname -m)" != x86_64 ]; then echo "the guest is not x86-64"; '
    'elif [ ! -r /sys/kernel/btf/vmlinux ]; then echo "the kernel has no BTF"; '
    'elif ! command -v setpriv >/dev/null; then echo "setpriv is not installed"; '
    "else echo ok; fi"
)
EBPF_ENV = "BPFTRACE_MAX_STRLEN=200 BPFTRACE_PERF_RB_PAGES=1024 BPFTRACE_MAX_MAP_KEYS=65536"
# every outgoing TCP connection and DNS query goes to yemu/guest/fakenet.py. The dummy default route lets
# connect() reach the nat hook on a guest whose isolated network has no route out; systemd-resolved is pointed
# at the fake DNS directly (its upstream is often IPv6), other resolvers are caught by the UDP 53 redirect.
FAKENET = (
    "{ ip link add yemu0 type dummy; ip link set yemu0 up && ip route replace default dev yemu0 && "
    "nft add table ip yemu && nft 'add chain ip yemu out { type nat hook output priority -100; }' && "
    "nft add rule ip yemu out ip daddr 127.0.0.0/8 return && "
    "nft add rule ip yemu out udp dport 53 redirect to :5353 && "
    "nft add rule ip yemu out {tcp_match} redirect to :8080; "
    "if command -v resolvectl >/dev/null; then for i in $(ls /sys/class/net); do "
    "resolvectl dns $i 127.0.0.1:5353; resolvectl domain $i '~.'; done; resolvectl flush-caches; fi; } "
    "2>&1 | tail -n 3; "
    "nft list table ip yemu >/dev/null 2>&1 && echo ok"
)
# left out of the filesystem diff: virtual filesystems and YEMU's own work folder


# samples (and a package's programs) run as the unprivileged analyst where the VM has one: root in the guest
# could tamper with strace, yara and the logs. With a desktop logged in they also join that session (GUI apps
# need a display, and some, like VS Code, refuse to run as root). Sets $as_user (strace's -u), $run_as (the
# eBPF tracer's) and $session, with full paths: a PATH search would show up as failed execs of the sample.
AS_ANALYST = (
    "as_user=; run_as=; session=; if id -u analyst >/dev/null 2>&1; then "
    "uid=$(id -u analyst); as_user='-u analyst'; session=\"$(command -v env) HOME=/home/analyst\"; "
    "run_as=\"$(command -v setpriv) --reuid=$uid --regid=$(id -g analyst) --init-groups\"; "
    "[ -S /tmp/.X11-unix/X0 ] && session=\"$(command -v env) DISPLAY=:0 XAUTHORITY=/home/analyst/.Xauthority "
    "HOME=/home/analyst XDG_RUNTIME_DIR=/run/user/$uid DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$uid/bus\"; fi; "
)
AS_ROOT = "as_user=; run_as=; session=; "
# provisioning gave the analyst passwordless sudo, which would hand a sample root: take it away for this run
# (the disk is reverted afterwards). Covers VMs built before provisioning stopped granting it.
DROP_SUDO = (
    "rm -f /etc/sudoers.d/90-cloud-init-users; "
    "for g in sudo wheel admin; do gpasswd -d analyst $g >/dev/null 2>&1; done; "
)


def sample_kind(path):
    """How the guest should run the sample: 'deb', 'elf', 'script' or 'unknown'."""
    with open(path, "rb") as f:
        head = f.read(64)
    if head.startswith(b"!<arch>\ndebian-binary"):
        return "deb"
    if head.startswith(b"\x7fELF"):
        return "elf"
    if head.startswith(b"#!"):
        return "script"
    return "unknown"


GUEST_HEADROOM_MB = 512  # room left in the guest for the run's logs, captures and whatever the sample writes


def check_guest_space(run, free_bytes):
    """Refuses a sample the guest has no room for, before copying it (None: the guest didn't say)."""
    need = run.size + (GUEST_HEADROOM_MB << 20)
    if free_bytes is not None and free_bytes < need:
        raise AnalysisAborted(
            f"The VM has {free_bytes / 1048576:,.0f} MB free; this {run.size / 1048576:,.0f} MB sample needs "
            f"{need / 1048576:,.0f} MB with room for the run. Use a VM with a bigger disk."
        )


def _hash_file(path):
    sha256, md5, size = hashlib.sha256(), hashlib.md5(), 0
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            sha256.update(chunk)
            md5.update(chunk)
            size += len(chunk)
    return sha256.hexdigest(), md5.hexdigest(), size


# what the desktop app can answer when a sample connects to an address it didn't look up
ASK_CHOICES = {"fake": "Fake answer", "real": "Real internet via proxy", "fail": "Let it fail"}
ASK_TIMEOUT = 60
CLOCK_SLACK = 5  # seconds of guest clock drift that aren't corrected


def fake_ips(fcfg):
    """Addresses the fake internet hands out: connecting to one means the sample tried to reach out."""
    return {fcfg["answer_ip"], heuristics.FAKE_IP} | {o["ip"] for o in fcfg["dns_overrides"] if o.get("ip")}


def _event_rank(e):
    """Lower is kept first: processes, network and sensitive files, then file changes, then reads, then failed
    calls."""
    if e["type"] != "file" or any(p in e.get("path", "") for p in heuristics.SENSITIVE_READ + heuristics.PERSISTENCE):
        return 0
    if e.get("result"):
        return 3
    return 2 if e.get("action") == "open" else 1


def _keep_events(events, limit):
    """At most limit events, dropping the least telling ones first; keeps time order."""
    if len(events) <= limit:
        return events
    rank = sorted(range(len(events)), key=lambda i: _event_rank(events[i]))
    return [events[i] for i in sorted(rank[:limit])]


class AnalysisAborted(RuntimeError):
    """The VM could not be prepared safely; the sample was not (fully) executed."""


class Stage:
    """A group of the orchestrator's steps. They run as methods of Orchestrator, which has the attributes."""

    if TYPE_CHECKING:

        def __getattr__(self, name: str) -> Any: ...
