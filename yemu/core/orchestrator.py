import asyncio
import filecmp
import hashlib
import json
import logging
import os
import re
import secrets
import shlex
import tempfile
import time
from collections import Counter
from datetime import datetime
from typing import Any

from yemu import config as yemu_config
from yemu import paths
from yemu.core import (
    capa_scan,
    configs,
    disk_diff,
    ebpf_trace,
    enrichment,
    events,
    heuristics,
    interactive,
    interactivity,
    isolate,
    live,
    lived_in,
    memory_forensics,
    online,
    openers,
    process_dumps,
    reboot,
    screenshots,
    sigma,
    similarity,
    static_info,
    suricata,
    tls_ca,
    tlsh_hash,
    user_sim,
)
from yemu.core.qemu_backend import RELAY_GUEST_PORT, join_capture
from yemu.core.relay import Relay, relayable
from yemu.core.vm_backend import GuestCommandError, MemoryDumpError, create_backend, lock_vm
from yemu.core.windows_guest import WindowsGuest, setup_paths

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


def _parse_strace_logs(logs):
    from yemu.core.behaviour_monitor import BehaviourMonitor

    # one monitor for all logs: it carries parent/child process info from one log to the next
    monitor = BehaviourMonitor()
    events = []
    for content, pid in logs:
        events.extend(monitor.parse_strace(content.splitlines(), pid=pid))
    events.sort(key=lambda e: e.get("timestamp", 0))
    return events


def _read_strace_archive(path):
    """(content, pid) for each strace.<pid> log in a guest-made tar.gz (a path or an open binary file). Member
    names come from the guest, so only regular files named strace.<pid> are read, and the total is capped."""
    import tarfile

    logs, total = [], 0
    opened = tarfile.open(path, "r:gz") if isinstance(path, str) else tarfile.open(fileobj=path, mode="r:gz")
    with opened as tar:
        for member in tar:
            m = STRACE_LOG.match(member.name)
            if not m or not member.isfile():
                continue
            total += member.size
            if total > MAX_STRACE_MB * 1024 * 1024:
                break
            f = tar.extractfile(member)
            if f:
                logs.append((f.read().decode("utf-8", "replace"), m.group(1)))
    return sorted(logs, key=lambda log: int(log[1]))


def _read_trace_archive(path):
    """The lines of trace.json in the guest-made tar.gz of the eBPF tracer (a path or an open binary file); only
    that member is read, up to MAX_STRACE_MB."""
    import tarfile

    opened = tarfile.open(path, "r:gz") if isinstance(path, str) else tarfile.open(fileobj=path, mode="r:gz")
    with opened as tar:
        for member in tar:
            if member.name != "trace.json" or not member.isfile():
                continue
            f = tar.extractfile(member)
            if f:
                data = f.read(MAX_STRACE_MB << 20)
                return data.decode("utf-8", "surrogateescape").splitlines()
    return []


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


class _Run:
    def __init__(self, sample_path, guest_os, snapshot, run_gui, run_pcap):
        self.sample_path = sample_path
        self.guest_os = guest_os  # the VM the run uses: guest_os itself, or a clone of it (parallel runs)
        self.base_vm = guest_os
        self.execution_wait = 60  # set from the config, or per sample, by run_analysis
        self.snapshot = snapshot
        self.run_gui = run_gui
        self.run_pcap = run_pcap
        self.analysis_id = None
        self.session = None  # an interactive session's clock (Add time, Stop and report)
        self.interaction = self.interaction_blob = self.interaction_folder = None  # automated interactivity
        self.kind = sample_kind(sample_path) if os.path.isfile(sample_path) else "unknown"
        self.sha256 = self.md5 = ""
        self.size = 0
        self.origin: dict | None = None  # the archive the sample came out of
        self.source_url: dict | None = None  # the URL fetch it came from (url_fetch.summary)
        self.screens: list[dict] = []  # screenshots taken while it ran: {file, t}
        self.started_at = 0.0  # loop time the sample started, for the screenshots' timestamps
        self.size = 0
        self.static_matches = []
        self.static_info: dict = {}  # static_info.analyse of the sample
        self.capa_task: asyncio.Task | None = None  # capa runs alongside the VM; awaited when scoring
        self.lookup_task: asyncio.Task | None = None  # [enrichment]'s online hash lookups, likewise
        self.memory_matches = []
        self.scan_pids = []  # the sample's processes still alive at the end (the memory scan's)
        self.dumps = {}  # process_dumps.collect's result
        self.dropped_matches = []  # YARA matches in files the run dropped (disk diff)
        self.dropped = []  # [{path, sha256, size, yara}] programs and scripts the run created or changed
        self.manifest = False  # the guest's files were recorded before the run
        self.events = []
        self.fakenet_rows = []  # what the fake internet answered: DNS names, HTTP requests, TLS names, connections
        self.dropped_events = 0
        self.keep_vm = False
        # per-run guest paths; random so a sample can't predict or pre-plant them
        self.workdir = f"/tmp/yemu-{secrets.token_hex(4)}"
        base = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(sample_path))[:64].lstrip(".") or "sample"
        self.guest_sample = f"{self.workdir}/{base}"
        self.guest_strace = f"{self.workdir}/strace"
        self.guest_trace = f"{self.workdir}/trace.json"
        self.tracer = "strace"  # or "ebpf"
        # the eBPF tracer follows the process that calls kill(token, 0): above any PID, so the signal goes nowhere
        self.trace_token = (1 << 30) + secrets.randbelow(1 << 30)
        self.guest_pcap = f"{self.workdir}/capture.pcap"
        self.guest_rules = f"{self.workdir}/rules.yarc"
        self.launched = 0.0  # loop time the sample (or the package's programs) started
        self.submitted = 0.0  # loop time the analysis was asked for
        self.vm_ready = 0.0  # ... and the guest agent answered
        self.host_pcap = None  # set when the backend captures traffic outside the guest
        self.pcap_too_big = False  # ... and it's over the limit: deleted once the VM is off
        self.fakenet = False  # the fake internet is answering in the guest
        self.fakenet_log = f"{self.workdir}/fakenet.log"
        self.windows = None  # a WindowsGuest when the VM runs Windows
        self.signer = ""  # who validly signed the sample (Authenticode, checked in the clean guest before it ran)
        self.attempts: list[dict] = []  # Windows: connection attempts seen by the firewall audit
        self.relay = None  # Windows on QEMU with [fakenet].relay_proxy: the host side of the real-internet relay
        self.relay_task = None
        self.internet_exit = None  # "tor", "proxy" or "vpn": this run gets the real internet through it (online.py)
        self.gateway = self.internet = self.internet_task = None
        self.internet_closed = False  # online.close has cut it and recorded what went out
        self.finish = asyncio.Event()  # Close and report: end the sample's time (or the session) now
        self.killed = False  # Stop and kill: power off, no report
        self.pipeline_task = None
        self.asked_hint = False
        self.clock_skew = 0.0  # seconds the guest's clock is ahead of the host's; its own log times are moved back
        self.guest_env = ""  # extra environment for the sample on a Linux guest: its locale (lived_in.apply_locale)
        self.guest_now = ""  # the guest's local time when that was measured (ISO, with its UTC offset)
        # Windows restarted mid-run (yemu/core/reboot.py): its boot time, and the clock after the restart
        self.boot_id, self.rebooted, self.reboot_skew, self.reboot_now = "", False, 0.0, ""
        self.fakenet_start = None  # how the fake internet was started in a Windows guest, to start it again
        self.memory_task = None  # Volatility on the guest's memory dump, running while the run goes on
        self.pipeline_started = 0.0  # loop time the pipeline began: [analysis].timeout counts from here
        self.live_task = None  # live.follow: the eBPF trace or the Sysmon log read while the run goes on
        self.sysmon_from = None  # Windows: the Sysmon record the run starts after (None: no Sysmon)
        self.sysmon_live_from = None  # ... and the one the live view starts after: the newest at the launch


class Orchestrator:
    MAX_SCAN_PIDS = MAX_SCAN_PIDS

    def __init__(self, db, vm_manager=None, ui_callback=None, config=None, ask=None, subscribers=()):
        """ask(question) -> choice: the desktop app's prompt, awaited on this loop. question is a dict with
        "text" and "choices" (keys of ASK_CHOICES); without it, questions get [fakenet].unknown_ips' answer."""
        self.ask = ask
        self.session = None  # the interactive session, once it has started
        self.run: Any = None  # the run in progress, for finish() and kill()
        self.loop: Any = None
        self.internet = None  # an internet run's Internet (internet.py): cut() ends its access
        self.show_screen = None  # the app's own VM screen: async (vm_name) -> True when it's drawing it
        self.db = db
        self.config = config or yemu_config.load()
        self.vm_manager = vm_manager or create_backend(self.config["vm"]["backend"], ui_callback=ui_callback)
        self.logger = logging.getLogger(__name__)
        self.ui_callback = ui_callback
        self.bus = events.for_run(db, ui_callback, subscribers)  # the database, the progress log, live views
        self.analysis_id = None

    def _notify_ui(self, message, severity="INFO", shown=None):
        # the progress stream goes to the log file via "yemu.analysis"; the UI/CLI shows it through ui_callback
        # (`shown` instead of `message` where the analyst must see something the log file must not keep)
        level = {"CRITICAL": logging.ERROR, "WARN": logging.WARNING}.get(severity, logging.INFO)
        logging.getLogger("yemu.analysis").log(level, message)
        self.bus.publish_nowait(self.analysis_id, [("stage", 0, severity, {"msg": shown or message})])

    async def _cmd(self, run, command):
        return await self.vm_manager.run_command(run.guest_os, command)

    # the app's buttons; safe to call from any thread
    def finish(self):
        """Close and report: the sample's time (or the interactive session) ends now; collect and score as usual."""
        if self.run:
            self.loop.call_soon_threadsafe(self.run.finish.set)

    def kill(self):
        """Stop and kill: cancel the run, power the VM off, keep no report."""
        if self.run:
            self.loop.call_soon_threadsafe(self._kill)

    def _kill(self):
        run = self.run
        run.killed = True
        run.finish.set()
        if run.pipeline_task and not run.pipeline_task.done():
            run.pipeline_task.cancel()

    async def _until_finished(self, run, wait):
        """Awaits wait (the sample's time), cut short by Close and report."""
        task = asyncio.ensure_future(wait)
        done = asyncio.ensure_future(run.finish.wait())
        try:
            await asyncio.wait({task, done}, return_when=asyncio.FIRST_COMPLETED)
            if task.done():
                return task.result()
            self._notify_ui("Closed by you; collecting and scoring.")
        finally:
            for t in (task, done):
                t.cancel()
            await asyncio.gather(task, done, return_exceptions=True)

    # ------------------------------------------------------------------ entry point
    async def run_analysis(
        self,
        sample_path,
        guest_os="ubuntu-clean",
        snapshot_name="clean-baseline",
        run_gui=False,
        run_pcap=False,
        execution_wait=None,
        origin=None,
        source_url=None,
        internet=None,
    ):
        """execution_wait: the most seconds this sample runs; default [analysis].execution_wait.
        origin: the archive the sample was taken out of ({archive, sha256, member, kind}), shown in the report.
        internet: "tor", "proxy" or "vpn" lets this sample reach the real internet through it (online.py)."""
        acfg = self.config["analysis"]
        run = _Run(sample_path, guest_os, snapshot_name, run_gui, run_pcap)
        self.run, self.loop = run, asyncio.get_running_loop()
        run.submitted = self.loop.time()
        run.execution_wait = int(execution_wait or acfg["execution_wait"])
        run.origin = origin
        run.internet_exit = internet
        run.source_url = source_url
        if source_url:
            hops = len(source_url.get("chain", [])) - 1
            more = f" after {hops} redirect{'s' if hops != 1 else ''}" if hops > 0 else ""
            self._notify_ui(f"Sample fetched from {source_url['url']}{more}: {source_url['final_url']}")
        self._notify_ui(f"Starting analysis on {guest_os} (Snapshot: {snapshot_name})...")
        if (old := await asyncio.to_thread(memory_forensics.auto_cleanup, self.config["memory"]))[0]:
            self._notify_ui(f"Deleted {old[0]} memory dump(s) older than {self.config['memory']['cleanup_days']} days")
        if origin:
            self._notify_ui(f"Sample {origin['member']} unpacked from {origin['archive']}")

        try:
            size = os.path.getsize(sample_path)
        except OSError as e:
            self._notify_ui(f"Cannot read sample: {e}", "CRITICAL")
            return None
        run.size = size
        if acfg["max_sample_mb"] and size > acfg["max_sample_mb"] * 1024 * 1024:  # 0: no limit
            self._notify_ui(
                f"Sample is {size / 1048576:.0f} MB; the limit is {acfg['max_sample_mb']} MB "
                "([analysis].max_sample_mb).",
                "CRITICAL",
            )
            return None

        # two runs on one VM would revert its disk under each other, including runs from another process
        lock, clone = lock_vm(guest_os), None
        slots = int(acfg.get("parallel", 1) or 1)
        # not for manual sessions: a clone is removed as soon as the run returns, with the analyst still in it
        if lock is None and slots > 1 and self.vm_manager.supports_clones and not run_gui:
            # the VM is busy: run on a throwaway clone of its snapshot instead, one per free slot
            for slot in range(1, slots):
                lock = lock_vm(f"{guest_os}.clone{slot}")
                if lock is not None:
                    try:
                        clone = await self.vm_manager.prepare_clone(guest_os, slot, snapshot_name)
                    except Exception as e:
                        lock.close()
                        self._notify_ui(f"Could not make a clone of {guest_os} for a parallel run: {e}", "CRITICAL")
                        return None
                    run.guest_os = clone
                    self._notify_ui(f"{guest_os} is busy; running on its clone {clone}.")
                    break
        if lock is None:
            more = " To run more at once, raise [analysis].parallel." if slots == 1 and not run_gui else ""
            self._notify_ui(f"{guest_os} is busy with another analysis; wait for it to finish.{more}", "CRITICAL")
            return None
        try:
            return await self._run(run)
        finally:
            for task in (run.capa_task, run.lookup_task):
                if task and not task.done():  # the run ended before scoring needed it
                    task.cancel()
            if clone:
                try:
                    await self.vm_manager.discard_clone(clone)
                except Exception as e:
                    self._notify_ui(f"Could not remove the clone {clone}: {e}", "WARN")
            lock.close()

    async def _run(self, run):
        await self._static_scan(run)
        if not await self._create_records(run):
            return None

        status, error = "completed", None
        try:
            try:
                run.pipeline_started = asyncio.get_running_loop().time()
                if run.killed:  # Stop and kill before the VM was even started
                    raise asyncio.CancelledError
                run.pipeline_task = asyncio.ensure_future(self._pipeline(run))
                await asyncio.wait_for(run.pipeline_task, timeout=self._time_limit(run))
                if run.keep_vm:
                    status = "manual"
            except asyncio.TimeoutError:
                status, error = "timeout", f"Analysis exceeded {self._time_limit(run)}s ([analysis].timeout)"
                self._notify_ui(error, "CRITICAL")
            except AnalysisAborted as e:
                status, error = "failed", str(e)
                self._notify_ui(f"Analysis aborted: {e}", "CRITICAL")
            except asyncio.CancelledError:
                status, error = "interrupted", "The analysis was cancelled"
                if not run.killed:
                    raise
                error = "Stopped and killed by you; no report"  # only the pipeline was cancelled: carry on
                self._notify_ui(error, "WARN")
            except Exception as e:
                status, error = "failed", f"{type(e).__name__}: {e}"
                self.logger.exception("Analysis failed")
                self._notify_ui(f"Error: {e}", "CRITICAL")

            # a run that failed or timed out mid-wait never reached online.close: cut it before scoring
            try:
                await online.close(self, run)
            except Exception as e:  # noqa: BLE001  (the cleanup below still cuts it)
                self._notify_ui(f"Could not record the real internet traffic: {e}", "WARN")
            if error:
                await self.bus.publish(run.analysis_id, [("error", 0, "CRITICAL", {"error": error})])
            if status != "manual" and not run.killed:
                await self._score_and_save(run, status)
        finally:
            await live.stop(run)
            if not run.keep_vm:
                # always power off, whatever happened above; the next run reverts anyway
                self._notify_ui("Cleaning up VM...")
                try:
                    await self.vm_manager.stop_vm(run.guest_os)
                except Exception as stop_err:
                    self._notify_ui(f"Failed to stop VM: {stop_err}", "CRITICAL")
                await online.stop(run)
                if run.pcap_too_big:
                    await self._remove_pcap(run)
                if run.memory_task and not self.config["memory"]["keep_dump"]:
                    # QEMU on Windows holds the dump open until its process is gone, a moment after it stops
                    folder = paths.captures_dir() / f"{run.analysis_id}-memory"
                    for _ in range(20):
                        memory_forensics.remove(folder)
                        if not folder.exists():
                            break
                        await asyncio.sleep(1)
            await self.db.update_analysis(run.analysis_id, finished_at=datetime.now(), status=status, error=error)
        return run.analysis_id

    # ------------------------------------------------------------------ stages
    async def _static_scan(self, run):
        try:
            from yemu.core.yara_engine import YaraEngine

            self.yara_engine = await asyncio.to_thread(YaraEngine, rules_dir=paths.synced_rules_dir())
            self._notify_ui("Running YARA static analysis...")
            rules = await asyncio.to_thread(self.yara_engine.compiled_rules_file)
            # libyara's file modules (pe, elf, dotnet...) parse the sample itself: in the locked-down worker
            run.static_matches = (
                await self._parse("yara_scan", {"rules": rules, "target": run.sample_path}) if rules else []
            )
            for m in run.static_matches:
                m["source"] = "static"
                m["path"] = run.sample_path
                self._notify_ui(f"YARA Static Match: {m['rule']}", "WARN")
        except Exception as e:
            self.yara_engine = None  # type: ignore[assignment]
            self._notify_ui(f"Static analysis failed: {e}", "WARN")
        try:  # headers, sections, imports and strings: also untrusted parsing, so also in the worker
            run.static_info = await self._parse("static_info", {"target": run.sample_path})
            self._notify_ui(f"File type: {run.static_info['type']}")
            for text in run.static_info.get("strong", []):
                self._notify_ui(f"Static analysis: {text}", "WARN")
        except Exception as e:
            self._notify_ui(f"Static file analysis failed: {e}", "WARN")
        try:  # the similarity hash: plain byte counting, no parsing
            if fuzzy := await asyncio.to_thread(tlsh_hash.hash_file, run.sample_path):
                run.static_info["tlsh"] = fuzzy
        except (OSError, ValueError) as e:
            self._notify_ui(f"Could not compute the TLSH: {e}", "WARN")
        if self.config["analysis"].get("capa", True) and str(run.static_info.get("type", "")).startswith(("PE", "ELF")):
            run.capa_task = asyncio.create_task(self._capa(run))

    async def _capa(self, run):
        """capa's capabilities, or None. Runs while the VM does; never fails the analysis."""
        acfg = self.config["analysis"]
        if capa_scan.version() is None:
            return None
        try:
            if not capa_scan.rules_ready():
                if not self.config["rules"].get("auto_update", True):
                    self._notify_ui("capa rules are not downloaded; run `yemu sync-rules` to add capabilities.", "WARN")
                    return None
                self._notify_ui("Downloading the capa rules (once per capa version)...")
                count = await asyncio.to_thread(capa_scan.sync_rules)
                self._notify_ui(f"capa rules ready: {count} rules.")
            args = {"rules": str(capa_scan.rules_dir()), "cache": str(capa_scan.cache_dir()), "target": run.sample_path}
            if not acfg.get("isolate_parsers", True):
                result = await asyncio.to_thread(isolate.run_inline, "capa", args)
            else:
                result, _ = await asyncio.to_thread(
                    isolate.run, "capa", args, timeout=acfg.get("capa_timeout", 600),
                    memory_mb=acfg.get("capa_memory_mb", 4096) + (os.path.getsize(run.sample_path) >> 20),
                )  # fmt: skip
        except Exception as e:
            self._notify_ui(f"capa could not analyse the file: {e}", "WARN")
            return None
        if result.get("skipped"):
            self._notify_ui(f"capa skipped the file: {result['skipped']}")
            return None
        found = capa_scan.techniques(result)
        self._notify_ui(
            f"capa: {result['total']} capabilities, {len(found)} ATT&CK techniques"
            + (f" ({', '.join(t['id'] for t in found[:8])}{', ...' if len(found) > 8 else ''})" if found else "")
        )
        return result

    async def _create_records(self, run):
        try:
            run.sha256, run.md5, run.size = await asyncio.to_thread(_hash_file, run.sample_path)
            ecfg = self.config["enrichment"]
            if ecfg["malwarebazaar"] or ecfg["virustotal"]:  # alongside the VM, like capa
                from yemu.core import threat_intel

                key = threat_intel.auth_key(self.config["intel"])
                run.lookup_task = asyncio.create_task(asyncio.to_thread(enrichment.lookup, run.sha256, ecfg, key))
            sample_id = await self.db.add_sample(
                run.sha256,
                run.md5,
                os.path.basename(run.sample_path),
                (run.static_info.get("type") or "unknown")[:100],
                run.size,
            )
            if not sample_id:
                self._notify_ui("Failed to create sample record in database.", "CRITICAL")
                return False
            await self.db.set_tlsh(run.sha256, run.static_info.get("tlsh"))
            run.analysis_id = self.analysis_id = await self.db.create_analysis(
                sample_id, datetime.now(), guest_os=run.base_vm, snapshot=run.snapshot
            )
            if not run.analysis_id:
                self._notify_ui("Failed to create analysis record in database.", "CRITICAL")
                return False
            await self.bus.publish(run.analysis_id, [("yara", 0, "WARN", m) for m in run.static_matches])
            return True
        except Exception as e:
            self._notify_ui(f"Failed to initialize analysis in database: {e}", "CRITICAL")
            return False

    def _time_limit(self, run):
        if run.run_gui:  # an interactive session lasts until the analyst closes or kills it
            return None
        return self.config["analysis"]["timeout"] + reboot.extra_time(self, run) + online.extra_time(run)

    async def _pipeline(self, run):
        await self._prepare_vm(run)
        login = None
        if run.run_gui:
            self._notify_ui("Opening the VM's console...")
            login = await interactive.open_console(self, run)
        await self._guest_clock(run)
        await lived_in.apply_locale(self, run)
        if run.windows:
            if run.run_pcap and not run.host_pcap:
                self._notify_ui("Packet capture on Windows guests needs the QEMU backend; skipping it.", "WARN")
            defender = self._defender_wanted()
            if any(defender):  # the snapshot already has Defender off and every drive excluded
                await self._set_defender(run, *defender)
            if self.config["network"]["fake_internet"]:
                await self._start_fakenet(run)
            await self.bus.publish(run.analysis_id, [("process", 0.1, "INFO", {"msg": "Execution started"})])
            await interactivity.plan(self, run)
            online.open_up(run)
            await run.windows.execute(start_sample=not run.run_gui and interactivity.launches_sample(run))
            await interactivity.start_windows(self, run)
            live.start(self, run)
            watcher = asyncio.create_task(self._watch_connections(run)) if run.fakenet else None
            # no mouse moved for them while the analyst uses the VM
            user = None if run.run_gui else asyncio.create_task(self._simulate_user(run))
            screens = asyncio.create_task(self._screenshots(run))
            try:
                await self._until_finished(
                    run, interactive.session(self, run, login) if run.run_gui else run.windows.wait_for_exit()
                )
                if reboot.wanted(self, run) and not run.rebooted:
                    await reboot.restart(self, run)
            finally:
                await live.stop(run)  # the agent is needed for collecting now
                for task in (watcher, run.relay_task, user, screens):
                    if task:
                        task.cancel()
                await online.close(self, run)
            await interactivity.stop(self, run)
            await self._screenshot(run, final=True)
            await self._dump_memory(run)
            try:
                await run.windows.memory_scan()
            except Exception as e:
                self._notify_ui(f"Memory scan failed: {e}", "WARN")
            if any(defender):
                try:
                    found = await run.windows.defender_findings()
                except GuestCommandError as e:
                    found = []
                    self._notify_ui(f"Could not read Defender's detections: {e}", "WARN")
                for match in found:
                    self._notify_ui(f"Defender detected {match['rule'][10:]} in {match['target']}", "WARN")
                if found:
                    run.memory_matches.extend(found)
                    await self.bus.publish(run.analysis_id, [("yara", 0, "WARN", m) for m in found])
            self._notify_ui("Collecting behavioral logs...")
            if run.fakenet:
                try:
                    await self._collect_fakenet(run)
                except Exception as e:
                    self._notify_ui(f"Fake internet log collection failed: {e}", "WARN")
            if run.host_pcap:
                await self._collect_pcap(run, self.config["analysis"]["max_pcap_mb"])
            try:
                await run.windows.collect()
                # connection attempts the firewall saw, including the failed ones Procmon never logs
                run.events.extend(run.attempts)
                await self._store_events(run, len({e["pid"] for e in run.events}))
                if run.relay and run.relay.records:
                    await self.bus.publish(
                        run.analysis_id,
                        [("network", r["time"], "WARN", {"action": "relay", **r, "source": "relay"})
                         for r in run.relay.records],
                    )  # fmt: skip
            except Exception as e:
                self._notify_ui(f"Procmon collection failed: {e}", "WARN")
            if not run.events:
                self._notify_ui("Procmon saw nothing from the sample; it may not have started.", "WARN")
            return
        await interactivity.plan(self, run)
        await self._execute(run)
        user = None if run.run_gui else asyncio.create_task(self._simulate_user(run))
        screens = asyncio.create_task(self._screenshots(run))
        await asyncio.sleep(0)  # let it start, even if the sample exits at once
        try:
            await self._until_finished(
                run, interactive.session(self, run, login) if run.run_gui else self._wait_for_exit(run)
            )
        finally:
            for task in (user, screens):
                if task:
                    task.cancel()
            await online.close(self, run)
        await interactivity.stop(self, run)
        await self._screenshot(run, final=True)
        # after the wait, so unpacked or injected code is in memory; long-lived processes are what's left
        await self._dump_memory(run)
        await self._memory_scan(run)
        await self._process_dumps(run)
        await self._collect(run)

    @staticmethod
    def _timings(run):
        """Seconds from submission to the VM being ready and to the sample starting (0: didn't get there)."""
        since = lambda t: round(t - run.submitted, 1) if t else 0  # noqa: E731
        return {"vm_ready": since(run.vm_ready), "sample_started": since(run.launched)}

    def _launched(self, run):
        run.launched = now = asyncio.get_running_loop().time()
        self._notify_ui(
            f"The sample started {now - run.submitted:.0f} s after it was submitted "
            f"(the VM was ready after {run.vm_ready - run.submitted:.0f} s)."
        )

    async def _guest_clock(self, run):
        """How far the guest's clock is off: the fake internet and Procmon log in guest time, and a Windows guest
        reads the hardware clock as local time, hours off from the host's records (firewall, PCAP)."""
        try:
            before = time.time()
            if run.windows:
                out = await run.windows.ps("Get-Date -Format 'yyyy-MM-ddTHH:mm:ss.fffzzz'")
                run.guest_now = out.strip().splitlines()[-1]
                guest = datetime.fromisoformat(run.guest_now).timestamp()
            else:
                guest = float((await self._cmd(run, "date +%s.%N")).strip().splitlines()[-1])
            skew = guest - (before + time.time()) / 2
        except (GuestCommandError, ValueError, IndexError) as e:
            self.logger.info(f"Could not read the guest's clock: {e}")
            return
        if abs(skew) > CLOCK_SLACK:  # less is the command's own round trip
            run.clock_skew = skew
            self.logger.info(f"The guest's clock is {skew:+.0f} s off the host's; its log times are corrected")

    async def _prepare_vm(self, run):
        vm = self.vm_manager
        self._notify_ui("Verifying VM environment...")
        ok, msg = await vm.verify_environment(run.guest_os)
        if not ok:
            raise AnalysisAborted(f"VM verification failed: {msg}")

        exposed = await vm.find_internet_facing_networks(run.guest_os)
        if exposed:
            where = f"{run.guest_os} is not isolated ({', '.join(exposed)} can reach the host LAN/internet)"
            if vm.nat_reaches_host:
                # QEMU's NAT also reaches the host's own loopback services: never detonate there
                raise AnalysisAborted(f"{where}. Move it to the isolated network first (rebuild the VM).")
            if not self.config["network"]["allow_internet"]:
                raise AnalysisAborted(f"{where}. Set [network].allow_internet = true to run samples online.")
            self._notify_ui(f"WARNING: {where}. Samples may contact live infrastructure.", "CRITICAL")

        try:
            await online.start(self, run)
        except (online.ExitProblem, RuntimeError) as e:
            raise AnalysisAborted(f"No internet for this run, so the sample was not started: {e}") from e
        cable = {"cable": run.gateway.cable} if run.gateway else {}

        self._notify_ui(f"Reverting VM to snapshot {run.snapshot}...")
        try:
            await vm.revert_to_snapshot(run.guest_os, snapshot_name=run.snapshot)
        except Exception as e:
            # never detonate on a VM that may still carry a previous infection
            raise AnalysisAborted(f"Could not revert to snapshot '{run.snapshot}': {e}") from e

        self._notify_ui("Starting VM...")
        if run.run_pcap and vm.host_capture:
            # captured by QEMU on the host side of the NIC, where nothing in the guest can stop or edit it
            run.host_pcap = str(paths.captures_dir() / f"{run.analysis_id}.pcap")
        display = run.run_gui and not self.show_screen  # no window of QEMU's own when the app draws the screen
        if not await vm.start_vm(run.guest_os, display=display, capture=run.host_pcap, **cable):
            raise AnalysisAborted("Failed to start VM.")

        self._notify_ui("Waiting for guest agent...")
        if not await vm.wait_for_guest_agent(run.guest_os, timeout=self.config["vm"]["agent_timeout"]):
            raise AnalysisAborted("The guest agent did not respond; cannot control the VM.")
        run.vm_ready = asyncio.get_running_loop().time()
        if vm.resumed(run.guest_os):
            # restored from a memory snapshot: the guest's clock is where it was then (and this run's HTTPS CA
            # would not be valid yet)
            await vm.sync_clock(run.guest_os)

        self._notify_ui("Injecting sample into VM...")
        if vm.guest_os(run.guest_os) == "windows":
            setup_paths(run)
            run.windows = WindowsGuest(self, run)
            await run.windows.inject()
            return
        drop = "" if self.config["analysis"]["run_as_root"] else DROP_SUDO
        await self._cmd(run, f"{drop}mkdir -p -m 700 {q(run.workdir)}")
        free = (await self._cmd(run, f"df -Pk {q(run.workdir)} | awk 'NR==2 {{print $4}}'")).strip()
        check_guest_space(run, int(free) * 1024 if free.isdigit() else None)
        injected = False
        if hasattr(vm, "inject_file_via_agent"):
            injected = await vm.inject_file_via_agent(run.guest_os, run.sample_path, run.guest_sample)
        if not injected:
            self._notify_ui("Agent injection failed, trying offline injection...", "WARN")
            await vm.stop_vm(run.guest_os)
            if not await vm.inject_file(run.guest_os, run.sample_path, run.guest_sample):
                raise AnalysisAborted("Failed to copy the sample into the VM.")
            await vm.start_vm(run.guest_os, **cable)
            if not await vm.wait_for_guest_agent(run.guest_os, timeout=self.config["vm"]["agent_timeout"]):
                raise AnalysisAborted("The guest agent did not come back after offline injection.")
        guest_hash = (await self._cmd(run, f"sha256sum {q(run.guest_sample)} 2>/dev/null")).split()[:1]
        if guest_hash != [run.sha256]:
            raise AnalysisAborted("The sample copied into the VM does not match the original (SHA-256 differs).")

    async def _execute(self, run):
        if run.run_pcap:
            self._notify_ui("Starting packet capture..." + (" (on the host)" if run.host_pcap else ""))
            if not run.host_pcap:
                await self._cmd(run, f"tcpdump -i any -U -w {q(run.guest_pcap)} >/dev/null 2>&1 &")
        if self.config["network"]["fake_internet"]:
            await self._start_fakenet(run)
        await self._disk_manifest(run)
        await self._start_tracer(run)
        online.open_up(run)
        started = f"Execution started (traced with {self._tracer_name(run)})"
        await self.bus.publish(run.analysis_id, [("process", 0.1, "INFO", {"msg": started})])
        live.start(self, run)
        if run.run_gui:
            if run.tracer != "ebpf":
                self._notify_ui(
                    "This guest has no eBPF tracer, and strace can't follow a program you start yourself: the "
                    "session records the disk changes, the fake internet and the PCAP only.",
                    "WARN",
                )
            return
        w, s = q(run.workdir), q(run.guest_sample)
        user = AS_ROOT if self.config["analysis"]["run_as_root"] else AS_ANALYST
        if run.kind != "deb":
            self._notify_ui(f"Executing sample with {self._tracer_name(run)} monitoring...")
            # only the traced sample goes to the background: a backgrounded `a && b` list keeps the agent's
            # output pipe open, so the agent would wait for the sample to finish. The folder stays root's, so
            # an unprivileged sample can read itself but not touch the logs.
            if opener := openers.find(self.config, "linux", run.guest_sample):  # [[analysis.openers]]
                self._notify_ui(f"Opening the sample with {openers.describe(opener)} ([[analysis.openers]])")
                target = openers.linux_command(opener, run.guest_sample)
            else:
                target = await interactivity.linux_command(self, run, run.workdir) or s  # an email: its stages
            await self._cmd(
                run,
                f"{user}chmod 755 {w} {s} && cd {w} && ({self._traced(run, target)} </dev/null >/dev/null 2>&1 &)",
            )
            self._launched(run)
            return
        # a package: install it (its maintainer scripts run as root, which is where packaged malware acts),
        # then start every program it put on the PATH. Dependencies can't be fetched on the isolated network,
        # so install without them; programs that need a missing library or a display fail, and strace shows it.
        if not (await self._cmd(run, "command -v dpkg")).strip():
            raise AnalysisAborted(
                "This VM can't install .deb packages (it has no dpkg). Analyze it on an Ubuntu VM "
                "(`yemu vm create <name> --distro ubuntu`)."
            )
        self._notify_ui(
            f"Executing sample with {self._tracer_name(run)} monitoring: installing the package with dpkg..."
        )
        install, program = self._traced(run, f"dpkg --force-depends -i {s}", as_user=False), self._traced(run, '"$b"')
        script = (
            f"cd {w}; {install} >{w}/install.log 2>&1; "
            f"echo $? >{w}/install.rc; pkg=$(dpkg-deb -f {s} Package); {user}"
            'for b in $(dpkg -L "$pkg" 2>/dev/null | grep -E "/s?bin/[^/]+$|^/usr/games/" | head -n 10); '
            f'do [ -f "$b" ] && [ -x "$b" ] && echo "$b" >>{w}/launched && '
            f"({program} </dev/null >/dev/null 2>&1 &); done; touch {w}/done"
        )
        await self._cmd(run, f"nohup sh -c {q(script)} >/dev/null 2>&1 &")
        while not (await self._cmd(run, f"[ -f {w}/done ] && echo done")).strip():
            await asyncio.sleep(3)  # the analysis timeout bounds this
        self._launched(run)
        rc = (await self._cmd(run, f"cat {w}/install.rc")).strip()
        log_tail = (await self._cmd(run, f"tail -c 4000 {w}/install.log")).strip()
        programs = (await self._cmd(run, f"cat {w}/launched 2>/dev/null")).split()
        self._notify_ui(
            f"dpkg exited with {rc or '?'}; started {len(programs)} program(s) from the package: "
            + (", ".join(programs) or "none"),
            "INFO" if rc == "0" else "WARN",
        )
        await self.bus.publish(
            run.analysis_id, [("process", 0.2, "INFO", {"msg": f"dpkg exited with {rc}", "output": log_tail})]
        )

    @staticmethod
    def _tracer_name(run):
        return "eBPF" if run.tracer == "ebpf" else "strace"

    @staticmethod
    def _traced(run, command, as_user=True):
        """command, run under the tracer (as the analyst unless as_user is False). Uses $as_user, $run_as and
        $session from AS_ANALYST or AS_ROOT."""
        session = ("$session " if as_user else "") + run.guest_env  # guest_env: this run's locale (lived_in)
        if run.tracer == "ebpf":
            # the tracer adopts the shell when it calls kill(token, 0), and exec keeps the same process. The shell
            # runs after setpriv has dropped to the analyst, so setpriv itself isn't in the trace.
            run_as = "$run_as " if as_user else ""
            return f"{run_as}sh -c 'kill -0 \"$0\" 2>/dev/null; exec \"$@\"' {run.trace_token} {session}{command}"
        strace_as = "$as_user " if as_user else ""
        return f"{STRACE} {strace_as}-o {q(run.guest_strace)} {session}{command}"

    async def _start_tracer(self, run):
        """Starts the eBPF tracer when [analysis].tracer wants it and the guest can run it; otherwise strace
        is used, which needs nothing started beforehand."""
        want = self.config["analysis"]["tracer"]
        if want == "strace":
            return
        ready = (await self._cmd(run, EBPF_CHECK)).strip()
        why = ready if ready != "ok" else ""
        if not why:
            w, token = q(run.workdir), run.trace_token
            script = f"{run.workdir}/trace.bt"
            if not await self.vm_manager.inject_file_via_agent(run.guest_os, str(ebpf_trace.SCRIPT), script):
                why = "could not copy the tracer into the guest"
            else:
                await self._cmd(
                    run,
                    f"cd {w} && ({EBPF_ENV} nohup bpftrace -f json -o {q(run.guest_trace)} {q(script)} {token} "
                    f"{1 if run.run_gui else 0} "
                    f">{w}/bpftrace.log 2>&1 &)",
                )
                # compiling and attaching the probes takes a few seconds; BEGIN's record comes once they're on
                loop = asyncio.get_running_loop()
                deadline = loop.time() + 120
                trace, running = q(run.guest_trace), q(f"[t]race.bt {token}")
                while True:
                    state = (
                        await self._cmd(
                            run,
                            f"if grep -q '\"data\": \"T ' {trace} 2>/dev/null; then echo ready; "
                            f"elif pgrep -f -- {running} >/dev/null; then echo starting; else echo stopped; fi",
                        )
                    ).strip()
                    if state == "ready":
                        run.tracer = "ebpf"
                        return
                    if state == "stopped" or loop.time() > deadline:
                        log = (await self._cmd(run, f"tail -c 300 {w}/bpftrace.log")).strip()
                        await self._cmd(run, f"pkill -f -- {running}")
                        why = "bpftrace did not start" + (f": {log}" if log else "")
                        break
                    await asyncio.sleep(1)
        self._notify_ui(
            f"eBPF tracing is not available in this guest ({why or 'no answer'}); using strace.",
            "WARN" if want == "ebpf" else "INFO",
        )

    async def _stop_ebpf(self, run):
        """SIGINT makes bpftrace write out what it still holds and exit; wait for that, up to 15 seconds."""
        running = q(f"[t]race.bt {run.trace_token}")
        await self._cmd(run, f"pkill -INT -f -- {running}")
        for _ in range(30):
            if not (await self._cmd(run, f"pgrep -f -- {running} >/dev/null && echo running")).strip():
                return
            await asyncio.sleep(0.5)
        await self._cmd(run, f"pkill -KILL -f -- {running}")

    async def _start_fakenet(self, run):
        if run.internet:  # the real one answers
            return
        if (
            not run.windows
            and (await self._cmd(run, "command -v python3 >/dev/null && command -v nft >/dev/null && echo ok")).strip()
            != "ok"
        ):
            self._notify_ui("The fake internet needs python3 and nft in the guest; the sample runs offline.", "WARN")
            return
        fcfg, sep = self.config["fakenet"], "\\" if run.windows else "/"
        script, settings = f"{run.workdir}{sep}fakenet.py", f"{run.workdir}{sep}fakenet.json"
        settings_json = dict(fcfg)
        if run.windows:
            settings_json["control"] = run.fakenet_control
            relay_port = (getattr(self.vm_manager, "_run_state", lambda _: None)(run.guest_os) or {}).get("relay_port")
            if fcfg["relay_proxy"] and relay_port:
                settings_json["relay_port"] = RELAY_GUEST_PORT
                run.relay = Relay(relay_port, fcfg["relay_proxy"], self._notify_ui)
                run.relay_task = asyncio.create_task(run.relay.run())
            elif fcfg["relay_proxy"]:
                self._notify_ui("The real-internet relay needs the QEMU backend; it is off for this run.", "WARN")
        ca = None
        if fcfg["tls"] == "decrypt":
            try:  # a CA for this run only: the guest trusts it, and the fake internet signs with it
                ca = await asyncio.to_thread(tls_ca.make)
                settings_json.update(ca["settings"])
            except Exception as e:  # noqa: BLE001  (decryption is a bonus: the fake internet still runs)
                self._notify_ui(f"Could not make a CA for HTTPS decryption ({e}); TLS is only logged.", "WARN")
                settings_json["tls"] = "close"
        fd, local = tempfile.mkstemp(prefix="yemu-fakenet-", suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(settings_json, f)
        try:
            copied = await self.vm_manager.inject_file_via_agent(
                run.guest_os, str(FAKENET_SCRIPT), script
            ) and await self.vm_manager.inject_file_via_agent(run.guest_os, local, settings)
        finally:
            os.remove(local)
        if not copied:
            self._notify_ui("Could not copy the fake internet into the guest; the sample runs offline.", "WARN")
            return
        if ca:
            await self._trust_ca(run, ca)
        ports = fcfg["tcp_ports"]
        if run.windows:
            ips = sorted({fcfg["answer_ip"]} | {o["ip"] for o in fcfg["dns_overrides"] if o.get("ip")})
            ready = await run.windows.start_fakenet(ips, ports, script, settings)
            run.fakenet_start = (ips, ports, script, settings)
            every = "the common malware TCP ports"
        else:
            log = q(run.fakenet_log)
            tcp_match = f"tcp dport {{ {', '.join(map(str, ports))} }}" if ports else "meta l4proto tcp"
            await self._cmd(
                run, f"(nohup python3 {q(script)} {log} {q(settings)} 127.0.0.1:5353 127.0.0.1:8080 >/dev/null 2>&1 &)"
            )
            setup = FAKENET.replace("{tcp_match}", tcp_match)
            ready = await self._cmd(
                run, f"for i in $(seq 40); do [ -f {log}.ready ] && break; sleep 0.25; done; {setup}"
            )
            every = "every TCP port"
        if ready.strip().endswith("ok"):
            run.fakenet = True
            names = (
                f"every name resolves to {fcfg['answer_ip']}"
                if fcfg["unknown_names"] == "fake"
                else "only overridden names resolve"
            )
            where = f"ports {', '.join(map(str, ports))}" if ports else every
            self._notify_ui(f"Fake internet is up: {names}; {where} answered.")
            lines = [line[9:].split() for line in ready.splitlines() if line.startswith("unbound: ")]
            unbound: list[str] = lines[0] if lines else []
            if unbound:  # ports the guest OS itself holds
                more = f" and {len(unbound) - 6} more" if len(unbound) > 6 else ""
                self._notify_ui(f"The fake internet could not listen on {', '.join(unbound[:6])}{more}.", "WARN")
        else:
            self._notify_ui(
                f"The fake internet did not start ({ready.strip()[:200]}); the sample runs offline.", "WARN"
            )

    async def _trust_ca(self, run, ca):
        """Make the guest trust this run's CA, so programs that use the system's certificates accept the fake
        internet's; the snapshot revert removes it again."""
        sep = "\\" if run.windows else "/"
        guest = f"{run.workdir}{sep}yemu-ca.{'cer' if run.windows else 'pem'}"
        fd, local = tempfile.mkstemp(prefix="yemu-ca-")
        with os.fdopen(fd, "wb") as f:
            f.write(ca["ca_der"] if run.windows else ca["ca_pem"].encode("ascii"))
        try:
            if not await self.vm_manager.inject_file_via_agent(run.guest_os, local, guest):
                raise GuestCommandError("could not copy the CA into the guest")
            if run.windows:
                from yemu.core.windows_guest import q as ps_quote

                out = await run.windows.ps(tls_ca.WINDOWS_TRUST.replace("{ca}", ps_quote(guest)))
            else:
                out = await self.vm_manager.run_command(
                    run.guest_os, tls_ca.LINUX_TRUST.replace("{ca}", q(guest)), timeout=120
                )
        except (GuestCommandError, OSError) as e:
            out = str(e)
        finally:
            os.remove(local)
        if "trusted" in out:
            self._notify_ui("HTTPS is decrypted: the guest trusts a CA made for this run.")
        else:
            self._notify_ui(
                f"The guest didn't take this run's CA ({out.strip()[:120] or 'no store found'}); HTTPS connections "
                "are refused by most programs and logged by name.",
                "WARN",
            )

    async def _similar(self, run):
        """Index the run for similar-sample search and name the closest earlier analysis."""
        try:
            await similarity.index(self.db, run.analysis_id)
            found = await similarity.similar(self.db, run.analysis_id, limit=1)
        except Exception as e:  # noqa: BLE001  (a convenience: never fails the analysis)
            self.logger.warning("Similar-sample search failed: %s", e)
            return
        if found:
            top = found[0]
            self._notify_ui(f"Similar to analysis #{top['id']} ({top['filename']}): {'; '.join(top['reasons'][:2])}.")

    def _defender_wanted(self):
        a = self.config["analysis"]
        return bool(a["windows_defender"]), bool(a["windows_defender_scan"])

    async def _set_defender(self, run, realtime, scan):
        self._notify_ui(
            f"Setting up Defender: real-time protection {'on' if realtime else 'off'}, "
            f"{'scanning the sample' if scan else 'drives excluded from scanning'}..."
        )
        try:
            state = await run.windows.set_defender(realtime, scan)
        except GuestCommandError as e:
            self._notify_ui(f"Could not change Defender's settings: {e}", "WARN")
            return
        if state.get("service") != "True":
            self._notify_ui("Defender's service did not start in the guest; it is not protecting this run.", "WARN")
        elif state.get("realtime") != str(bool(realtime)):
            self._notify_ui(
                f"Defender's real-time protection stays {'on' if state.get('realtime') == 'True' else 'off'}: "
                + ("Tamper Protection is on in the guest; turn it off in Windows Security and take the snapshot "
                   "again to change it." if state.get("tamper") == "True" else "Windows refused the change."),
                "WARN",
            )  # fmt: skip

    async def _decide(self, run, ip, port, program):
        """What to do with a connection to an address no fake DNS answer produced: fake, real or fail."""
        policy = self.config["fakenet"]["unknown_ips"]
        if policy != "ask":
            return "fake" if policy == "answer" else "fail"
        if not self.ask:
            if not run.asked_hint:
                run.asked_hint = True
                self._notify_ui(
                    'Set [fakenet].unknown_ips = "answer" to answer hard-coded addresses, or run the analysis '
                    "from the desktop app to be asked each time."
                )
            return "fail"
        choices = ["fake", *(["real"] if run.relay and relayable(ip) else []), "fail"]
        text = f"{program} is connecting to {ip}:{port}, an address it didn't look up (likely hard-coded)."
        try:
            return await asyncio.wait_for(self.ask({"text": text, "choices": choices}), ASK_TIMEOUT)
        except asyncio.TimeoutError:
            self._notify_ui(f"No answer within {ASK_TIMEOUT} s; {ip}:{port} is left to fail.", "WARN")
            return "fail"

    async def _watch_connections(self, run):
        """While the sample runs, offer each hard-coded address it tries to reach (see _decide)."""
        known, seen, last = fake_ips(self.config["fakenet"]), set(), 0
        while True:
            try:
                found, last = await run.windows.attempts(last)
            except GuestCommandError:
                found = []
            for ip, port, pid, program in found:
                if ip in known or (ip, port) in seen or ip.startswith("127."):
                    continue
                seen.add((ip, port))
                name = program.replace("/", "\\").rsplit("\\", 1)[-1]
                run.attempts.append(
                    {"type": "network", "action": "connect", "path": f"{ip}:{port}", "dst_ip": ip,
                     "dst_port": str(port), "proto": "tcp", "pid": pid, "ppid": "unknown", "process_name": name,
                     "exe_path": program, "cmdline": "", "timestamp": time.time(), "source": "firewall"}
                )  # fmt: skip
                choice = await self._decide(run, ip, port, name)
                if choice == "fail":
                    self._notify_ui(f"{name} tried {ip}:{port}; left to fail (still in the report).")
                    continue
                if choice == "real":
                    run.relay.allow(ip, port)
                await run.windows.open_address(ip, [port], relay=choice == "real")
                how = f"the real internet through {run.relay.proxy}" if choice == "real" else "the fake internet"
                self._notify_ui(
                    f"{ip}:{port} is answered by {how} from now on.", "WARN" if choice == "real" else "INFO"
                )
            await asyncio.sleep(2)

    async def _collect_fakenet(self, run):
        local = str(paths.captures_dir() / f"{run.analysis_id}-fakenet.jsonl")
        if not await self.vm_manager.pull_file(
            run.guest_os, run.fakenet_log, local, max_bytes=self.config["fakenet"]["max_log_mb"] << 20
        ):
            return
        with open(local, encoding="utf-8", errors="replace") as f:
            rows = [json.loads(line) for line in f if line.startswith("{")]
        for r in rows:
            if isinstance(r, dict) and isinstance(r.get("time"), (int, float)) and r["time"]:
                r["time"] -= run.clock_skew
        run.fakenet_rows = [dict(r) for r in rows if isinstance(r, dict)]
        events = [("network", r.pop("time", 0), "INFO", {"action": r.pop("kind", "tcp"), **r, "source": "fakenet"})
                  for r in rows]  # fmt: skip
        await self.bus.publish(run.analysis_id, events)
        self._notify_ui(f"Fake internet: {len(rows)} request(s) answered")

    async def push_rules(self, run):
        """Copy the compiled rules to run.guest_rules for the in-guest yara; False (and a warning) if it can't."""
        if not self.yara_engine:
            self._notify_ui("No YARA engine available; skipping memory scan.", "WARN")
            return False
        fd, local_rules = tempfile.mkstemp(prefix="yemu-rules-", suffix=".yarc")
        os.close(fd)
        try:
            if not self.yara_engine.compile_to_file(local_rules):
                self._notify_ui("Failed to compile YARA rules for in-guest scan.", "WARN")
                return False
            self._notify_ui("YARA rules compiled for in-guest scan.")
            return await self.vm_manager.inject_file_via_agent(run.guest_os, local_rules, run.guest_rules)
        finally:
            try:
                os.remove(local_rules)
            except OSError:
                pass

    async def _dump_memory(self, run):
        """The guest's RAM to a host file before anything else runs in the guest; Volatility reads it in the
        background while the run goes on (see _add_memory)."""
        mcfg = self.config["memory"]
        if not mcfg["enabled"] or not run.analysis_id:
            return
        command = memory_forensics.volatility_command(mcfg)
        if not command:
            self._notify_ui("Memory forensics needs Volatility 3 (pip install volatility3); skipping the memory dump.")
            return
        folder = paths.captures_dir() / f"{run.analysis_id}-memory"
        folder.mkdir(parents=True, exist_ok=True)
        dump = folder / memory_forensics.DUMP_NAME
        banner = ""
        try:
            if not run.windows:
                banner = (await self._cmd(run, "cat /proc/version")).strip()
            self._notify_ui("Dumping guest memory...")
            start = time.monotonic()
            if not await self.vm_manager.dump_memory(run.guest_os, str(dump)):
                self._notify_ui(f"The {self.vm_manager.name} backend can't dump guest memory; skipping it.", "WARN")
                memory_forensics.remove(folder)
                return
        except (MemoryDumpError, GuestCommandError) as e:
            self._notify_ui(f"Memory dump failed: {e}", "WARN")
            memory_forensics.remove(folder)
            return
        size = dump.stat().st_size if dump.exists() else 0
        self._notify_ui(f"Guest memory dumped ({size >> 20} MB in {time.monotonic() - start:.0f} s)")
        run.memory_task = asyncio.create_task(self._memory_forensics(run, command, dump, banner))

    async def _memory_forensics(self, run, command, dump, banner):
        mcfg, kind = self.config["memory"], "windows" if run.windows else "linux"
        try:
            isf = None
            if kind == "linux":
                isf, problem = await asyncio.to_thread(memory_forensics.linux_symbols, banner, mcfg)
                if problem:  # Volatility still gets a go with symbols the analyst added
                    self._notify_ui(f"Memory forensics: {problem}", "WARN")
            confine = self.config["analysis"].get("isolate_parsers", True)
            self._notify_ui("Memory forensics: Volatility is reading the dump")
            return await asyncio.to_thread(memory_forensics.analyse, command, dump, kind, isf, mcfg, confine)
        finally:
            folder = dump.parent
            if mcfg["keep_dump"]:
                memory_forensics.remove(folder / "work")
            else:
                memory_forensics.remove(folder)

    async def _add_configs(self, run, findings):
        """Malware configurations in the sample, its dropped files and its memory dumps; their C2s join the IOCs."""
        captures = paths.captures_dir()
        targets = [("the sample", run.sample_path)]
        targets += [(f"dropped file {d['path']}", str(captures / f"{run.analysis_id}-dropped" / d["sha256"]))
                    for d in run.dropped]  # fmt: skip
        targets += [
            (f"a memory dump ({p.name[:12]})", str(p)) for p in (captures / f"{run.analysis_id}-dumps").glob("*.bin")
        ]
        try:
            found = await self._parse("configs", {"targets": targets[:200]})
        except Exception as e:  # noqa: BLE001  (extraction is extra)
            self._notify_ui(f"Configuration extraction failed: {e}", "WARN")
            return
        if not found:
            return
        findings["configs"] = found
        score, reasons = configs.findings(found)
        findings.update(score)
        findings["reasons"] += reasons
        for reason in reasons:
            self._notify_ui(reason["text"], "CRITICAL")
        await self.bus.publish(
            run.analysis_id,
            [("network", 0, "WARN", {"type": t, "value": v, "source": "config"}) for t, v in configs.iocs(found)],
        )

    async def _add_memory(self, run, findings):
        """Volatility's view of the guest's memory, and what in it counts against the sample."""
        if run.memory_task is None:
            return
        if not run.memory_task.done():
            self._notify_ui("Waiting for Volatility to finish...")
        try:
            raw = await run.memory_task
        except Exception as e:  # noqa: BLE001  (memory forensics is extra: the verdict goes on without it)
            self._notify_ui(f"Memory forensics failed: {e}", "WARN")
            return
        pids = {str(e.get("pid")) for e in interactive.scored(run.events) if e.get("pid")}
        manual = {str(e.get("pid")) for e in run.events if e.get("manual")}  # what the analyst opened isn't scored
        pids |= {str(m.get("pid")) for m in run.memory_matches if m.get("pid")} - manual
        summary = memory_forensics.summarise("windows" if run.windows else "linux", raw, pids)
        findings["memory"] = summary
        for key, why in summary["errors"].items():
            self._notify_ui(f"Memory forensics: {key} failed: {why}", "WARN")
        if not summary["checked"]:
            return
        found, reasons = memory_forensics.findings(summary)
        findings.update(found)
        findings["reasons"].extend(reasons)
        self._notify_ui(f"Memory forensics: {memory_forensics.describe(summary)}")
        for reason in reasons:
            self._notify_ui(f"Memory forensics: {reason['text']}", "WARN")

    async def _memory_scan(self, run):
        try:
            self._notify_ui("Running in-guest YARA memory scan...")
            if not await self.push_rules(run):
                return

            if not (await self._cmd(run, "command -v yara")).strip():
                # the analysis network is offline, so it can't be installed now
                self._notify_ui(
                    "YARA is not installed in the guest (rebuild the VM with `yemu vm create`); skipping memory scan.",
                    "WARN",
                )
                return
            # scan only the sample's own process tree (PIDs from the tracer's logs), one bounded call each;
            # a recursive scan of /proc takes minutes and mostly scans the guest OS
            if run.tracer == "ebpf":
                trace = q(run.guest_trace)
                listing = await self._cmd(
                    run,
                    f"{{ grep -o '\"data\": \"[EP] [0-9]*' {trace} | awk '{{print $3}}'; "
                    f"sed -n 's/.*\"data\": \"C [0-9]* [0-9]* [0-9]* 0 \\([0-9]*\\) .*/\\1/p' {trace}; }} "
                    "| sort -un | head -n 1000",
                )
                found = {p for p in listing.split() if p.isdigit()}
            else:
                listing = await self._cmd(run, f"ls -1 {q(run.workdir)}")
                found = {m.group(1) for m in map(STRACE_LOG.match, listing.split()) if m}
            traced = " ".join(sorted(found, key=int))
            alive = (await self._cmd(run, f"for p in {traced}; do [ -d /proc/$p ] && echo $p; done")).split()
            pids = run.scan_pids = [p for p in alive if p.isdigit()][:MAX_SCAN_PIDS]
            errors = f"{run.workdir}/yara.err"
            output = []
            for pid in pids:
                output.append(
                    await self._cmd(
                        run,
                        f"timeout 25 yara -C --print-meta --print-strings {q(run.guest_rules)} {pid} 2>>{q(errors)}",
                    )
                )
            if not pids:
                self._notify_ui("The sample's processes had already exited; nothing left in memory to scan.")
            err = (await self._cmd(run, f"head -n 3 {q(errors)} 2>/dev/null")).strip()
            if err:
                self._notify_ui(f"YARA reported errors in the guest: {err}", "WARN")
            run.memory_matches = self.yara_engine.parse_yara_cli_output("\n".join(output))
            for match in run.memory_matches:
                match["source"] = "memory"
                pid = str(match.get("pid", ""))
                if pid.isdigit():
                    match["process_name"] = (await self._cmd(run, f"cat /proc/{pid}/comm")).strip() or "[unreadable]"
                    match["exe_path"] = (await self._cmd(run, f"readlink -f /proc/{pid}/exe")).strip() or "[unreadable]"
                    cmdline = await self._cmd(run, f"cat /proc/{pid}/cmdline")
                    match["cmdline"] = cmdline.replace("\0", " ").strip() or "[unreadable]"
                self._notify_ui(f"YARA Memory Match: {match['rule']} (PID: {match['pid']})", "WARN")
            await self.bus.publish(run.analysis_id, [("yara", 0, "WARN", m) for m in run.memory_matches])
        except Exception as e:
            self._notify_ui(f"Memory scan failed: {e}", "WARN")

    async def _process_dumps(self, run):
        """Copies the suspicious regions of the sample's live processes out of the guest (Linux)."""
        if run.windows or not run.scan_pids or not self.config["memory"].get("process_dumps", True):
            return
        rules = await asyncio.to_thread(self.yara_engine.compiled_rules_file) if self.yara_engine else None

        async def scan(path):
            return await self._parse("yara_scan", {"rules": rules, "target": path}) if rules else []

        async def pull(guest, local, max_bytes):
            return await self.vm_manager.pull_file(run.guest_os, guest, local, max_bytes=max_bytes)

        names = {}
        for pid in run.scan_pids:
            names[int(pid)] = (await self._cmd(run, f"cat /proc/{int(pid)}/comm 2>/dev/null")).strip()[:64]
        try:
            run.dumps = await process_dumps.collect(
                lambda c: self._cmd(run, c), pull, scan, run.scan_pids, names, run.analysis_id, run.workdir,
                self._notify_ui,
            )  # fmt: skip
        except Exception as e:  # noqa: BLE001  (dumps are extra)
            self._notify_ui(f"Process dumps failed: {e}", "WARN")
            return
        for m in run.dumps["matches"]:
            self._notify_ui(f"YARA match in dumped memory of PID {m['pid']}: {m['rule']}", "WARN")
        run.memory_matches += run.dumps["matches"]

    async def _screenshots(self, run):
        """A screenshot of the guest every [analysis].screenshot_interval seconds while the sample runs."""
        interval = self.config["analysis"].get("screenshot_interval", 5)
        if not interval:
            return
        run.started_at = asyncio.get_running_loop().time()
        try:
            while await self._screenshot(run):
                await asyncio.sleep(interval)
        except asyncio.CancelledError:
            pass

    async def _screenshot(self, run, final=False):
        """Take one frame; False when there's no point taking more (cap reached, or the backend can't)."""
        acfg = self.config["analysis"]
        if not acfg.get("screenshot_interval", 5) or not run.analysis_id:
            return False
        if len(run.screens) >= acfg.get("max_screenshots", 30) + (1 if final else 0):
            return False
        folder = screenshots.folder(run.analysis_id)
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / f"{len(run.screens):03d}.png"
        try:
            if not await self.vm_manager.screenshot(run.guest_os, path):
                path.unlink(missing_ok=True)
                return False
        except Exception as e:  # noqa: BLE001  (a missing screenshot never stops an analysis)
            self.logger.info(f"Screenshot failed: {e}")
            path.unlink(missing_ok=True)
            return False
        if run.screens and filecmp.cmp(folder / run.screens[-1]["file"], path, shallow=False):
            path.unlink()  # nothing changed on screen since the last one
            return True
        loop_time = asyncio.get_running_loop().time()
        run.screens.append({"file": path.name, "t": round(loop_time - (run.started_at or loop_time), 1)})
        await self.bus.publish(run.analysis_id, [("screenshot", run.screens[-1]["t"], "INFO", dict(run.screens[-1]))])
        return True

    async def _simulate_user(self, run):
        """Moves and clicks the mouse while the sample runs, as a person would (yemu/core/user_sim.py)."""
        if self.config["analysis"].get("simulate_user", True):
            await user_sim.run(self.vm_manager, run.guest_os)

    async def _wait_for_exit(self, run):
        """Let the sample run until everything it started has exited, up to execution_wait from launch."""
        loop = asyncio.get_running_loop()
        if run.tracer == "ebpf":
            # processes adopted (P) and started (C) by the traced tree, minus those that exited (X); until the
            # first adoption the sample is still starting
            f = q(run.guest_trace)
            check = (
                f"p=$(grep -c '\"data\": \"P ' {f}); c=$(grep -c '\"data\": \"C ' {f}); "
                f"x=$(grep -c '\"data\": \"X ' {f}); "
                '{ [ "$p" -eq 0 ] || [ $((p + c - x)) -gt 0 ]; } && echo running'
            )
        else:
            traced = q(f"-o {run.workdir}/[s]trace")  # the [s] keeps the pattern from matching pgrep's own shell
            check = f"pgrep -f -- {traced} >/dev/null && echo running"
        while loop.time() < run.launched + run.execution_wait:
            if not (await self._cmd(run, check)).strip():
                break
            await asyncio.sleep(2)

    async def _collect(self, run):
        acfg = self.config["analysis"]
        self._notify_ui("Collecting behavioral logs...")
        if run.fakenet:
            try:
                await self._collect_fakenet(run)
            except Exception as e:
                self._notify_ui(f"Fake internet log collection failed: {e}", "WARN")
        if run.run_pcap:
            await self._collect_pcap(run, acfg["max_pcap_mb"])
        try:
            # one archive through the file channel: cat-ing big logs overflows the agent's reply
            w, ebpf = q(run.workdir), run.tracer == "ebpf"
            if ebpf:
                await live.stop(run)
                await self._stop_ebpf(run)
                await self._cmd(run, f"cd {w} && tar -czf trace.tgz trace.json bpftrace.log 2>/dev/null")
            else:
                await self._cmd(run, f"cd {w} && tar -czf strace.tgz strace.* 2>/dev/null")
            archive = f"{run.workdir}/{'trace' if ebpf else 'strace'}.tgz"
            # kept next to the PCAP: the raw logs, for anything the parsed events leave out
            local = str(paths.captures_dir() / f"{run.analysis_id}-{'ebpf' if ebpf else 'strace'}.tgz")
            if not await self.vm_manager.pull_file(run.guest_os, archive, local, max_bytes=MAX_STRACE_MB << 20):
                raise RuntimeError(f"could not copy the {self._tracer_name(run)} logs out of the guest")
            parsed = await self._parse("ebpf" if ebpf else "strace", {"archive": local})
            if parsed.get("lost"):
                self._notify_ui(
                    f"The eBPF tracer lost {parsed['lost']} events (the sample made syscalls faster than they "
                    "could be read); the behaviour shown is incomplete.",
                    "WARN",
                )
            run.events = parsed["events"]
            if run.run_gui and ebpf:
                interactive.attribute(run.events, run.guest_sample)
            await self._store_events(run, parsed["logs"])
        except Exception as e:
            self._notify_ui(f"{'eBPF trace' if run.tracer == 'ebpf' else 'Strace'} collection failed: {e}", "WARN")
        await self._disk_diff(run)

        execs = [e for e in run.events if e.get("action") == "execute" and e.get("path") == run.guest_sample]
        if run.kind != "deb" and execs and all(e.get("result") for e in execs):
            raise AnalysisAborted(
                f"The sample never ran: the guest refused to execute it ({execs[0]['result']}). "
                "YEMU runs Linux ELF binaries, scripts with a #! line and .deb packages."
            )

    async def _store_events(self, run, processes):
        keep = _keep_events(run.events, self.config["analysis"]["max_events"])
        run.dropped_events = len(run.events) - len(keep)
        await self.bus.publish(run.analysis_id, [(e["type"], e.get("timestamp", 0), "INFO", e) for e in keep])
        counts = Counter(e["type"] for e in run.events)
        summary = ", ".join(f"{n} {t}" for t, n in counts.most_common()) or "no events"
        self._notify_ui(f"Behavior: {processes} process(es), {summary}")
        if run.dropped_events:
            self._notify_ui(
                f"Stored {len(keep)} events; {run.dropped_events} more were dropped, failed calls and file "
                "reads first ([analysis].max_events).",
                "WARN",
            )

    def _diff_paths(self, run):
        sep = "\\" if run.kind == "windows" else "/"
        return tuple(f"{run.workdir}{sep}files.{name}" for name in ("before", "after", "diff"))

    async def _disk_manifest(self, run):
        """The guest's files before the sample runs, kept in YEMU's work folder (see core/disk_diff.py)."""
        if not self.config["analysis"]["disk_diff"]:
            return
        self._notify_ui("Recording the guest's files before the run...")
        before = self._diff_paths(run)[0]
        try:
            if run.kind == "windows":
                await run.windows.ps(disk_diff.windows_manifest(before), timeout=600)
            else:
                await self.vm_manager.run_command(run.guest_os, disk_diff.linux_manifest(before), timeout=600)
            run.manifest = True
        except GuestCommandError as e:
            self._notify_ui(f"Could not record the guest's files; no disk diff for this run: {e}", "WARN")

    async def _disk_diff(self, run):
        """Created, modified and deleted files, and the programs the run dropped (copied out, hashed, scanned)."""
        if not run.manifest:
            return
        before, after, report = self._diff_paths(run)
        try:
            if run.kind == "windows":
                await run.windows.ps(disk_diff.windows_manifest(after), timeout=600)
                await run.windows.ps(disk_diff.windows_diff(before, after, report, run.guest_sample), timeout=600)
            else:
                command = (
                    disk_diff.linux_manifest(after)
                    + "; "
                    + disk_diff.linux_diff(before, after, report, run.guest_sample)
                )
                await self.vm_manager.run_command(run.guest_os, command, timeout=600)
            local = paths.captures_dir() / f"{run.analysis_id}-diskdiff.tsv"
            if not await self.vm_manager.pull_file(run.guest_os, report, str(local), max_bytes=16 << 20):
                raise RuntimeError("could not copy the diff out of the guest")
            changes, dropped, total = disk_diff.parse_report(local.read_text(encoding="utf-8", errors="replace"))
        except Exception as e:
            self._notify_ui(f"Disk diff failed: {e}", "WARN")
            return
        await self.bus.publish(
            run.analysis_id,
            [("file", 0, "INFO", {"action": c["change"], "path": c["path"], "size": c["size"], "source": "diskdiff"})
             for c in changes],
        )  # fmt: skip
        counts = Counter(c["change"] for c in changes)
        more = f" (first {len(changes)} of {total} stored)" if total > len(changes) else ""
        self._notify_ui(
            f"Disk diff: {counts['created']} created, {counts['modified']} modified, {counts['deleted']} deleted"
            f"{more}; {len(dropped)} program(s) or script(s) dropped"
        )
        await self._dropped_files(run, dropped)

    async def _dropped_files(self, run, dropped):
        rules = await asyncio.to_thread(self.yara_engine.compiled_rules_file) if self.yara_engine else None
        folder = paths.captures_dir() / f"{run.analysis_id}-dropped"
        for d in dropped:
            d["yara"] = []
            if d["size"] <= disk_diff.MAX_DROPPED_MB << 20:
                folder.mkdir(parents=True, exist_ok=True)
                local = folder / d["sha256"]  # named by content: no guest-chosen names on the host
                try:
                    got = await self.vm_manager.pull_file(
                        run.guest_os, d["path"], str(local), max_bytes=disk_diff.MAX_DROPPED_MB << 20
                    )
                    if got and rules:
                        found = await self._parse("yara_scan", {"rules": rules, "target": str(local)})
                        for m in found:
                            m.update(source="dropped", path=d["path"])
                            self._notify_ui(f"YARA match in dropped file {d['path']}: {m['rule']}", "WARN")
                        run.dropped_matches += found
                        d["yara"] = sorted({m["rule"] for m in found})
                except Exception as e:
                    self._notify_ui(f"Could not scan dropped file {d['path']}: {e}", "WARN")
            run.dropped.append(d)
        if run.dropped:
            await self.bus.publish(
                run.analysis_id,
                [("file", 0, "WARN" if d["yara"] else "INFO", {"action": "dropped", **d, "source": "diskdiff"})
                 for d in run.dropped],
            )  # fmt: skip

    async def _collect_pcap(self, run, max_mb):
        try:
            self._notify_ui("Stopping packet capture and collecting PCAP...")
            if run.host_pcap:
                join_capture(run.host_pcap)  # the guest rebooted: QEMU restarted and captured the rest apart
                if not os.path.exists(run.host_pcap):
                    raise RuntimeError("QEMU wrote no capture file")
                if os.path.getsize(run.host_pcap) > max_mb << 20:
                    run.pcap_too_big = True  # QEMU on Windows holds it open until its process is gone
                    raise RuntimeError(f"the capture is over the {max_mb} MB limit; not kept")
                await self._pcap_iocs(run, run.host_pcap)
                return
            await self._cmd(run, "pkill -INT tcpdump; sleep 1; sync")
            size = (await self._cmd(run, f"stat -c %s {q(run.guest_pcap)} 2>/dev/null")).strip()
            if not size.isdigit():
                self._notify_ui("No packet capture was produced in the guest.", "WARN")
                return
            if int(size) > max_mb * 1024 * 1024:
                self._notify_ui(
                    f"Capture is {int(size) / 1048576:.0f} MB, over the {max_mb} MB limit; not copied.", "WARN"
                )
                return
            local_pcap = str(paths.captures_dir() / f"{run.analysis_id}.pcap")
            if not await self.vm_manager.pull_file(run.guest_os, run.guest_pcap, local_pcap, max_bytes=max_mb << 20):
                raise RuntimeError("no capture file came back from the guest")
            await self._pcap_iocs(run, local_pcap)
        except Exception as e:
            self._notify_ui(f"PCAP collection failed: {e}", "WARN")

    async def _remove_pcap(self, run):
        for _ in range(20):
            try:
                return os.remove(run.host_pcap)
            except PermissionError:
                await asyncio.sleep(1)
        self._notify_ui(f"Could not delete the oversized capture {run.host_pcap}", "WARN")

    async def _parse(self, task, args):
        """Parse untrusted data (the sample, guest logs, captures) in a locked-down process, off the event loop.
        [analysis].isolate_parsers = false runs the same parser in this process instead."""
        acfg = self.config["analysis"]
        if not acfg.get("isolate_parsers", True):
            return await asyncio.to_thread(isolate.run_inline, task, args)
        memory_mb = acfg.get("parser_memory_mb", 2048)
        if task in ("yara_scan", "static_info"):
            # the target is mapped, and Windows charges a mapped file to the job's memory limit: add its size, so
            # the parser's own memory stays capped while a file of any size can be scanned
            memory_mb += os.path.getsize(args["target"]) >> 20
        result, lockdown = await asyncio.to_thread(
            isolate.run, task, args, timeout=acfg.get("parser_timeout", 300), memory_mb=memory_mb
        )
        self.logger.debug("%s parsed in a worker (%s)", task, ", ".join(lockdown) or "no limits applied")
        return result

    async def _pcap_iocs(self, run, pcap):
        iocs = await self._parse("pcap", {"path": pcap})
        await self.bus.publish(
            run.analysis_id, [("network", 0, "INFO", {"type": t, "value": v, "source": "pcap"}) for t, v in iocs]
        )

    async def _threat_intel(self, run, findings):
        """Adds abuse.ch matches (downloaded lists, checked locally) to the findings."""
        icfg = self.config["intel"]
        if not icfg["enabled"]:
            return
        from yemu.core import threat_intel

        try:
            index = await asyncio.to_thread(threat_intel.IntelIndex, icfg)
            if not len(index):
                return
            matches = await asyncio.to_thread(
                index.match_run,
                interactive.scored(run.events),
                run.fakenet_rows,
                sha256=run.sha256,
                ignore_ips=fake_ips(self.config["fakenet"]),
                dropped={d["sha256"]: d["path"] for d in run.dropped},
                embedded=run.static_info.get("indicators"),
                fetched=(run.source_url or {}).get("chain"),
            )
        except Exception as e:  # a broken list must never cost the verdict
            self._notify_ui(f"Threat intelligence check failed: {e}", "WARN")
            return
        findings["intel_matches"] = matches
        findings["intel_network"] = sum(m["kind"] not in ("sha256", "md5") for m in matches)
        findings.update(threat_intel.hash_findings(matches, run.signer))
        for m in matches:
            text = threat_intel.describe(m, run.signer)
            findings["reasons"].append({"kind": "intel", "text": text})
            self._notify_ui(f"Threat intelligence: {text}", "WARN")

    async def _add_lookups(self, run, findings):
        """[enrichment]'s online lookups: a hit is scored like a hash on an abuse.ch list; the rest is reported."""
        if run.lookup_task is None:
            return
        from yemu.core import threat_intel

        try:
            results, problems = await run.lookup_task
        except Exception as e:
            self._notify_ui(f"Online hash lookup failed: {e}", "WARN")
            return
        for problem in problems:
            self._notify_ui(f"Online hash lookup: {problem}", "WARN")
        least = self.config["enrichment"]["virustotal_min_detections"]
        matches = enrichment.as_matches(results, run.sha256, least)
        findings["lookups"] = results
        for result in results:
            if not any(m["source"] == result["source"] for m in matches):
                text = enrichment.describe(result, least)
                findings["reasons"].append({"kind": "lookup", "text": text})
                self._notify_ui(f"Online hash lookup: {text}")
        if not matches:
            return
        findings["intel_matches"] = findings.get("intel_matches", []) + matches
        findings.update(threat_intel.hash_findings(findings["intel_matches"], run.signer))
        for m in matches:
            text = threat_intel.describe(m, run.signer)
            findings["reasons"].append({"kind": "intel", "text": text})
            self._notify_ui(f"Online hash lookup: {text}", "WARN")

    async def _add_capa(self, run, findings):
        """capa's result for the report; not scored (ordinary programs have many of the same capabilities)."""
        if run.capa_task is None:
            return
        if not run.capa_task.done():
            self._notify_ui("Waiting for capa to finish...")
        try:
            result = await run.capa_task
        except Exception as e:
            self._notify_ui(f"capa failed: {e}", "WARN")
            return
        if result:
            findings["capa"] = {**result, "techniques": capa_scan.techniques(result)}

    async def _score_and_save(self, run, status):
        from yemu.core.threat_scorer import ThreatScorer, rule_scores, signature_reasons

        yara_matches = run.static_matches + run.memory_matches + run.dropped_matches
        verdict, score = None, 0
        findings: dict[str, Any] = {"reasons": []}
        try:
            self._notify_ui("Computing threat score...")
            findings = await asyncio.to_thread(
                heuristics.analyse,
                interactive.scored(run.events),
                kind=run.kind,
                fake_ips=fake_ips(self.config["fakenet"]),
            )
            static_info.add_findings(findings, run.static_info)
            online.add_findings(findings, run)
            if run.origin:
                findings["archive"] = run.origin
            if run.source_url:
                findings["url"] = run.source_url
                page = run.source_url.get("page") or {}
                if page.get("forms_with_password"):
                    findings["reasons"].append(
                        {"kind": "url", "text": "The page asks for a password (a possible phishing page)."}
                    )
            if run.screens:
                findings["screenshots"] = run.screens
            await self._add_capa(run, findings)
            await self._add_memory(run, findings)
            if run.dumps.get("regions"):
                findings["process_dumps"] = run.dumps["regions"]
                found, reasons = process_dumps.findings(run.dumps)
                if found and not findings.get("memory_injected"):  # Volatility may have said so already
                    findings.update(found)
                    findings["reasons"] += reasons
            await self._add_configs(run, findings)
            await self._threat_intel(run, findings)
            pcap = paths.captures_dir() / f"{run.analysis_id}.pcap"
            if not run.pcap_too_big and (
                found := await suricata.scan(
                    self.config["suricata"], pcap, run.fakenet_rows, self._parse, self._notify_ui
                )
            ):
                findings["suricata"] = found
            if found := await sigma.scan(
                self.config["sigma"], run.events, run.windows, run.fakenet_rows, self._parse, self._notify_ui
            ):
                findings["sigma"] = found
            findings["reasons"] += signature_reasons(findings)
            if run.interaction and (
                run.interaction.steps or run.interaction.plan["files"] or run.interaction.plan["links"]
            ):
                findings["interaction"] = run.interaction.report()
            await self._add_lookups(run, findings)
            scorer = ThreatScorer(self.config["scoring"])
            score = scorer.compute({**findings, "yara_scores": list(rule_scores(yara_matches).values())})
            verdict = scorer.get_verdict(score)
            if status != "completed":
                self._notify_ui(f"Verdict is based on partial results (analysis {status}).", "WARN")
            self._notify_ui(
                f"Analysis complete. Verdict: {verdict} (Score: {score})", "CRITICAL" if score >= 70 else "INFO"
            )
            await self.db.update_analysis(
                run.analysis_id,
                threat_score=score,
                verdict=verdict,
                yara_matches=yara_matches,
                scoring={"weights": scorer.weights, "findings": findings, "timings": self._timings(run)},
            )
        except Exception as e:
            self._notify_ui(f"Threat scoring failed: {e}", "WARN")

        try:
            self._notify_ui("Saving report...")
            report = {
                "filename": os.path.basename(run.sample_path),
                "sha256": run.sha256,
                "md5": run.md5,
                "score": score,
                "verdict": verdict or "unknown",
                "status": status,
                "yara_matches": yara_matches,
                "findings": findings.get("reasons", []),
                "events_dropped": run.dropped_events,
            }
            await self.db.update_analysis(run.analysis_id, report_json=report)
            from yemu.storage.report_store import ReportStore

            store = ReportStore()
            store.save_json(run.analysis_id, report)
            store.generate_pdf(run.analysis_id, report)
            self._notify_ui("Report saved successfully.", "INFO")
        except Exception as e:
            self._notify_ui(f"Failed to save report: {e}", "WARN")
        await self._similar(run)
