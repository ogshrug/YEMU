import asyncio
import logging
import os
import re
import secrets
import time
from datetime import datetime
from typing import Any

from yemu import config as yemu_config
from yemu import paths
from yemu.core import (
    capa_scan,
    enrichment,
    events,
    interactive,
    interactivity,
    isolate,
    live,
    lived_in,
    memory_forensics,
    online,
    openers,
    reboot,
    tlsh_hash,
)
from yemu.core.stages.collection import Collection
from yemu.core.stages.common import (
    AS_ANALYST,
    AS_ROOT,
    CLOCK_SLACK,
    DROP_SUDO,
    MAX_SCAN_PIDS,
    AnalysisAborted,
    _hash_file,
    check_guest_space,
    q,
    sample_kind,
)
from yemu.core.stages.findings import Findings
from yemu.core.stages.memory import Memory
from yemu.core.stages.network import Network
from yemu.core.stages.tracing import Tracing
from yemu.core.stages.windows import Windows
from yemu.core.vm_backend import GuestCommandError, create_backend, lock_vm
from yemu.core.windows_guest import WindowsGuest, setup_paths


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
        self.trace_error = None  # why the behaviour trace couldn't be collected: the run doesn't count as completed
        self.not_started = None  # why Windows refused to start the sample: nothing was observed, so no verdict either
        self.session = None  # an interactive session's clock (Add time, Stop and report)
        self.interaction = self.interaction_blob = self.interaction_folder = None  # automated interactivity
        self.kind = sample_kind(sample_path) if os.path.isfile(sample_path) else "unknown"
        self.sha256 = self.md5 = ""
        self.size = 0
        self.origin: dict | None = None  # the archive the sample came out of
        self.source_url: dict | None = None  # the URL fetch it came from (url_fetch.summary)
        self.screens: list[dict] = []  # screenshots taken while it ran: {file, t}
        self.started_at = 0.0  # loop time the sample started, for the screenshots' timestamps
        self.static_matches = []
        self.static_info: dict = {}  # static_info.analyse of the sample
        self.capa_task: asyncio.Task | None = None  # capa runs alongside the VM; awaited when scoring
        self.lookup_task: asyncio.Task | None = None  # [enrichment]'s online hash lookups, likewise
        self.tlsh_task: asyncio.Task | None = None  # the similarity hash, likewise
        self.memory_matches = []
        self.processes = []  # Linux: (program, command line) of those, as they call themselves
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
        self.live_task = None  # live.follow: the eBPF trace or the Sysmon log read while the run goes on
        self.sysmon_from = None  # Windows: the Sysmon record the run starts after (None: no Sysmon)
        self.sysmon_live_from = None  # ... and the one the live view starts after: the newest at the launch


class Orchestrator(Tracing, Network, Windows, Memory, Collection, Findings):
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
        if run.killed:
            return  # cancelling twice would interrupt the power-off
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
            for task in (run.capa_task, run.lookup_task, run.tlsh_task):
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
                if run.killed:  # Stop and kill before the VM was even started
                    raise asyncio.CancelledError
                run.pipeline_task = asyncio.ensure_future(self._pipeline(run))
                await asyncio.wait_for(run.pipeline_task, timeout=self._time_limit(run))
                if run.keep_vm:
                    status = "manual"
                elif run.not_started:
                    status, error = "failed", f"Windows did not start the sample: {run.not_started}"
                elif run.trace_error:
                    status, error = "failed", f"The sample's behaviour could not be recorded: {run.trace_error}"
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
                live.kept(run).unlink(missing_ok=True)
                self._notify_ui("Cleaning up VM...")
                try:
                    if await self.vm_manager.stop_vm(run.guest_os) is False:
                        raise RuntimeError("the VM may still be running")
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
        # plain byte counting, no parsing, so no worker; seconds for a big file, so the VM doesn't wait for it
        run.tlsh_task = asyncio.create_task(asyncio.to_thread(tlsh_hash.hash_file, run.sample_path))
        # headers, sections, imports and strings: untrusted parsing, in a worker of its own beside YARA's
        headers = asyncio.create_task(self._parse("static_info", {"target": run.sample_path}))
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
        try:
            run.static_info = await headers
            self._notify_ui(f"File type: {run.static_info['type']}")
            for text in run.static_info.get("strong", []):
                self._notify_ui(f"Static analysis: {text}", "WARN")
        except Exception as e:
            self._notify_ui(f"Static file analysis failed: {e}", "WARN")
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
                    isolate.run, "capa", args, timeout=acfg.get("capa_timeout", 300),
                    memory_mb=acfg.get("capa_memory_mb", 4096) + (os.path.getsize(run.sample_path) >> 20),
                )  # fmt: skip
        except Exception as e:
            self._notify_ui(f"capa could not analyse the file: {e}", "WARN")
            return {"error": str(e)[:300]}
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
            try:
                await interactivity.start_windows(self, run)
            except (GuestCommandError, OSError) as e:
                if not interactivity.launches_sample(run):
                    raise  # nothing would open the attachments
                # the sample is already running, and may be why (it blocks programs, or restarts Windows)
                run.interaction.tasks = []
                self._notify_ui(f"Automated interactivity could not be started: {e}", "WARN")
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
                try:
                    await run.windows.collect()
                except (GuestCommandError, OSError) as e:
                    self._notify_ui(f"The VM stopped answering ({e}); waiting to see if Windows restarted...", "WARN")
                    if not await reboot.came_back(self, run, timeout=reboot.COLLECT_TIMEOUT):
                        raise
                    await run.windows.collect()  # Procmon's log and Sysmon's are on the disk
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
                run.trace_error = str(e)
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
        except (GuestCommandError, OSError) as e:
            if run.run_gui or not await self._collect_kept(run, e):
                raise
            return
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

    async def _check_isolated(self, run):
        """Stops the run when the VM's network reaches out and that isn't allowed."""
        vm = self.vm_manager
        exposed = await vm.find_internet_facing_networks(run.guest_os)
        if exposed:
            where = f"{run.guest_os} is not isolated ({', '.join(exposed)} can reach the host LAN/internet)"
            if vm.nat_reaches_host:
                # QEMU's NAT also reaches the host's own loopback services: never detonate there
                raise AnalysisAborted(f"{where}. Move it to the isolated network first (rebuild the VM).")
            if not self.config["network"]["allow_internet"]:
                raise AnalysisAborted(f"{where}. Set [network].allow_internet = true to run samples online.")
            self._notify_ui(f"WARNING: {where}. Samples may contact live infrastructure.", "CRITICAL")

    async def _prepare_vm(self, run):
        vm = self.vm_manager
        self._notify_ui("Verifying VM environment...")
        ok, msg = await vm.verify_environment(run.guest_os)
        if not ok:
            raise AnalysisAborted(f"VM verification failed: {msg}")

        await self._check_isolated(run)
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
        if vm.snapshot_restores_network:
            await self._check_isolated(run)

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
        if not await vm.inject_file_via_agent(run.guest_os, run.sample_path, run.guest_sample):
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
