"""After the run: screenshots, the simulated user, waiting for the sample, and collecting its events, files, disk
changes and capture."""

import asyncio
import filecmp
import os
import tarfile
from collections import Counter

from yemu import paths
from yemu.core import (
    disk_diff,
    interactive,
    isolate,
    live,
    screenshots,
    user_sim,
)
from yemu.core.qemu_backend import join_capture
from yemu.core.stages.common import MAX_STRACE_MB, AnalysisAborted, Stage, _keep_events, q
from yemu.core.vm_backend import GuestCommandError


class Collection(Stage):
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
            run.trace_error = str(e)
            self._notify_ui(f"{'eBPF trace' if run.tracer == 'ebpf' else 'Strace'} collection failed: {e}", "WARN")
        await self._disk_diff(run)

        execs = [e for e in run.events if e.get("action") == "execute" and e.get("path") == run.guest_sample]
        if run.kind != "deb" and execs and all(e.get("result") for e in execs):
            raise AnalysisAborted(
                f"The sample never ran: the guest refused to execute it ({execs[0]['result']}). "
                "YEMU runs Linux ELF binaries, scripts with a #! line and .deb packages."
            )

    async def _collect_kept(self, run, error):
        """The VM is gone (the sample shut it down, restarted or broke it): its trace as far as it was read live.
        False when there is none."""
        await live.stop(run)
        trace = live.kept(run)
        if not trace.is_file():
            return False
        self._notify_ui(f"The VM stopped answering ({error}); using what was recorded until then.", "WARN")
        archive = str(paths.captures_dir() / f"{run.analysis_id}-ebpf.tgz")

        def pack():
            with tarfile.open(archive, "w:gz") as tar:
                tar.add(trace, "trace.json")

        await asyncio.to_thread(pack)
        parsed = await self._parse("ebpf", {"archive": archive})
        run.events = parsed["events"]
        if run.events:
            await self._store_events(run, parsed["logs"])
        return bool(run.events)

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
        own = set()  # what a signed installer put down that the same publisher signed
        if run.signer and run.windows:
            try:
                own = await run.windows.signed_alike([d["path"] for d in dropped])
            except Exception as e:
                self._notify_ui(f"Could not check the dropped files' signatures: {e}", "WARN")
        for d in dropped:
            d["yara"] = []
            if d["path"] in own:
                d["signer"] = run.signer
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
                            m.update(
                                source="dropped", path=d["path"], **({"signer": run.signer} if "signer" in d else {})
                            )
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
