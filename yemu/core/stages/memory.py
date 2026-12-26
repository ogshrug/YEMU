"""Memory: the YARA scan of the sample's processes, dumps, memory forensics and config extraction."""

import asyncio
import time

from yemu import paths
from yemu.core import (
    configs,
    interactive,
    memory_forensics,
    process_dumps,
)
from yemu.core.stages.common import MAX_SCAN_PIDS, STRACE_LOG, Stage, q
from yemu.core.vm_backend import GuestCommandError, MemoryDumpError


class Memory(Stage):
    async def push_rules(self, run):
        """Copy the compiled rules to run.guest_rules for the in-guest yara; False (and a warning) if it can't."""
        if not self.yara_engine:
            self._notify_ui("No YARA engine available; skipping memory scan.", "WARN")
            return False
        local_rules = await asyncio.to_thread(self.yara_engine.compiled_rules_file)
        if not local_rules:
            self._notify_ui("No YARA rules are loaded; skipping memory scan.", "WARN")
            return False
        return await self.vm_manager.inject_file_via_agent(run.guest_os, local_rules, run.guest_rules)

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
            listing = await self._cmd(
                run,
                f"for p in {' '.join(pids)}; do echo \"$(readlink /proc/$p/exe)|"
                "$(head -c 300 /proc/$p/cmdline | tr '\\0\\n' '  ')\"; done",
            )
            run.processes = [(exe, cmdline.strip()) for exe, sep, cmdline in
                             (line.partition("|") for line in listing.splitlines()) if sep]  # fmt: skip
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
