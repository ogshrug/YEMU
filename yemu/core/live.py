"""
Live events while the sample runs: about once a second, what the guest logged since the last read goes through the
guest agent to a long-lived locked-down worker (isolate.Stream), and the sample's processes, files, registry and
connections it shows are published on the run's event bus as "live" events.

- Linux guests traced with eBPF: the trace file, by byte offset.
- Windows guests with Sysmon: the Sysmon event log, by record ID (yemu/core/sysmon.py).

Live events are a preview: they aren't stored, scored or reported. At the end of the run the logs are parsed in
full as before, and that is the record. Only when a sample takes a Linux VM down is the trace read so far used.
strace guests have no live view (strace's logs are read at the end).
"""

import asyncio
import base64
import shlex

from yemu import paths
from yemu.core import isolate, sysmon

POLL = 1.0  # seconds between reads
MAX_CHUNK = 256 << 10  # bytes of the eBPF trace per read; a faster trace is read again at once
SYSMON_BATCH = 200  # Sysmon events per read: a busy guest takes long over each one (ToXml)
MAX_SHOWN = 100  # processes named in the progress log per run; the live events go on regardless
MAX_KEPT = 256 << 20  # bytes of the trace kept on the host, for when the sample takes the VM down
q = shlex.quote


def kept(run):
    """The eBPF trace as far as it was read during the run."""
    return paths.captures_dir() / f"{run.analysis_id}-live-trace.json"


def start(orch, run):
    """Follow the run's eBPF trace or Sysmon log in the background, if it has one."""
    if not run.analysis_id:
        return
    if run.tracer == "ebpf":
        run.live_task = asyncio.create_task(follow(orch, run, Ebpf(orch, run)))
    elif getattr(run, "sysmon_from", None) is not None:
        run.live_task = asyncio.create_task(follow(orch, run, Sysmon(orch, run)))


async def stop(run):
    task, run.live_task = run.live_task, None
    if task and not task.done():
        task.cancel()
        try:
            await task
        except (asyncio.CancelledError, Exception):  # noqa: BLE001  (the live view never fails a run)
            pass


class Ebpf:
    kind = "ebpf_live"

    def __init__(self, orch, run):
        self.orch, self.run, self.offset = orch, run, 0

    async def read(self):
        """(request for the worker or None, whether there's more to read at once)."""
        data = await read_chunk(self.orch, self.run, self.offset)
        end = data.rfind(b"\n")
        if end < 0:
            return None, False
        self.offset += end + 1  # a line cut off at the end of the chunk is read whole next time
        if self.offset <= MAX_KEPT:
            await asyncio.to_thread(self._keep, data[: end + 1])
        return {"lines": data[: end + 1].decode("utf-8", "replace").splitlines()}, len(data) >= MAX_CHUNK

    def _keep(self, data):
        with open(kept(self.run), "ab") as f:
            f.write(data)

    def done(self, result):
        pass


class Sysmon:
    kind = "sysmon_live"

    def __init__(self, orch, run):
        self.orch, self.run = orch, run
        self.last = run.sysmon_live_from if run.sysmon_live_from is not None else run.sysmon_from

    async def read(self):
        out = await self.run.windows.ps(sysmon.query(self.last, SYSMON_BATCH), timeout=30)
        if "<Event" not in out:
            return None, False
        request = {"xml": out, "sample": self.run.guest_sample, "skew": self.run.clock_skew}
        return request, out.count("</Event>") >= SYSMON_BATCH

    def done(self, result):
        last = result.get("last")
        if isinstance(last, int) and last > self.last:
            self.last = last


async def read_chunk(orch, run, offset):
    """The trace's bytes from offset, at most MAX_CHUNK, exactly (base64 keeps the byte count right)."""
    out = await orch._cmd(
        run, f"tail -c +{offset + 1} {q(run.guest_trace)} 2>/dev/null | head -c {MAX_CHUNK} | base64 -w0"
    )
    return base64.b64decode(out.strip() or b"", validate=False)


async def follow(orch, run, source, poll=POLL):
    acfg = orch.config["analysis"]
    stream = isolate.Stream(
        source.kind,
        memory_mb=acfg.get("parser_memory_mb", 1024),
        cpu_seconds=acfg["timeout"],
        confine=acfg.get("isolate_parsers", True),
    )
    shown, warned = 0, False
    try:
        while True:
            try:
                request, more = await source.read()
            except Exception:  # noqa: BLE001  (a busy or restarting agent: try again next time)
                request, more = None, False
            if request is not None:
                try:
                    result = await stream.feed(request)
                except isolate.ParserError as error:
                    if not warned:
                        orch._notify_ui(f"Live view: {error}; the report will still have everything.", "WARN")
                        warned = True
                    if stream.started > stream.restarts:  # the worker keeps failing: no more live view
                        return
                    result, more = {}, False
                source.done(result)
                events = [e for e in result.get("events", []) if isinstance(e, dict)]
                await orch.bus.publish(run.analysis_id, [("live", e.get("timestamp", 0), "INFO", e) for e in events])
                for e in events:
                    if e.get("type") != "process" or e.get("action") != "execute" or shown > MAX_SHOWN:
                        continue
                    shown += 1
                    if shown > MAX_SHOWN:
                        orch._notify_ui("Live: more processes are starting; the report will list them all.")
                    else:
                        name, pid, cmdline = e.get("process_name", "?"), e.get("pid", "?"), str(e.get("cmdline", ""))
                        orch._notify_ui(f"Live: {name} started (PID {pid}): {cmdline[:200]}")
            if not more:
                await asyncio.sleep(poll)
    finally:
        await stream.close()
