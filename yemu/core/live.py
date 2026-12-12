"""
Live events from a Linux guest traced with eBPF: about once a second, what the trace gained since the last read
goes through the guest agent to a long-lived locked-down worker (isolate.Stream), and the processes it shows
are published on the run's event bus as "live" events while the sample runs.

Live events are a preview: they aren't stored, scored or reported. At the end of the run the whole trace is
parsed as before, and that is the record. strace guests have no live view (strace's logs are read at the end).
"""

import asyncio
import base64
import shlex

from yemu.core import isolate

POLL = 1.0  # seconds between reads of the trace
MAX_CHUNK = 256 << 10  # bytes per read; a faster trace is read again at once
MAX_SHOWN = 100  # processes named in the progress log per run; the live events go on regardless
q = shlex.quote


def start(orch, run):
    """Follow the run's eBPF trace in the background, if it has one."""
    if run.tracer == "ebpf" and run.analysis_id:
        run.live_task = asyncio.create_task(follow(orch, run))


async def stop(run):
    task, run.live_task = run.live_task, None
    if task and not task.done():
        task.cancel()
        try:
            await task
        except (asyncio.CancelledError, Exception):  # noqa: BLE001  (the live view never fails a run)
            pass


async def read_chunk(orch, run, offset):
    """The trace's bytes from offset, at most MAX_CHUNK, exactly (base64 keeps the byte count right)."""
    out = await orch._cmd(
        run, f"tail -c +{offset + 1} {q(run.guest_trace)} 2>/dev/null | head -c {MAX_CHUNK} | base64 -w0"
    )
    return base64.b64decode(out.strip() or b"", validate=False)


async def follow(orch, run, poll=POLL):
    acfg = orch.config["analysis"]
    stream = isolate.Stream(
        "ebpf_live",
        memory_mb=acfg.get("parser_memory_mb", 1024),
        cpu_seconds=acfg["timeout"],
        confine=acfg.get("isolate_parsers", True),
    )
    offset, shown, warned = 0, 0, False
    try:
        while True:
            try:
                data = await read_chunk(orch, run, offset)
            except Exception:  # noqa: BLE001  (a busy or restarting agent: try again next time)
                data = b""
            end = data.rfind(b"\n")
            if end >= 0:
                offset += end + 1  # a line cut off at the end of the chunk is read whole next time
                lines = data[: end + 1].decode("utf-8", "replace").splitlines()
                try:
                    result = await stream.feed({"lines": lines})
                except isolate.ParserError as error:
                    if not warned:
                        orch._notify_ui(f"Live view: {error}; the report will still have everything.", "WARN")
                        warned = True
                    if stream.started > stream.restarts:  # the worker keeps failing: no more live view
                        return
                    await asyncio.sleep(poll)
                    continue
                events = result.get("events", [])
                await orch.bus.publish(run.analysis_id, [("live", e.get("timestamp", 0), "INFO", e) for e in events])
                for e in events:
                    if e.get("action") != "execute" or shown > MAX_SHOWN:
                        continue
                    shown += 1
                    if shown > MAX_SHOWN:
                        orch._notify_ui("Live: more processes are starting; the report will list them all.")
                    else:
                        orch._notify_ui(f"Live: {e['process_name']} started (PID {e['pid']}): {e['cmdline'][:200]}")
            if len(data) < MAX_CHUNK:
                await asyncio.sleep(poll)
    finally:
        await stream.close()
