import asyncio
import base64
import json
import time

import pytest

from yemu.core import events, isolate, live
from yemu.core.ebpf_trace import LiveParser


def rec(kind, pid, ns, nr=0, n1=0, text=""):
    return json.dumps({"type": "printf", "data": f"{kind} {pid} {pid} {ns} {nr} {n1} 0 0 :: {text}\n"})


TRACE = [
    json.dumps({"type": "printf", "data": "T 0 0 0 0 1000000000 0 0 :: 1700000001.000000\n"}),
    rec("P", 100, 2_000_000_000),
    rec("C", 100, 2_100_000_000, n1=101),
    rec("E", 101, 2_200_000_000, nr=59, text="/usr/bin/curl"),
    rec("A", 101, 2_200_000_000, nr=59, n1=0, text="curl"),
    rec("A", 101, 2_200_000_000, nr=59, n1=1, text="http://update.example-cdn.net/stage2"),
    rec("R", 101, 2_300_000_000, n1=0),
    rec("E", 101, 2_400_000_000, nr=59, text="/nonexistent"),
    rec("R", 101, 2_400_000_000, n1=-2),  # ENOENT: nothing started
    rec("X", 101, 2_500_000_000, n1=7 << 8),
]


def test_the_live_parser_follows_processes_across_chunks():
    parser = LiveParser()
    first = parser.feed(TRACE[:5])["events"]  # the execve's arguments arrive in two chunks
    second = parser.feed(TRACE[5:])["events"]
    assert [e["action"] for e in first] == ["fork"]
    assert first[0] == {"type": "process", "action": "fork", "pid": "101", "ppid": "100", "timestamp": 1700000002.1}
    assert [e["action"] for e in second] == ["execute", "exit"]  # the failed execve isn't a process start
    started, ended = second
    assert started["cmdline"] == "curl http://update.example-cdn.net/stage2"
    assert started["ppid"] == "100" and started["process_name"] == "curl"
    assert ended["code"] == 7


@pytest.mark.asyncio
async def test_the_stream_worker_keeps_its_state_survives_bad_input_and_restarts():
    stream = isolate.Stream("ebpf_live", timeout=60)
    try:
        assert (await stream.feed({"lines": TRACE[:5]}))["events"][0]["action"] == "fork"
        with pytest.raises(isolate.ParserError):
            await stream.feed({"no lines": 1})  # reported; the worker carries on
        result = await stream.feed({"lines": TRACE[5:]})
        assert result["events"][0]["cmdline"].startswith("curl ")  # the arguments from the first chunk were kept
        await stream.close()  # as if it died: the next request starts a new one
        assert (await stream.feed({"lines": TRACE[:3]}))["events"][0]["action"] == "fork"
        assert stream.started == 2
    finally:
        await stream.close()


class FakeGuest:
    """A guest whose trace grows while the run goes on; _cmd answers the follower's reads like the agent."""

    def __init__(self):
        self.trace = b""
        self.config = {"analysis": {"timeout": 600, "parser_memory_mb": 1024, "isolate_parsers": True}}
        self.bus = events.EventBus()
        self.messages = []

    async def _cmd(self, run, command):
        start = int(command.split("tail -c +", 1)[1].split()[0]) - 1
        return base64.b64encode(self.trace[start : start + live.MAX_CHUNK]).decode()

    def _notify_ui(self, message, severity="INFO"):
        self.messages.append(message)


class Run:
    tracer = "ebpf"
    analysis_id = 1
    guest_trace = "/tmp/yemu-1/trace.json"
    live_task = None


@pytest.mark.asyncio
async def test_a_new_process_is_published_within_three_seconds():
    guest, run = FakeGuest(), Run()
    seen = []
    guest.bus.subscribe(lambda batch: seen.extend((time.monotonic(), e) for e in batch))
    live.start(guest, run)
    try:
        await asyncio.sleep(1.5)
        guest.trace += ("\n".join(TRACE[:6]) + "\n").encode()
        guest.trace += TRACE[6][:20].encode()  # half a line: read whole next time
        written = time.monotonic()
        while not any(e.data.get("action") == "fork" for _, e in seen) and time.monotonic() - written < 5:
            await asyncio.sleep(0.05)
        forked = next(t for t, e in seen if e.data.get("action") == "fork")
        assert forked - written < 3
        guest.trace += (TRACE[6][20:] + "\n" + "\n".join(TRACE[7:]) + "\n").encode()
        while not any(e.data.get("action") == "exit" for _, e in seen) and time.monotonic() - written < 8:
            await asyncio.sleep(0.05)
    finally:
        await live.stop(run)
    actions = [e.data["action"] for _, e in seen]
    assert actions == ["fork", "execute", "exit"]
    assert all(e.type == "live" and e.kind == "process" for _, e in seen)
    assert any(m.startswith("Live: curl started (PID 101)") for m in guest.messages)
    assert run.live_task is None


@pytest.mark.asyncio
async def test_the_live_view_stops_when_its_worker_keeps_failing(monkeypatch):
    guest, run = FakeGuest(), Run()
    guest.trace = ("\n".join(TRACE) + "\n").encode()
    reads = []
    real_cmd = guest._cmd

    async def counting(run, command):
        reads.append(command)
        guest.trace += (TRACE[1] + "\n").encode()  # always something new to parse
        return await real_cmd(run, command)

    async def failing_feed(self, request):
        self.started += 1
        if self.started > self.restarts:
            raise isolate.ParserError("ebpf_live: giving up")
        raise isolate.ParserError("ebpf_live: the worker stopped (EOFError)")

    guest._cmd = counting
    monkeypatch.setattr(isolate.Stream, "feed", failing_feed)
    await asyncio.wait_for(live.follow(guest, run, live.Ebpf(guest, run), poll=0.01), 5)  # returns: no endless loop
    assert len(reads) == 4  # three restarts, then it gives up
    assert sum(m.startswith("Live view:") for m in guest.messages) == 1
