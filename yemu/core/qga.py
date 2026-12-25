"""
Minimal async client for the QEMU guest agent (QGA) and QMP over TCP.

The guest agent connection is kept open per event loop and reused, one operation at a time: QEMU's Windows build
never notices a client hang up, so a connection per operation leaves a socket behind each time until QEMU stops
answering. Keying by loop keeps it free of the loop-binding problems of a socket shared between loops.
"""

import asyncio
import base64
import json
import logging
import random
import sys
import weakref

logger = logging.getLogger(__name__)

# guest-file-read/write carry base64 chunks well past asyncio's 64 KiB default line limit
STREAM_LIMIT = 4 * 1024 * 1024


class AgentError(RuntimeError):
    pass


# event loop -> {(host, port): {"lock": asyncio.Lock, "rw": (reader, writer) or None}}
_OPEN: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, dict]" = weakref.WeakKeyDictionary()
# a connection that broke: worth one fresh try (a timeout is not, the guest may just not be up)
_BROKEN = (ConnectionError, OSError, asyncio.IncompleteReadError, EOFError)


async def _connect(host, port, timeout):
    """port None: host is a unix socket path."""
    if port is None:
        if sys.platform == "win32":
            raise AgentError("unix sockets are not supported here")
        return await asyncio.wait_for(asyncio.open_unix_connection(host, limit=STREAM_LIMIT), timeout)
    return await asyncio.wait_for(asyncio.open_connection(host, port, limit=STREAM_LIMIT), timeout)


RETRY_PAUSE = 3  # seconds between two tries to reach a silent agent


class GuestAgent:
    def __init__(self, host, port, timeout=10, tries=1):
        """tries: how often to try reaching the agent; a busy guest can go quiet for a minute. Only the first
        contact is repeated, never a command."""
        self.host = host
        self.port = port
        self.timeout = timeout
        self.tries = tries
        self._reader: asyncio.StreamReader | None = None
        self._entry: dict = {}
        self._writer: asyncio.StreamWriter | None = None

    @property
    def reader(self) -> asyncio.StreamReader:
        if self._reader is None:
            raise AgentError("not connected")
        return self._reader

    @property
    def writer(self) -> asyncio.StreamWriter:
        if self._writer is None:
            raise AgentError("not connected")
        return self._writer

    async def __aenter__(self):
        entry = _OPEN.setdefault(asyncio.get_running_loop(), {}).setdefault(
            (self.host, self.port), {"lock": asyncio.Lock(), "rw": None}
        )
        await entry["lock"].acquire()
        self._entry = entry
        try:
            if entry["rw"]:
                self._reader, self._writer = entry["rw"]
                try:
                    await self._sync()
                    return self
                except _BROKEN:  # QEMU restarted or dropped it: connect again below
                    self._drop()
            for left in reversed(range(self.tries)):
                try:
                    self._reader, self._writer = await _connect(self.host, self.port, self.timeout)
                    entry["rw"] = (self._reader, self._writer)
                    await self._sync()
                    return self
                except (*_BROKEN, asyncio.TimeoutError):
                    self._drop()
                    if not left:
                        raise
                    await asyncio.sleep(RETRY_PAUSE)
            raise AgentError("not connected")
        except BaseException:
            self._drop()
            entry["lock"].release()
            raise

    async def __aexit__(self, exc_type, *exc):
        if exc_type is not None:  # a reply may still be on its way: don't let the next operation read it
            self._drop()
        self._entry["lock"].release()

    def _drop(self):
        if self._entry["rw"]:
            self._entry["rw"][1].close()
        self._entry["rw"] = None

    async def _send(self, payload):
        self.writer.write((json.dumps(payload) + "\n").encode())
        await self.writer.drain()

    async def _sync(self):
        # guest-sync-delimited prefixes its reply with 0xFF so stale output from a
        # previous client can be discarded
        token = random.randint(1, 2**31)
        await self._send({"execute": "guest-sync-delimited", "arguments": {"id": token}})
        while True:
            try:
                await asyncio.wait_for(self.reader.readuntil(b"\xff"), self.timeout)
            except asyncio.LimitOverrunError as e:
                # a reply too large for the stream buffer, left behind by an earlier client: drop it and go on
                await asyncio.wait_for(self.reader.readexactly(e.consumed), self.timeout)
                continue
            line = await asyncio.wait_for(self.reader.readline(), self.timeout)
            if not line:
                raise EOFError("the guest agent connection closed")
            try:
                reply = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if isinstance(reply, dict) and reply.get("return") == token:
                return

    async def execute(self, command, arguments=None, expect_reply=True):
        payload = {"execute": command}
        if arguments is not None:
            payload["arguments"] = arguments
        await self._send(payload)
        if not expect_reply:
            return None
        while True:
            line = await asyncio.wait_for(self.reader.readline(), self.timeout)
            if not line:
                raise AgentError(f"agent closed connection during {command}")
            line = line.lstrip(b"\xff").strip()
            if not line:
                continue
            try:  # the agent runs in the guest, so a sample that took it over writes these
                resp = json.loads(line)
            except (ValueError, RecursionError):
                raise AgentError(f"{command}: the reply is not JSON") from None
            if not isinstance(resp, dict):
                raise AgentError(f"{command}: unexpected reply")
            if "error" in resp:
                error = resp["error"]
                raise AgentError(f"{command}: {error.get('desc', error) if isinstance(error, dict) else error}")
            if "return" in resp:
                return resp["return"]

    async def ping(self):
        await self.execute("guest-ping")

    async def exec(self, path, args, poll_interval=1.0, timeout=60):
        """Run a program in the guest; returns (exitcode, stdout, stderr). exitcode is None on timeout."""
        try:
            return await self._exec(path, args, poll_interval, timeout)
        except (AttributeError, KeyError, TypeError, ValueError):  # a reply without the fields it should have
            raise AgentError("guest-exec: unexpected reply") from None

    async def _exec(self, path, args, poll_interval, timeout):
        pid = (await self.execute("guest-exec", {"path": path, "arg": list(args), "capture-output": True}))["pid"]
        # most commands end in well under a second: ask soon, then less and less often, up to poll_interval
        waited, delay = 0.0, 0.05
        while waited < timeout:
            status = await self.execute("guest-exec-status", {"pid": pid})
            if status.get("exited"):
                out = base64.b64decode(status.get("out-data", "")).decode(errors="replace")
                err = base64.b64decode(status.get("err-data", "")).decode(errors="replace")
                # no exitcode: ended by a signal (POSIX) or killed (Windows); not a timeout
                return status.get("exitcode", -1), out, err
            await asyncio.sleep(min(delay, poll_interval))
            waited += min(delay, poll_interval)
            delay *= 2
        return None, "", ""

    async def write_file(self, guest_path, local_path, chunk_size=48 * 1024):
        handle = await self.execute("guest-file-open", {"path": guest_path, "mode": "wb"})
        try:
            with open(local_path, "rb") as f:
                while chunk := f.read(chunk_size):
                    await self.execute(
                        "guest-file-write", {"handle": handle, "buf-b64": base64.b64encode(chunk).decode()}
                    )
        finally:
            await self.execute("guest-file-close", {"handle": handle})

    async def read_file(self, guest_path, local_path, chunk_size=48 * 1024, max_bytes=None):
        """max_bytes: the guest controls the file, so stop (AgentError) rather than fill the host's disk."""
        handle = await self.execute("guest-file-open", {"path": guest_path, "mode": "rb"})
        try:
            with open(local_path, "wb") as f:
                while True:
                    data = await self.execute("guest-file-read", {"handle": handle, "count": chunk_size})
                    try:
                        chunk = base64.b64decode(data.get("buf-b64", ""))
                    except (AttributeError, TypeError, ValueError):
                        raise AgentError(f"{guest_path}: unexpected reply") from None
                    f.write(chunk)
                    if max_bytes is not None and f.tell() > max_bytes:
                        raise AgentError(f"{guest_path} is over {max_bytes} bytes")
                    if data.get("eof") or not chunk:
                        break
        finally:
            await self.execute("guest-file-close", {"handle": handle})

    async def shutdown(self):
        # guest-shutdown never replies on success
        await self.execute("guest-shutdown", {"mode": "powerdown"}, expect_reply=False)
        self._drop()


class QMP:
    """QEMU machine protocol, used to query and stop a running VM."""

    def __init__(self, host, port, timeout=5):
        self.host = host
        self.port = port
        self.timeout = timeout

    async def command(self, command, arguments=None):
        reader, writer = await _connect(self.host, self.port, self.timeout)
        try:
            await asyncio.wait_for(reader.readline(), self.timeout)  # greeting
            for cmd in (
                {"execute": "qmp_capabilities"},
                {"execute": command, **({"arguments": arguments} if arguments else {})},
            ):
                writer.write((json.dumps(cmd) + "\n").encode())
                await writer.drain()
                while True:
                    line = await asyncio.wait_for(reader.readline(), self.timeout)
                    if not line:
                        return None  # e.g. 'quit' closes the socket
                    resp = json.loads(line)
                    if "event" in resp:
                        continue
                    if "error" in resp:
                        raise AgentError(f"QMP {cmd['execute']}: {resp['error'].get('desc')}")
                    result = resp.get("return")
                    break
            return result
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass


def forget(host=None, port=None):
    """Close the kept guest agent connections (to one endpoint, or all of them), e.g. once the VM stops."""
    for loop, conns in list(_OPEN.items()):
        for key, entry in conns.items():
            if entry["rw"] and (host is None or key == (host, port)):
                if not loop.is_closed():  # a writer may only be closed on its own loop
                    loop.call_soon_threadsafe(entry["rw"][1].close)
                entry["rw"] = None
