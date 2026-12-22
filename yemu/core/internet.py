"""
The real internet for one run: what the gateway VM (gateway_vm) asks for, and what it gets.

The analysis VM and the gateway have no way out. The host keeps connections open into the gateway; the gateway hands
it one per DNS question or TCP connection, and everything is decided here, where nothing in either VM can reach:
only public addresses, never mail, file sharing or remote desktop ports, limits on how much and how often, and only
through the exit (Tor, a proxy or a VPN's adapter). There is no path that uses the host's own address: an exit that
stops working closes every connection, and nothing is dialled without it.
"""

import asyncio
import fnmatch
import ipaddress
import json
import logging
import re
import ssl
import time
from urllib.parse import quote, urlsplit

from yemu.core import relay, vpn
from yemu.core.relay import proxy_problem, redact_proxy, relayable

EXITS = ("tor", "proxy", "vpn")
POOL_SIZE = 8  # idle connections kept open into the gateway
DIAL_TIMEOUT = 30  # Tor builds a circuit first
CHECK_EVERY, CHECK_TIMEOUT = 5, 10
ALLOWED_PORTS = (80, 443)
# mail, Windows file sharing, telnet, remote desktop and VNC: how malware spams and spreads
BLOCKED_PORTS = (23, 25, 135, 137, 138, 139, 445, 465, 587, 2323, 3389, *range(5900, 5910))
MAX_OPEN = 10  # more wait for one to close
MAX_NEW_PER_MINUTE = 60
MAX_NAMES_PER_MINUTE = 120  # different names; more are refused, not a reason to cut: guests look up a lot themselves
SILENT_TYPES = (12, 28, 65)  # PTR, AAAA and HTTPS: asked beside every A record, or by the tools that watch the run
NAME_TTL = 60  # seconds an answer is used again without asking
MAX_ADDRESSES = 30
MAX_OUT, MAX_IN = 20 << 20, 200 << 20
OUT_PER_SECOND = 1 << 20
MAX_QUESTIONS = 10  # ports the analyst is asked about in one run
MAX_RECORDS = 2000
RESOLVERS = ("1.1.1.1", "1.0.0.1")  # DNS over HTTPS, asked through the exit: the host's provider sees no lookups
TOR_CHECK = "check.torproject.org"
VPN_CHECK = "one.one.one.one"  # looked up to see that names work
NAME = re.compile(r"(?=.{1,253}$)[A-Za-z0-9_]([A-Za-z0-9_-]{0,62})(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,62}))*")
TYPE_A = 1


class ExitProblem(Exception):
    """The exit doesn't work, with a reason for the analyst."""


def way_out(icfg, name):
    """What an exit dials through: the proxy's URL for "tor" and "proxy", the VPN's network adapter for "vpn".
    ExitProblem when it isn't set up."""
    if name not in EXITS:
        raise ExitProblem(f"unknown exit {name!r}: use {', '.join(EXITS)}")
    if name == "vpn":
        try:
            if not icfg["vpn"]:
                names = ", ".join(a.name for a in vpn.candidates()) or "none"
                raise ExitProblem(f"set [internet].vpn to your VPN's network adapter first (connected now: {names})")
            return vpn.find(icfg["vpn"])
        except OSError as e:
            raise ExitProblem(str(e)) from e
    url = icfg["tor_proxy"] if name == "tor" else icfg["proxy"]
    if not url:
        raise ExitProblem(f"set [internet].{'tor_proxy' if name == 'tor' else 'proxy'} first")
    if url == "direct":  # would use this computer's own address
        raise ExitProblem("an internet run needs a proxy; direct is not allowed")
    if problem := proxy_problem(url):
        raise ExitProblem(problem)
    return url


async def dial(way, ip, port):
    if isinstance(way, vpn.Adapter):
        return await vpn.dial(way, ip, port)
    return await relay.dial(way, ip, port)


async def public_address(way):
    """The address the internet sees, as Cloudflare reports it."""
    body = await asyncio.wait_for(https_get(way, RESOLVERS[0], RESOLVERS[0], "/cdn-cgi/trace"), CHECK_TIMEOUT)
    for line in body.decode("ascii", "replace").splitlines():
        if line.startswith("ip="):
            return str(ipaddress.ip_address(line[3:]))
    raise OSError("no address in the answer")


async def https_get(way, ip, host, path, accept="*/*", limit=1 << 16):
    """The body of https://host/path from ip, through the exit. The certificate is checked against host."""
    reader, writer = await dial(way, ip, 443)
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = ssl.create_default_context().wrap_bio(incoming, outgoing, server_hostname=host)

    async def step(fn, *args):
        while True:
            try:
                result = fn(*args)
            except ssl.SSLWantReadError:
                result = None
                more = True
            else:
                more = False
            if data := outgoing.read():
                writer.write(data)
                await writer.drain()
            if not more:
                return result
            data = await reader.read(16384)
            if data:
                incoming.write(data)
            else:
                incoming.write_eof()

    try:
        await step(tls.do_handshake)
        request = f"GET {path} HTTP/1.0\r\nHost: {host}\r\nAccept: {accept}\r\nConnection: close\r\n\r\n"
        await step(tls.write, request.encode("ascii"))
        body = b""
        while len(body) < limit:
            try:
                chunk = await step(tls.read, 16384)
            except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
                break
            if not chunk:
                break
            body += chunk
    finally:
        writer.close()
    head, _, body = body.partition(b"\r\n\r\n")
    if head.split(b" ", 2)[1:2] != [b"200"]:
        raise OSError(f"{host} answered {head[:60].decode('latin-1')!r}")
    return body


async def resolve(way, name):
    """(known, [public IPv4 addresses]) of a name, looked up through the exit. An answer that points into a private
    network is dropped: a name must not lead where an address may not."""
    error = None
    for server in RESOLVERS:
        try:
            body = await https_get(way, server, server, f"/dns-query?name={quote(name)}&type=A", "application/dns-json")
            found = json.loads(body)
            answers = found.get("Answer") or []
            ips = [a.get("data") for a in answers if isinstance(a, dict) and a.get("type") == TYPE_A]
            return found.get("Status") == 0, [
                ip for ip in ips if isinstance(ip, str) and ":" not in ip and relayable(ip)
            ]
        except (OSError, ValueError, AttributeError, asyncio.IncompleteReadError, asyncio.LimitOverrunError) as e:
            error = e
    raise OSError(f"no DNS answer: {error}")


class Internet:
    """One run's way to the internet. notify(message, severity) reports progress; ask(text) -> bool asks the analyst
    about a port (None: nobody to ask, so refused)."""

    def __init__(self, exit_name, way, port, token, notify=None, ask=None, refuse_names=(), gateway_up=None):
        self.exit_name, self.way, self.port, self.token = exit_name, way, port, token
        self.notify = notify or (lambda message, severity="INFO": None)
        self.ask, self.refuse_names = ask, refuse_names
        self.gateway_up = gateway_up or (lambda: True)  # whether the gateway VM still runs
        self.shown = {"tor": "Tor", "vpn": str(way)}.get(exit_name) or redact_proxy(way)
        self.records: list[dict] = []
        self.dropped = 0  # past MAX_RECORDS: counted, not kept
        self.opened = False  # refuses everything until open(): the guest's own boot traffic stays inside
        self.closed = ""  # why the internet was cut for the rest of the run
        self.over_limit = False  # ... because the sample went over a limit
        self.bytes_out = self.bytes_in = 0
        self.address = ""  # the exit's own address, as Tor reports it
        self.names: dict[str, str] = {}  # address -> the last name that led to it
        self._addresses: set[str] = set()
        self._recent: list[float] = []
        self._own: set[str] = set()  # refused names already in the records
        self._lookups: dict[str, tuple[float, asyncio.Future]] = {}  # name -> when, its answer
        self._decided: dict[tuple[str, int], asyncio.Future] = {}
        self._open = asyncio.Semaphore(MAX_OPEN)
        self._pace = asyncio.Lock()
        self._tasks: set[asyncio.Task] = set()
        self._writers: set = set()
        self.logger = logging.getLogger(__name__)

    # --- the exit ---
    async def check_exit(self):
        """Before the sample starts: the exit must work, Tor must really be Tor and a VPN must hide this computer's
        address. Raises ExitProblem."""
        try:
            if self.exit_name == "vpn":
                self.address = await vpn.check(self.way, public_address)
                if not (await asyncio.wait_for(resolve(self.way, VPN_CHECK), DIAL_TIMEOUT))[1]:
                    raise OSError("names can't be looked up through it")
                return
            known, ips = await asyncio.wait_for(resolve(self.way, TOR_CHECK), 90)
            if not known or not ips:
                raise OSError("names can't be looked up through it")
            if self.exit_name == "tor":
                body = await asyncio.wait_for(https_get(self.way, ips[0], TOR_CHECK, "/api/ip"), 60)
                found = json.loads(body)
                if found.get("IsTor") is not True:
                    raise ExitProblem(f"{self.way} is not a Tor proxy: the Tor Project says so")
                self.address = str(found.get("IP", ""))[:45]
            else:  # a proxy on this computer, or one without its own way out, leads out as this computer
                self.address = await asyncio.wait_for(public_address(self.way), CHECK_TIMEOUT)
                try:
                    own = await vpn.own_addresses(public_address)
                except OSError:
                    own = []
                if self.address in own:
                    raise ExitProblem(f"{self.shown} does not hide this computer: the internet sees its own address")
                if not own:
                    self.notify("YEMU couldn't look up this computer's own address to compare.", "WARN")
        except (OSError, ValueError, AttributeError, asyncio.TimeoutError, asyncio.IncompleteReadError) as e:
            raise ExitProblem(f"{self.shown} does not work: {e or 'no answer in time'}") from e

    async def _exit_alive(self):
        if self.exit_name == "vpn":
            vpn.alive(self.way)
            return
        parts = urlsplit(self.way)
        reader, writer = await asyncio.open_connection(parts.hostname, parts.port)
        try:
            if parts.scheme != "http":  # a SOCKS greeting: more than an open port
                writer.write(b"\x05\x02\x00\x02")
                await writer.drain()
                if (await reader.readexactly(2))[0] != 5:
                    raise OSError("it stopped speaking SOCKS5")
        finally:
            writer.close()

    async def _watch_exit(self):
        while not self.closed:
            await asyncio.sleep(CHECK_EVERY)
            if not self.gateway_up():
                self.cut("the internet gateway VM stopped")
                break
            try:
                await asyncio.wait_for(self._exit_alive(), CHECK_TIMEOUT)
            except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError) as e:
                self.cut(f"{self.shown} stopped working ({e or 'no answer'})")

    def open(self):
        """The sample starts now."""
        self.opened = True

    def cut(self, why, over_limit=False):
        """The kill switch: close everything now, refuse everything from now on."""
        if self.closed:
            return
        self.closed, self.over_limit = why, over_limit
        for writer in list(self._writers):
            writer.transport.abort()
        self.notify(f"Internet cut for the rest of this run: {why}.", "CRITICAL" if over_limit else "WARN")

    # --- connections into the gateway ---
    async def run(self):
        """Serves the gateway until cancelled."""
        jobs = [asyncio.create_task(self._worker()) for _ in range(POOL_SIZE)]
        jobs.append(asyncio.create_task(self._watch_exit()))
        try:
            await asyncio.gather(*jobs)
        finally:
            for task in [*jobs, *self._tasks]:
                task.cancel()
            for writer in list(self._writers):
                writer.transport.abort()

    async def _worker(self):
        while True:
            writer = None
            if not self.gateway_up():
                # its port on this computer is free now, and whatever takes it next would get the run's token
                self.cut("the internet gateway VM stopped")
                return
            try:
                reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
                self._writers.add(writer)
                writer.write(self.token.encode() + b"\n")
                await writer.drain()
                line = await reader.readline()  # waits until the gateway hands something over
                request = json.loads(line) if line else None
            except (OSError, ValueError):  # ValueError: not JSON, or a line past the stream's limit
                request = None
            if not isinstance(request, dict):
                if writer is not None:
                    self._release(writer)
                await asyncio.sleep(1)
                continue
            task = asyncio.create_task(self._serve(reader, writer, request))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)

    def _release(self, writer):
        self._writers.discard(writer)
        writer.close()

    async def _serve(self, reader, writer, request):
        try:
            if not self.opened:
                return
            if request.get("op") == "dns":
                await self._dns(writer, request)
            elif request.get("op") == "tcp":
                await self._tcp(reader, writer, request)
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
            pass
        except Exception:  # noqa: BLE001  (a request from the gateway must not end the others)
            self.logger.exception("An internet request failed")
        finally:
            self._release(writer)

    def _record(self, **fields):
        record = {"time": time.time(), "via": self.shown, **fields}
        if len(self.records) < MAX_RECORDS:
            self.records.append(record)
        else:
            self.dropped += 1
        return record

    async def _answer(self, writer, answer):
        writer.write(json.dumps(answer).encode() + b"\n")
        await writer.drain()

    async def _dns(self, writer, request):
        name = str(request.get("name", ""))[:254].rstrip(".")
        kind, own = request.get("type"), any(fnmatch.fnmatchcase(name.lower(), p.lower()) for p in self.refuse_names)
        if not self.closed and (kind in SILENT_TYPES or (own and name.lower() in self._own)):
            await self._answer(writer, {"found": not own, "ips": []})  # not worth a line in the report
            return
        record = self._record(kind="dns", name=name)
        if self.closed or not NAME.fullmatch(name):
            record["result"] = "refused: " + ("the internet was cut" if self.closed else "not a host name")
            return
        if own:
            self._own.add(name.lower())
            record["result"] = "refused: the guest system's own traffic"
            await self._answer(writer, {"found": False, "ips": []})
            return
        if kind != TYPE_A:
            record["result"] = "not answered: only A records are looked up"
            await self._answer(writer, {"found": True, "ips": []})
            return
        lookup = self._lookup(name.lower())
        if lookup is None:
            record["result"] = f"refused: more than {MAX_NAMES_PER_MINUTE} names in a minute"
            return
        try:
            known, ips = await asyncio.shield(lookup)
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError) as e:
            record["result"] = f"failed: {e or 'timed out'}"
            return
        for ip in ips:
            self.names[ip] = name
        record.update(result="resolved" if ips else "no address", ips=ips[:8])
        await self._answer(writer, {"found": known, "ips": ips[:8]})

    def _lookup(self, name):
        """The answer for a name, asked for once a minute at most; None past the limit."""
        now = time.monotonic()
        for old in [n for n, (when, _) in self._lookups.items() if now - when > NAME_TTL]:
            del self._lookups[old]
        if name not in self._lookups:
            if len(self._lookups) >= MAX_NAMES_PER_MINUTE:
                return None
            answer = asyncio.ensure_future(asyncio.wait_for(resolve(self.way, name), DIAL_TIMEOUT))
            answer.add_done_callback(lambda f: f.cancelled() or f.exception())  # whoever waits reports it
            self._lookups[name] = (now, answer)
        return self._lookups[name][1]

    def _within_rate(self):
        now = time.monotonic()
        self._recent = [t for t in self._recent if now - t < 60]
        if len(self._recent) >= MAX_NEW_PER_MINUTE:
            self.cut(f"more than {MAX_NEW_PER_MINUTE} connections in a minute", over_limit=True)
            return False
        self._recent.append(now)
        return True

    async def refusal(self, ip, port):
        """Why this connection isn't allowed, or ""."""
        if self.closed:
            return "the internet was cut"
        if not relayable(ip):
            return "not a public address"
        if port in BLOCKED_PORTS:
            return f"port {port} is always blocked"
        if port not in ALLOWED_PORTS and not await self._asked(ip, port):
            return f"port {port} was not allowed"
        if not self._within_rate():
            return self.closed
        if ip not in self._addresses and len(self._addresses) >= MAX_ADDRESSES:
            self.cut(f"more than {MAX_ADDRESSES} different addresses", over_limit=True)
            return self.closed
        self._addresses.add(ip)
        return ""

    async def _asked(self, ip, port):
        key = (ip, port)
        if key not in self._decided:
            if self.ask is None or len(self._decided) >= MAX_QUESTIONS:
                return False
            named = f" ({self.names[ip]})" if ip in self.names else ""
            self._decided[key] = asyncio.ensure_future(self.ask(f"{ip}{named}, port {port}"))
        return bool(await asyncio.shield(self._decided[key]))

    async def _tcp(self, reader, writer, request):
        ip, port = str(request.get("ip", ""))[:45], request.get("port")
        if type(port) is not int or not 0 < port < 65536:  # not isinstance: JSON's true would pass as 1
            return
        record = self._record(kind="tcp", dst_ip=ip, dst_port=port, name=self.names.get(ip, ""))
        if why := await self.refusal(ip, port):
            record["result"] = f"refused: {why}"
            return
        async with self._open:
            if self.closed:  # cut while this one waited its turn
                record["result"] = "refused: the internet was cut"
                return
            try:
                up_reader, up_writer = await asyncio.wait_for(dial(self.way, ip, port), DIAL_TIMEOUT)
            except (OSError, ValueError, asyncio.TimeoutError, asyncio.IncompleteReadError) as e:
                record["result"] = f"failed: {e or 'timed out'}"
                return
            self._writers.add(up_writer)
            try:
                if self.closed:
                    record["result"] = "refused: the internet was cut"
                    return
                record.update(result="connected", bytes_out=0, bytes_in=0)
                self.notify(f"Real internet: {record['name'] or ip}:{port} connected through {self.shown}", "WARN")
                await self._answer(writer, {"ok": True})
                await asyncio.gather(
                    self._pipe(reader, up_writer, record, "bytes_out"),
                    self._pipe(up_reader, writer, record, "bytes_in"),
                )
            finally:
                if self.closed:
                    up_writer.transport.abort()
                self._release(up_writer)

    async def _pipe(self, src, dst, record, way):
        try:
            while data := await src.read(65536):
                if self.closed:
                    break
                if way == "bytes_out":
                    if self.bytes_out + len(data) > MAX_OUT:
                        self.cut(f"more than {MAX_OUT >> 20} MB sent", over_limit=True)
                        break
                    self.bytes_out += len(data)
                    async with self._pace:  # all connections together
                        await asyncio.sleep(len(data) / OUT_PER_SECOND)
                    if self.closed:
                        break
                else:
                    if self.bytes_in + len(data) > MAX_IN:
                        self.cut(f"more than {MAX_IN >> 20} MB received", over_limit=True)
                        break
                    self.bytes_in += len(data)
                dst.write(data)
                await dst.drain()
                record[way] += len(data)
            if dst.can_write_eof():
                dst.write_eof()
        except (OSError, RuntimeError):
            dst.transport.abort()

    def summary(self):
        """For the report."""
        return {
            "exit": self.exit_name, "via": self.shown, "exit_address": self.address, "cut": self.closed,
            "over_limit": self.over_limit, "bytes_out": self.bytes_out, "bytes_in": self.bytes_in,
            "records": self.records, "dropped": self.dropped,
        }  # fmt: skip
