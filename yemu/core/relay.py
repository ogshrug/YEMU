"""
The host side of the real-internet relay for Windows guests.

The guest stays isolated: QEMU forwards a loopback port on the host *into* the guest (RELAY_GUEST_PORT), and the
relay keeps a few connections open through it. When the analyst lets a sample reach a hard-coded address, the
fake internet in the guest hands that connection to one of them with a "ip:port" line. The relay only dials
destinations the analyst approved during this run, never the host's own or private addresses, and always goes
out through the configured proxy ("socks5://", "http://") or, with "direct", the host's own network (a VPN).
"""

import asyncio
import base64
import ipaddress
import logging
import time
from urllib.parse import unquote, urlsplit

POOL_SIZE = 4
DIAL_TIMEOUT = 20
MAX_RECORDS = 2000  # connections logged per run; a sample can open many more


def proxy_problem(url):
    """Why a [fakenet].relay_proxy value can't be used, or None. Empty means real internet is off."""
    if not url or url == "direct":
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return "the proxy is not a valid URL"
    if parts.scheme not in ("socks5", "socks5h", "http"):
        return "use socks5://host:port, http://host:port or direct"
    try:
        if not parts.hostname or not parts.port:
            return "the proxy needs a host and a port"
    except ValueError:
        return "the proxy port is not a number"
    return None


def redact_proxy(url):
    """The proxy URL without its user name and password, for reports and logs."""
    if not url or url == "direct":
        return url
    parts = urlsplit(url)
    if not parts.username and not parts.password:
        return url
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    port = f":{parts.port}" if parts.port else ""
    return parts._replace(netloc=f"***@{host}{port}").geturl()


# IANA's special-purpose IPv4 ranges, listed here because what ipaddress calls global differs between Python
# releases (3.10's took 192.0.0.0/24 for public)
NOT_PUBLIC = tuple(
    ipaddress.IPv4Network(n)
    for n in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
        "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4",
        "240.0.0.0/4",
    )
)  # fmt: skip


def relayable(ip):
    """Only public IPv4 addresses (the guests have no IPv6): the relay must never become a way into the host or its
    network. Python calls multicast addresses global."""
    try:
        address = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    if any(address in network for network in NOT_PUBLIC):
        return False
    return address.is_global and not (address.is_multicast or address.is_reserved)


async def _pipe(src, dst):
    sent = 0
    try:
        while data := await src.read(65536):
            sent += len(data)
            dst.write(data)
            await dst.drain()
    except (OSError, asyncio.IncompleteReadError):
        pass
    try:
        dst.close()
    except OSError:
        pass
    return sent


async def _socks5(reader, writer, ip, port, user, password):
    methods = b"\x00\x02" if user else b"\x00"
    writer.write(b"\x05" + bytes([len(methods)]) + methods)
    await writer.drain()
    version, method = await reader.readexactly(2)
    if method == 0x02:
        u, p = user.encode(), password.encode()
        writer.write(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
        await writer.drain()
        if (await reader.readexactly(2))[1] != 0:
            raise OSError("the SOCKS5 proxy refused the user name or password")
    elif method != 0x00:
        raise OSError("the SOCKS5 proxy wants an authentication method YEMU doesn't support")
    writer.write(b"\x05\x01\x00\x01" + ipaddress.ip_address(ip).packed + port.to_bytes(2, "big"))
    await writer.drain()
    head = await reader.readexactly(4)
    if head[1] != 0:
        raise OSError(f"the SOCKS5 proxy could not connect (reply {head[1]})")
    skip = {1: 4, 4: 16}.get(head[3])
    await reader.readexactly((skip if skip else (await reader.readexactly(1))[0]) + 2)


async def _http_connect(reader, writer, ip, port, user, password):
    auth = ""
    if user:
        auth = "Proxy-Authorization: Basic " + base64.b64encode(f"{user}:{password}".encode()).decode() + "\r\n"
    writer.write(f"CONNECT {ip}:{port} HTTP/1.1\r\nHost: {ip}:{port}\r\n{auth}\r\n".encode())
    await writer.drain()
    head = await reader.readuntil(b"\r\n\r\n")
    status = head.split(b" ", 2)[1:2]
    if status != [b"200"]:
        raise OSError(f"the HTTP proxy answered {head.splitlines()[0].decode(errors='replace')}")


async def dial(proxy, ip, port):
    """A connection to ip:port through the proxy ("direct": the host's own network). ip must be an address: a name
    would be looked up by the proxy, after the caller checked it."""
    if proxy == "direct":
        return await asyncio.open_connection(ip, port)
    parts = urlsplit(proxy)
    user, password = unquote(parts.username or ""), unquote(parts.password or "")
    reader, writer = await asyncio.open_connection(parts.hostname, parts.port)
    try:
        handshake = _http_connect if parts.scheme == "http" else _socks5
        await handshake(reader, writer, ip, port, user, password)
    except BaseException:
        writer.close()
        raise
    return reader, writer


class Relay:
    def __init__(self, port, proxy, notify=None):
        self.port, self.proxy = port, proxy
        self.notify = notify or (lambda msg, severity="INFO": None)
        self.allowed: set[tuple[str, int]] = set()
        self.records: list[dict] = []  # one per relayed or refused connection, for the report
        self.dropped = 0  # connections past MAX_RECORDS: counted, not logged
        self.shown = redact_proxy(proxy)  # never the proxy's password in reports or logs
        self.tasks: set[asyncio.Task] = set()
        self.logger = logging.getLogger(__name__)

    def allow(self, ip, port):
        if not relayable(ip):
            raise ValueError(f"{ip} is not a public address")
        self.allowed.add((ip, int(port)))

    async def run(self):
        """Keep POOL_SIZE idle connections into the guest until cancelled."""
        workers = [asyncio.create_task(self._worker()) for _ in range(POOL_SIZE)]
        try:
            await asyncio.gather(*workers)
        finally:
            for task in [*workers, *self.tasks]:
                task.cancel()

    async def _worker(self):
        while True:
            try:
                reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
                line = await reader.readline()  # waits until the guest hands over a connection
            except ValueError:  # a line past the stream limit: the guest is misbehaving, drop it
                writer.close()
                await asyncio.sleep(1)
                continue
            except OSError:
                await asyncio.sleep(2)
                continue
            if not line:  # nothing listens in the guest (yet): QEMU closes the forward at once
                writer.close()
                await asyncio.sleep(1)
                continue
            task = asyncio.create_task(self._serve(reader, writer, line))
            self.tasks.add(task)
            task.add_done_callback(self.tasks.discard)

    async def _serve(self, reader, writer, line):
        ip, _, port_text = line.decode(errors="replace").strip().rpartition(":")
        port = int(port_text) if port_text.isdigit() else 0
        record = {"time": time.time(), "dst_ip": ip, "dst_port": port, "via": self.shown}
        if len(self.records) < MAX_RECORDS:
            self.records.append(record)
        else:
            self.dropped += 1
        if (ip, port) not in self.allowed:  # the guest asked for something the analyst didn't approve
            record["result"] = "refused"
            writer.close()
            return
        try:
            up_reader, up_writer = await asyncio.wait_for(dial(self.proxy, ip, port), DIAL_TIMEOUT)
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, ValueError) as e:
            record["result"] = f"failed: {e or 'timed out'}"
            self.notify(f"Real internet: could not reach {ip}:{port} ({record['result'][8:]})", "WARN")
            writer.close()
            return
        self.notify(f"Real internet: {ip}:{port} connected through {self.shown}")
        sent, received = await asyncio.gather(_pipe(reader, up_writer), _pipe(up_reader, writer))
        record.update(result="relayed", bytes_out=sent, bytes_in=received)
