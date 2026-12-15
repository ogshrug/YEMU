"""
YEMU's internet gateway, run as root inside the gateway VM (stdlib only). The analysis VM's only network card is a
cable to this VM. nft sends every DNS query and TCP connection that comes in over the cable here, whatever its
address, and drops the rest. This VM has no way out either: the only thing it can do with a connection is hand it to
YEMU on the host, over one of the connections the host keeps open *into* it, and the host decides
(yemu/core/internet.py).

Each host connection starts with a line from the host: the run's token. The gateway then writes one request line on it:
{"op": "dns", "name": ...}       answered with {"ips": [...]}
{"op": "tcp", "ip": ..., "port": ...}  answered with {"ok": true}, then both sides are just piped; or closed: refused

usage: python3 gateway.py <token file> <dns port> <tcp port> <host port>
"""

import asyncio
import hmac
import json
import socket
import struct
import subprocess
import sys
import time

SO_ORIGINAL_DST = 80  # linux/netfilter_ipv4.h
WAIT_FOR_HOST = 10
ANSWER_TIMEOUT = 100  # the analyst may be asked about a port: longer than YEMU waits for that answer
TTL = 60
ALONE = 180  # seconds without any connection from the host: YEMU is gone, so this VM switches itself off

TOKEN = b""
POOL: asyncio.Queue = asyncio.Queue()  # idle connections from the host
HOSTS: set = set()  # every connection from the host that is still open: (reader, writer)


async def from_host(reader, writer):
    try:
        line = await asyncio.wait_for(reader.readline(), 10)
    except (OSError, ValueError, asyncio.TimeoutError):
        line = b""
    if not hmac.compare_digest(line.strip(), TOKEN):
        writer.close()
        return
    HOSTS.add((reader, writer))
    await POOL.put((reader, writer))


async def until_alone(limit=ALONE, every=10):
    """Returns once the host has had no connection open for that long."""
    last = time.monotonic()
    while time.monotonic() - last < limit:
        await asyncio.sleep(every)
        HOSTS.difference_update([h for h in HOSTS if h[0].at_eof() or h[0].exception() or h[1].is_closing()])
        if HOSTS:
            last = time.monotonic()


async def ask_host(request):
    """(reader, writer, answer) of a host connection that took the request; answer is None when it was refused."""
    while True:
        reader, writer = await asyncio.wait_for(POOL.get(), WAIT_FOR_HOST)
        if not reader.at_eof() and not writer.is_closing():
            break
        writer.close()
    writer.write(json.dumps(request).encode() + b"\n")
    try:
        line = await asyncio.wait_for(reader.readline(), ANSWER_TIMEOUT)
        return reader, writer, json.loads(line) if line else None
    except (OSError, ValueError, asyncio.TimeoutError):
        return reader, writer, None


def reset(writer):
    """Close with a TCP reset, as a server that refuses does."""
    sock = writer.get_extra_info("socket")
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    except OSError:
        pass
    writer.transport.abort()


async def pipe(src, dst):
    try:
        while data := await src.read(65536):
            dst.write(data)
            await dst.drain()
        if dst.can_write_eof():
            dst.write_eof()
    except OSError:
        dst.transport.abort()


async def tcp(reader, writer):
    host = None
    try:
        raw = writer.get_extra_info("socket").getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
        port, ip = struct.unpack_from("!2xH4s", raw)
        host_reader, host, answer = await ask_host({"op": "tcp", "ip": socket.inet_ntoa(ip), "port": port})
        if not (isinstance(answer, dict) and answer.get("ok")):
            reset(writer)
            return
        await asyncio.gather(pipe(reader, host), pipe(host_reader, writer))
    except (OSError, asyncio.TimeoutError):
        reset(writer)
    finally:
        for w in (writer, host):
            if w is not None:
                w.close()


def question(data):
    """(name, type, end of the question) of a DNS query with one question."""
    if len(data) < 17 or struct.unpack_from("!H", data, 4)[0] != 1 or data[2] & 0x80:
        raise ValueError("not a query")
    labels, at = [], 12
    while data[at]:
        size = data[at]
        if size > 63:
            raise ValueError("compressed question")
        labels.append(data[at + 1 : at + 1 + size].decode("latin-1"))
        at += 1 + size
    return ".".join(labels), struct.unpack_from("!H", data, at + 1)[0], at + 5


def answer_packet(data, end, ips, found):
    flags = 0x8180 if found else 0x8183  # an unknown or refused name: NXDOMAIN
    head = data[:2] + struct.pack("!HHHHH", flags, 1, len(ips), 0, 0)
    records = b"".join(b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, TTL, 4) + socket.inet_aton(ip) for ip in ips)
    return head + data[12:end] + records


class Dns(asyncio.DatagramProtocol):
    def __init__(self):
        self.tasks = set()

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        if len(self.tasks) >= 64:
            return
        task = asyncio.ensure_future(self.reply(data, addr))
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    async def reply(self, data, addr):
        host = None
        try:
            name, kind, end = question(data)
            _, host, answer = await ask_host({"op": "dns", "name": name, "type": kind})
            ips = [ip for ip in (answer or {}).get("ips", []) if isinstance(ip, str)][:8]
            self.transport.sendto(answer_packet(data, end, ips, bool((answer or {}).get("found"))), addr)
        except (OSError, ValueError, IndexError, struct.error, AttributeError, asyncio.TimeoutError):
            pass
        finally:
            if host is not None:
                host.close()


async def main(token_file, dns_port, tcp_port, host_port):
    global TOKEN
    with open(token_file, "rb") as f:
        TOKEN = f.read().strip()
    if len(TOKEN) < 32:
        raise SystemExit("no token")
    loop = asyncio.get_running_loop()
    await loop.create_datagram_endpoint(Dns, local_addr=("0.0.0.0", int(dns_port)))
    servers = [
        await asyncio.start_server(tcp, "0.0.0.0", int(tcp_port)),
        await asyncio.start_server(from_host, "0.0.0.0", int(host_port)),
    ]
    for server in servers:
        await server.start_serving()
    await until_alone()
    subprocess.run(["systemctl", "poweroff"])


if __name__ == "__main__":
    asyncio.run(main(*sys.argv[1:5]))
