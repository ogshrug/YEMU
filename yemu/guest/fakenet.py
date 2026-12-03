"""
YEMU's fake internet, run as root inside the guest (stdlib only). nft sends every DNS query and outgoing TCP
connection here: names resolve to one fake address, HTTP gets an empty 200, and TLS is closed after the
ClientHello. Each request is written to the log as a JSON line for the host to read.

usage: python3 fakenet.py <log> <fake ip> <dns port> <tcp port>
"""

import asyncio
import json
import socket
import struct
import sys
import time

SO_ORIGINAL_DST = 80  # linux/netfilter_ipv4.h
SEEN: set[str] = set()
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ")


def log(record):
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps({"time": round(time.time(), 3), **record}) + "\n")


def dns_reply(query):
    """(name, reply): every A question is answered with FAKE_IP, anything else with no records."""
    labels, i = [], 12
    while i < len(query) and query[i]:
        labels.append(query[i + 1 : i + 1 + query[i]].decode("ascii", "replace"))
        i += 1 + query[i]
    qtype = struct.unpack("!H", query[i + 1 : i + 3])[0]
    question = query[12 : i + 5]
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(FAKE_IP) if qtype == 1 else b""
    header = query[:2] + b"\x81\x80" + struct.pack("!HHHH", 1, 1 if answer else 0, 0, 0)
    return ".".join(labels).lower(), header + question + answer


class DNS(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        try:
            name, reply = dns_reply(data)
        except (IndexError, struct.error):
            return
        if name not in SEEN:  # an A and an AAAA question per lookup, often retried: log each name once
            SEEN.add(name)
            log({"kind": "dns", "query": name})
        self.transport.sendto(reply, addr)


def sni(hello):
    """The server name in a TLS ClientHello, or ''."""
    try:
        i = 43  # record header (5) + handshake header (4) + version (2) + random (32)
        i += 1 + hello[i]  # session id
        i += 2 + struct.unpack("!H", hello[i : i + 2])[0]  # cipher suites
        i += 1 + hello[i]  # compression methods
        end = i + 2 + struct.unpack("!H", hello[i : i + 2])[0]
        i += 2
        while i + 4 <= end:
            kind, size = struct.unpack("!HH", hello[i : i + 4])
            if kind == 0:
                return hello[i + 9 : i + 4 + size].decode("ascii", "replace")
            i += 4 + size
    except (IndexError, struct.error):
        pass
    return ""


async def handle(reader, writer):
    sock = writer.get_extra_info("socket")
    try:
        raw = sock.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
        port, ip = struct.unpack("!H", raw[2:4])[0], socket.inet_ntoa(raw[4:8])
    except OSError:
        ip, port = "?", 0
    record = {"dst_ip": ip, "dst_port": port}
    try:
        data = await asyncio.wait_for(reader.read(4096), 10)
    except (asyncio.TimeoutError, OSError):
        data = b""
    if data.startswith(HTTP_METHODS):
        head = data.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")
        headers = dict(h.split(":", 1) for h in head[1:] if ":" in h)
        method, path = (head[0].split(" ") + [""])[:2]
        host = next((v.strip() for k, v in headers.items() if k.lower() == "host"), "")
        agent = next((v.strip() for k, v in headers.items() if k.lower() == "user-agent"), "")
        log({"kind": "http", **record, "method": method, "host": host, "path": path[:300], "user_agent": agent[:200]})
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    elif data[:1] == b"\x16":
        log({"kind": "tls", **record, "sni": sni(data)})
    else:
        log({"kind": "tcp", **record, "first_bytes": data[:64].hex()})
    try:
        await writer.drain()
        writer.close()
    except OSError:
        pass


async def main(dns_port, tcp_port):
    loop = asyncio.get_running_loop()
    await loop.create_datagram_endpoint(DNS, local_addr=("127.0.0.1", dns_port))
    server = await asyncio.start_server(handle, "127.0.0.1", tcp_port)
    open(LOG + ".ready", "w").close()
    await server.serve_forever()


if __name__ == "__main__":
    LOG, FAKE_IP = sys.argv[1], sys.argv[2]
    asyncio.run(main(int(sys.argv[3]), int(sys.argv[4])))
