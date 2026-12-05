"""
YEMU's fake internet, run as root/SYSTEM inside the guest (stdlib only). On Linux nft sends DNS queries and
outgoing TCP connections here; on Windows the fake addresses are the guest's own, so it listens on them. They
are answered as the [fakenet] settings say: names resolve to a fake address (or
an override, or NXDOMAIN), HTTP gets the matching response rule, TLS is closed or held after the ClientHello,
and other ports can greet with a banner. Each request is written to the log as a JSON line for the host.

During a run the host can add addresses through the "control" file named in the settings: "listen ip:port" answers
one more address, "relay ip:port" hands its connections to the host (one of the connections the host keeps open
to "relay_port"), which sends them on to the real internet through the analyst's proxy if it was approved there.

usage: python3 fakenet.py <log> <settings.json> <dns host:port> <tcp host:port[,host:port...]>
The <log>.ready file appears once it is listening, and lists any TCP address it could not bind.
"""

import asyncio
import fnmatch
import json
import os
import socket
import struct
import sys
import time
from http import HTTPStatus
from typing import Any

SO_ORIGINAL_DST = 80  # linux/netfilter_ipv4.h
SEEN: set[str] = set()
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ")
DEFAULTS: dict[str, Any] = {
    "answer_ip": "203.0.113.1",
    "dns_ttl": 60,
    "unknown_names": "fake",  # fake | nxdomain
    "dns_overrides": [],  # [{"name": "*.example.com", "ip": "10.0.0.5" or "" for NXDOMAIN}]
    "http_status": 200,
    "http_content_type": "text/html",
    "http_headers": [],  # ["Server: nginx"]
    "http_body": "",
    "http_rules": [],  # [{"host": "*", "path": "/gate*", "status": 200, "content_type": "", "body": ""}]
    "tls": "close",  # close | hold
    "banners": [],  # [{"port": 25, "text": "220 mail ESMTP\r\n"}]
    "read_timeout": 10,
    "capture_bytes": 64,
    "max_log_mb": 5,
}
CFG: dict[str, Any] = dict(DEFAULTS)
LOG = ""
RELAYED: set[tuple[str, int]] = set()  # addresses whose connections go to the host relay
POOL: asyncio.Queue = asyncio.Queue()  # idle connections from the host relay
SERVERS: list = []


def log(record):
    if os.path.exists(LOG) and os.path.getsize(LOG) > CFG["max_log_mb"] << 20:
        return  # the host stops copying past this size anyway
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps({"time": round(time.time(), 3), **record}) + "\n")


def resolve(name):
    """The IPv4 answer for a name, or None for NXDOMAIN."""
    for entry in CFG["dns_overrides"]:
        if fnmatch.fnmatchcase(name, entry["name"].lower()):
            return entry.get("ip") or None
    return CFG["answer_ip"] if CFG["unknown_names"] == "fake" else None


def dns_reply(query):
    """(name, answer ip or None, reply). Only A questions get an address; others get no records."""
    labels, i = [], 12
    while i < len(query) and query[i]:
        labels.append(query[i + 1 : i + 1 + query[i]].decode("ascii", "replace"))
        i += 1 + query[i]
    qtype = struct.unpack("!H", query[i + 1 : i + 3])[0]
    question = query[12 : i + 5]
    name = ".".join(labels).lower()
    ip = resolve(name)
    answer = b""
    if ip and qtype == 1:
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, CFG["dns_ttl"], 4) + socket.inet_aton(ip)
    flags = b"\x81\x80" if ip else b"\x81\x83"  # rcode 3: NXDOMAIN
    header = query[:2] + flags + struct.pack("!HHHH", 1, 1 if answer else 0, 0, 0)
    return name, ip, header + question + answer


class DNS(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        try:
            name, ip, reply = dns_reply(data)
        except (IndexError, struct.error):
            return
        if name not in SEEN:  # an A and an AAAA question per lookup, often retried: log each name once
            SEEN.add(name)
            log({"kind": "dns", "query": name, "answer": ip or "NXDOMAIN"})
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


def http_response(host, path):
    """The bytes to answer an HTTP request with: the first matching rule, else the default response."""
    status, ctype, body = CFG["http_status"], CFG["http_content_type"], CFG["http_body"]
    for rule in CFG["http_rules"]:
        if fnmatch.fnmatchcase(host.lower(), (rule.get("host") or "*").lower()) and fnmatch.fnmatchcase(
            path, rule.get("path") or "*"
        ):
            status, ctype, body = rule.get("status", status), rule.get("content_type") or ctype, rule.get("body", "")
            break
    try:
        reason = HTTPStatus(status).phrase
    except ValueError:
        reason = "Unknown"
    data = body.encode("utf-8")
    head = [f"HTTP/1.1 {status} {reason}", f"Content-Type: {ctype}", f"Content-Length: {len(data)}"]
    head += [h for h in CFG["http_headers"] if ":" in h] + ["Connection: close"]
    return ("\r\n".join(head) + "\r\n\r\n").encode("latin-1", "replace") + data


async def handle(reader, writer):
    sock = writer.get_extra_info("socket")
    try:
        raw = sock.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
        port, ip = struct.unpack("!H", raw[2:4])[0], socket.inet_ntoa(raw[4:8])
    except (OSError, AttributeError):  # not redirected (Windows): the sample connected to this listener
        ip, port = sock.getsockname()[:2]
    if (ip, port) in RELAYED:
        return await relay(reader, writer, ip, port)
    record, keep = {"dst_ip": ip, "dst_port": port}, CFG["capture_bytes"]
    banner = next((b["text"] for b in CFG["banners"] if b.get("port") == port), "")
    if banner:  # server-speaks-first protocols (SMTP, FTP, POP3...) wait for a greeting
        writer.write(banner.encode("latin-1", "replace"))
    try:
        data = await asyncio.wait_for(reader.read(4096), CFG["read_timeout"])
    except (asyncio.TimeoutError, OSError):
        data = b""
    if data.startswith(HTTP_METHODS):
        head, _, body = data.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        headers = dict(h.split(":", 1) for h in lines[1:] if ":" in h)
        method, path = (lines[0].split(" ") + [""])[:2]
        host = next((v.strip() for k, v in headers.items() if k.lower() == "host"), "")
        agent = next((v.strip() for k, v in headers.items() if k.lower() == "user-agent"), "")
        log({"kind": "http", **record, "method": method, "host": host, "path": path[:300], "user_agent": agent[:200],
             **({"body": body[:keep].decode("latin-1")} if body and keep else {})})  # fmt: skip
        writer.write(http_response(host.split(":")[0], path))
    elif data[:1] == b"\x16":
        log({"kind": "tls", **record, "sni": sni(data)})
        if CFG["tls"] == "hold":  # keep the client waiting, as a slow server would
            try:
                await asyncio.wait_for(reader.read(4096), CFG["read_timeout"])
            except (asyncio.TimeoutError, OSError):
                pass
    else:
        log({"kind": "tcp", **record, "first_bytes": data[:keep].hex(), **({"banner": True} if banner else {})})
    try:
        await writer.drain()
        writer.close()
    except OSError:
        pass


async def pipe(src, dst):
    sent = 0
    try:
        while data := await src.read(65536):
            sent += len(data)
            dst.write(data)
            await dst.drain()
    except OSError:
        pass
    try:
        dst.close()
    except OSError:
        pass
    return sent


async def relay(reader, writer, ip, port):
    """Splice the sample's connection onto one from the host, which decides whether it goes anywhere."""
    record = {"kind": "relay", "dst_ip": ip, "dst_port": port}
    try:
        host_reader, host_writer = await asyncio.wait_for(POOL.get(), 10)
    except asyncio.TimeoutError:
        log({**record, "error": "no connection from the host relay"})
        writer.close()
        return
    host_writer.write(f"{ip}:{port}\n".encode())
    sent, received = await asyncio.gather(pipe(reader, host_writer), pipe(host_reader, writer))
    log({**record, "bytes_out": sent, "bytes_in": received})


async def from_host(reader, writer):
    await POOL.put((reader, writer))


async def follow(path):
    """Pick up the addresses the host adds during the run."""
    done = 0
    while True:
        await asyncio.sleep(0.5)
        try:
            with open(path, encoding="utf-8") as f:
                lines = f.read().splitlines()
        except OSError:
            continue
        for line in lines[done:]:
            verb, _, spec = line.partition(" ")
            for host, port in addresses(spec):
                if verb == "relay":
                    RELAYED.add((host, port))
                try:
                    SERVERS.append(await asyncio.start_server(handle, host, port))
                except OSError:  # already answered
                    pass
        done = len(lines)


def addresses(spec):
    return [(host, int(port)) for host, _, port in (a.rpartition(":") for a in spec.split(",") if a)]


async def main(dns, tcp):
    loop = asyncio.get_running_loop()
    for host, port in addresses(dns):
        await loop.create_datagram_endpoint(DNS, local_addr=(host, port))
    failed = []
    for host, port in addresses(tcp):
        try:
            SERVERS.append(await asyncio.start_server(handle, host, port))
        except OSError:  # a port the guest OS already uses
            failed.append(f"{host}:{port}")
    if CFG.get("relay_port"):
        SERVERS.append(await asyncio.start_server(from_host, "0.0.0.0", CFG["relay_port"]))
    if CFG.get("control"):
        SERVERS.append(asyncio.ensure_future(follow(CFG["control"])))
    open(LOG, "a").close()  # an empty log means nothing was asked, not that the fake internet never ran
    with open(LOG + ".ready", "w", encoding="utf-8") as f:
        f.write(" ".join(failed))
    await asyncio.Event().wait()  # the servers are already serving; DNS keeps running even if no TCP port bound


if __name__ == "__main__":
    LOG = sys.argv[1]
    with open(sys.argv[2], encoding="utf-8") as f:
        CFG.update(json.load(f))
    asyncio.run(main(sys.argv[3], sys.argv[4]))
