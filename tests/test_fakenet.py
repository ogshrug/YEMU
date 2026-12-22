import asyncio
import importlib.util
import json
import socket
import struct

import pytest

from yemu.core import heuristics, report_model
from yemu.core.stages.common import FAKENET_SCRIPT


def _fakenet():
    spec = importlib.util.spec_from_file_location("fakenet", FAKENET_SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _query(name, qtype):
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    return b"\x12\x34\x01\x00" + struct.pack("!HHHH", 1, 0, 0, 0) + labels + b"\x00" + struct.pack("!HH", qtype, 1)


def test_dns_answers_every_name_with_the_fake_ip():
    fn = _fakenet()
    name, _, reply = fn.dns_reply(_query("C2.Evil.example", 1))
    assert name == "c2.evil.example"
    assert reply[:2] == b"\x12\x34" and struct.unpack("!H", reply[6:8])[0] == 1
    assert reply.endswith(socket.inet_aton(heuristics.FAKE_IP))
    _, _, aaaa = fn.dns_reply(_query("c2.evil.example", 28))
    assert struct.unpack("!H", aaaa[6:8])[0] == 0  # no IPv6 answer, so clients fall back to the fake IPv4


def test_sni_is_read_from_a_client_hello():
    host = b"exfil.example.net"
    ext = struct.pack("!HHHBH", 0, len(host) + 5, len(host) + 3, 0, len(host)) + host
    body = b"\x03\x03" + b"\x00" * 32 + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + struct.pack("!H", len(ext)) + ext
    hello = b"\x16\x03\x01" + struct.pack("!H", len(body) + 4) + b"\x01" + len(body).to_bytes(3, "big") + body
    fn = _fakenet()
    assert fn.sni(hello) == "exfil.example.net"
    assert fn.sni(b"\x16\x03\x01garbage") == ""


def test_fake_ip_counts_as_reaching_out():
    ev = {"type": "network", "action": "connect", "dst_ip": heuristics.FAKE_IP, "dst_port": "80"}
    assert heuristics.analyse([ev])["network_alerts"] == 1


def test_report_labels_fakenet_requests():
    http = {"action": "http", "method": "GET", "host": "c2.example", "path": "/b?id=1", "source": "fakenet"}
    tls = {"action": "tls", "sni": "x.example", "dst_ip": heuristics.FAKE_IP, "dst_port": 443, "source": "fakenet"}
    assert report_model.describe_event("network", http) == "HTTP GET c2.example/b?id=1"
    assert report_model.describe_event("network", tls).startswith("TLS to x.example")
    # what a sample sent over raw TCP is shown, readable: a bot's hello to its C2
    tcp = {"action": "tcp", "dst_ip": "45.33.32.156", "dst_port": 8443, "first_bytes": b"HELLO bot-42\n".hex()}
    assert report_model.describe_event("network", tcp) == "connect 45.33.32.156:8443 sent 'HELLO bot-42.'"
    assert report_model.printable("ab" * 100) == "." * 80 + "..."
    assert report_model.printable("not hex") == ""
    # a connection let through to the real internet is not a failure
    relay = {"action": "relay", "dst_ip": "45.33.32.156", "dst_port": 80, "result": "relayed", "bytes_out": 42,
             "bytes_in": 176, "source": "relay"}  # fmt: skip
    assert report_model.describe_event("network", relay) == "real internet 45.33.32.156:80: 42 bytes out, 176 in"
    relay.update(result="refused")
    assert report_model.describe_event("network", relay) == "real internet 45.33.32.156:80 (refused)"


def test_dns_overrides_and_nxdomain():
    fn = _fakenet()
    fn.CFG.update(
        dns_ttl=5,
        unknown_names="nxdomain",
        dns_overrides=[{"name": "*.evil.example", "ip": "10.6.6.6"}, {"name": "dead.example", "ip": ""}],
    )
    _, ip, reply = fn.dns_reply(_query("c2.EVIL.example", 1))
    assert ip == "10.6.6.6" and reply.endswith(socket.inet_aton("10.6.6.6"))
    assert struct.unpack("!I", reply[-10:-6])[0] == 5  # TTL
    for name in ("dead.example", "other.example"):  # explicit NXDOMAIN, and unknown names under nxdomain
        _, ip, reply = fn.dns_reply(_query(name, 1))
        assert ip is None and reply[3] & 0x0F == 3 and struct.unpack("!H", reply[6:8])[0] == 0


def test_http_rules_pick_the_response():
    fn = _fakenet()
    fn.CFG.update(
        http_headers=["Server: nginx"],
        http_rules=[
            {"host": "*.c2.example", "path": "/gate*", "status": 404, "content_type": "text/plain", "body": "no"}
        ],
    )
    hit = fn.http_response("a.c2.example", "/gate.php?id=1")
    assert hit.startswith(b"HTTP/1.1 404 Not Found\r\n") and b"Server: nginx\r\n" in hit and hit.endswith(b"\r\n\r\nno")
    miss = fn.http_response("other.example", "/gate.php")
    assert miss.startswith(b"HTTP/1.1 200 OK\r\n") and b"Content-Length: 0\r\n" in miss


def test_fakenet_config_is_validated():
    import copy

    from yemu import config

    f = copy.deepcopy(config.DEFAULTS["fakenet"])
    assert config.fakenet_problem(f) == ""
    for bad in (
        {"answer_ip": "127.0.0.1"},
        {"dns_overrides": [{"name": "x.example", "ip": "not-an-ip"}]},
        {"tcp_ports": [0]},
        {"http_rules": [{"status": 99}]},
        {"banners": [{"port": 25, "text": "a"}, {"port": 25, "text": "b"}]},
        {"http_headers": ["X: a\r\nY: b"]},
    ):
        assert config.fakenet_problem({**f, **bad}), bad


def test_custom_fake_addresses_count_as_reaching_out():
    from yemu.core.stages.common import fake_ips

    ev = {"type": "network", "action": "connect", "dst_ip": "10.6.6.6", "dst_port": "443"}
    assert heuristics.analyse([ev])["network_alerts"] == 0  # a private address on its own is not "out"
    ips = fake_ips({"answer_ip": "198.18.0.1", "dns_overrides": [{"name": "*.evil.example", "ip": "10.6.6.6"}]})
    assert heuristics.analyse([ev], fake_ips=ips)["network_alerts"] == 1


def test_listen_addresses():
    fn = _fakenet()
    assert fn.addresses("127.0.0.1:53") == [("127.0.0.1", 53)]
    assert fn.addresses("198.18.0.10:80,198.18.0.10:443,") == [("198.18.0.10", 80), ("198.18.0.10", 443)]


@pytest.mark.asyncio
async def test_a_connection_that_was_not_redirected_is_logged_with_its_own_address(tmp_path):
    # Windows guests have no nft redirect: the sample connects to the listener on the fake address itself
    fn = _fakenet()
    fn.LOG = str(tmp_path / "fakenet.log")
    fn.CFG.update(read_timeout=2)
    server = await asyncio.start_server(fn.handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(b"GET /gate.php HTTP/1.1\r\nHost: c2.example\r\n\r\n")
    await writer.drain()
    assert (await reader.read()).startswith(b"HTTP/1.1 200")
    writer.close()
    server.close()
    with open(fn.LOG, encoding="utf-8") as f:
        record = json.loads(f.readline())
    assert (record["kind"], record["dst_ip"], record["dst_port"], record["host"]) == (
        "http",
        "127.0.0.1",
        port,
        "c2.example",
    )


async def _tls_server(tmp_path, **cfg):
    from yemu.core import tls_ca

    ca = tls_ca.make()
    fn = _fakenet()
    fn.LOG = str(tmp_path / "fakenet.log")
    fn.CFG.update(read_timeout=5, tls="decrypt", **ca["settings"], **cfg)
    server = await asyncio.start_server(fn.handle, "127.0.0.1", 0)
    return fn, ca, server, server.sockets[0].getsockname()[1]


def _records(fn):
    with open(fn.LOG, encoding="utf-8") as f:
        return [json.loads(line) for line in f]


@pytest.mark.asyncio
async def test_https_is_decrypted_with_a_certificate_for_the_name_asked_for(tmp_path):
    import ssl

    fn, ca, server, port = await _tls_server(tmp_path, http_body="hello from the fake internet")
    client = ssl.create_default_context(cadata=ca["ca_pem"])  # the guest trusts the run's CA, nothing else
    for name in ("c2.example", "update.example.org"):
        reader, writer = await asyncio.open_connection("127.0.0.1", port, ssl=client, server_hostname=name)
        cert = writer.get_extra_info("peercert")
        assert dict(x[0] for x in cert["subject"])["commonName"] == name
        assert ("DNS", name) in cert["subjectAltName"]
        assert dict(x[0] for x in cert["issuer"])["commonName"] == "Corporate Root CA"
        head = f"POST /gate.php?id=7 HTTP/1.1\r\nHost: {name}\r\nUser-Agent: evil/1.0\r\nContent-Length: 3\r\n\r\n"
        writer.write(head.encode())
        await writer.drain()
        await asyncio.sleep(0.1)  # the body in its own TLS record, as urllib sends it
        writer.write(b"k=v")
        await writer.drain()
        reply = await reader.read()
        assert reply.startswith(b"HTTP/1.1 200") and reply.endswith(b"hello from the fake internet")
        writer.close()
    server.close()
    records = _records(fn)
    tls = [r for r in records if r["kind"] == "tls"]
    http = [r for r in records if r["kind"] == "http"]
    assert [r["sni"] for r in tls] == ["c2.example", "update.example.org"] and all(r["decrypted"] for r in tls)
    assert http[0]["tls"] and http[0]["method"] == "POST" and http[0]["path"] == "/gate.php?id=7"
    assert http[0]["host"] == "c2.example" and http[0]["user_agent"] == "evil/1.0" and http[0]["body"] == "k=v"
    assert len(fn.CONTEXTS) == 2  # one certificate per name, made once


@pytest.mark.asyncio
async def test_a_client_that_refuses_the_certificate_is_logged(tmp_path):
    import ssl

    fn, _ca, server, port = await _tls_server(tmp_path)
    pinned = ssl.create_default_context()  # the public CAs only: like a sample that pins or ships its own list
    with pytest.raises(ssl.SSLError):
        await asyncio.open_connection("127.0.0.1", port, ssl=pinned, server_hostname="pinned.example")
    await asyncio.sleep(0.2)
    server.close()
    (record,) = _records(fn)
    assert record["kind"] == "tls" and record["sni"] == "pinned.example" and not record["decrypted"]
    assert record["error"]


@pytest.mark.asyncio
async def test_no_sni_gets_a_certificate_for_the_address(tmp_path):
    import ssl

    fn, ca, server, port = await _tls_server(tmp_path)
    client = ssl.create_default_context(cadata=ca["ca_pem"])
    client.check_hostname = False
    reader, writer = await asyncio.open_connection("127.0.0.1", port, ssl=client)
    assert ("IP Address", "127.0.0.1") in writer.get_extra_info("peercert")["subjectAltName"]
    writer.write(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
    await writer.drain()
    await reader.read()
    writer.close()
    server.close()


def test_cert_name_falls_back_to_the_address_for_odd_names():
    fn = _fakenet()
    assert fn.cert_name("Evil.Example.", "1.2.3.4") == "evil.example"
    assert fn.cert_name("", "1.2.3.4") == "1.2.3.4"
    assert fn.cert_name("bad name/../x", "1.2.3.4") == "1.2.3.4"
    assert fn.cert_name("a" * 300, "1.2.3.4") == "1.2.3.4"


def test_report_and_intel_use_https_for_decrypted_requests():
    det = {"action": "http", "tls": True, "method": "GET", "host": "c2.example", "path": "/x", "source": "fakenet"}
    assert report_model.describe_event("network", det).startswith("HTTPS GET c2.example/x")
    refused = {"action": "tls", "sni": "p.example", "dst_ip": "1.2.3.4", "dst_port": 443, "error": "unknown ca"}
    assert report_model.describe_event("network", refused).endswith("certificate refused: unknown ca")
