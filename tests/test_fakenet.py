import importlib.util
import socket
import struct

from yemu.core import heuristics, report_model
from yemu.core.orchestrator import FAKENET_SCRIPT


def _fakenet():
    spec = importlib.util.spec_from_file_location("fakenet", FAKENET_SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.FAKE_IP = heuristics.FAKE_IP
    return mod


def _query(name, qtype):
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    return b"\x12\x34\x01\x00" + struct.pack("!HHHH", 1, 0, 0, 0) + labels + b"\x00" + struct.pack("!HH", qtype, 1)


def test_dns_answers_every_name_with_the_fake_ip():
    fn = _fakenet()
    name, reply = fn.dns_reply(_query("C2.Evil.example", 1))
    assert name == "c2.evil.example"
    assert reply[:2] == b"\x12\x34" and struct.unpack("!H", reply[6:8])[0] == 1
    assert reply.endswith(socket.inet_aton(heuristics.FAKE_IP))
    _, aaaa = fn.dns_reply(_query("c2.evil.example", 28))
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
