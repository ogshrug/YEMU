"""Synthetic fixtures: each built here to the family's documented format, around random bytes. No real malware."""

import base64
import hashlib
import hmac
import os
import struct

import pytest

from yemu.core import configs, isolate
from yemu.core.configs import asyncrat, cobaltstrike, metasploit, mirai, xorddos

ELF = b"\x7fELF\x02\x01\x01" + b"\0" * 9


def noise(n=4096, seed=b"yemu"):
    out = b""
    while len(out) < n:
        seed = hashlib.sha256(seed).digest()
        out += seed
    return out[:n]


def beacon(key=0x2E):
    def entry(sid, kind, value):
        return struct.pack(">HHH", sid, kind, len(value)) + value

    block = b"".join([
        entry(1, 1, struct.pack(">H", 8)), entry(2, 1, struct.pack(">H", 443)), entry(3, 2, struct.pack(">I", 60000)),
        entry(7, 3, b"\x30\x81\x9f" + b"\x01" * 13 + b"\0" * 240),
        entry(8, 3, b"cdn.example-c2.com,/jquery-3.3.1.min.js".ljust(256, b"\0")),
        entry(9, 3, b"Mozilla/5.0 (Windows NT 10.0)".ljust(128, b"\0")),
        entry(37, 2, struct.pack(">I", 305419896)), b"\0\0",
    ])  # fmt: skip
    return noise() + bytes(b ^ key for b in block) + noise(seed=b"tail")


def test_cobalt_strike_beacon():
    for key, version in ((0x2E, "4"), (0x69, "3")):
        c = cobaltstrike.extract(beacon(key))
        assert c["version"] == version and c["campaign_id"] == "305419896"
        assert c["c2"] == [
            {"host": "cdn.example-c2.com", "port": 443, "protocol": "https", "uri": "/jquery-3.3.1.min.js"}
        ]
        assert c["other"]["user_agent"] == "Mozilla/5.0 (Windows NT 10.0)" and c["other"]["sleep_ms"] == 60000
    assert cobaltstrike.extract(noise(65536)) is None


def test_metasploit_stagers():
    x86 = b"\x31\xdb\xf7\xe3\x53\x43\x53\x6a\x02\x89\xe1\xb0\x66\xcd\x80\x93\x59\xb0\x3f\xcd\x80\x49\x79\xf9"
    x86 += b"\x68" + bytes([203, 0, 113, 7]) + b"\x68\x02\x00\x11\x5c\x89\xe1\xb0\x66\x50\x51\x53\xb3\x03"
    x64 = b"\x6a\x29\x58\x99\x6a\x02\x5f\x6a\x01\x5e\x0f\x05\x48\x97"
    x64 += b"\x48\xb9\x02\x00\x01\xbb" + bytes([198, 51, 100, 9]) + b"\x51\x48\x89\xe6\x6a\x10\x5a\x6a\x2a\x58\x0f\x05"
    c = metasploit.extract(ELF + noise(512) + x86 + noise(256) + x64)
    assert c["c2"] == [
        {"host": "203.0.113.7", "port": 4444, "protocol": "tcp"},
        {"host": "198.51.100.9", "port": 443, "protocol": "tcp"},
    ]
    assert metasploit.extract(b"\x68\0\0\0\0\x68\x02\x00\x11\x5c\x89\xe1") is None  # 0.0.0.0 isn't a C2


def mirai_sample(key=0x22):
    table = [b"cnc.example-bots.net", b"report.example-bots.net", b"/proc/", b"/exe", b"/dev/watchdog",
             b"/dev/misc/watchdog", b"shell", b"enable", b"system"]  # fmt: skip
    encoded = b"".join(bytes(c ^ key for c in s + b"\0") + b"\0" for s in table)
    return ELF + noise(2048) + b"plain.example.org\0" + encoded + noise(1024, b"t")


def test_mirai_table():
    for key in (0x22, 0x37):
        c = mirai.extract(mirai_sample(key))
        assert [x["host"] for x in c["c2"]] == ["cnc.example-bots.net", "report.example-bots.net"]
        assert c["keys"] == [{"kind": "table_xor", "value": hex(key)}]


def test_xorddos():
    key = b"BB2FA36AAA9541F0"

    def enc(s, at):
        return bytes(b ^ key[i % 16] for i, b in enumerate(s))

    blob = bytearray(ELF + noise(3000))
    blob += b"\0" * 7 + key + b"\0"
    for host in (b"ddos.example-x.com:3502\0", b"192.0.2.44:2897\0"):
        blob += noise(37, host) + enc(host, 0)
    c = xorddos.extract(bytes(blob))
    assert {(x["host"], x["port"]) for x in c["c2"]} == {("ddos.example-x.com", 3502), ("192.0.2.44", 2897)}
    assert xorddos.extract(ELF + noise(5000)) is None


def asyncrat_sample(salt=asyncrat.SALTS["AsyncRAT"]):
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    master = b"7RnR2kQx0ZJqVdhC9pK1sWm3aT8yLbE4"
    derived = hashlib.pbkdf2_hmac("sha1", master, salt, 50000, 96)
    aes_key, auth = derived[:32], derived[32:]

    def encrypt(text, n):
        iv = hashlib.md5(text.encode() + bytes([n])).digest()
        pad = padding.PKCS7(128).padder()
        body = pad.update(text.encode()) + pad.finalize()
        enc = Cipher(algorithms.AES(aes_key), modes.CBC(iv)).encryptor()
        ct = enc.update(body) + enc.finalize()
        return base64.b64encode(hmac.new(auth, iv + ct, hashlib.sha256).digest() + iv + ct).decode()

    settings = ["6606,7707,8808", "rat.example-c2.net,203.0.113.50", "0.5.8", "false", "%AppData%", "",
                "AsyncMutex_6SI8OkPnk", "null", "Default"]  # fmt: skip
    strings = [encrypt(s, i) for i, s in enumerate(settings)]
    strings.insert(5, base64.b64encode(master).decode())
    strings += ["masterKey can not be null or empty.", "Input can not be null."]
    heap = b"".join(len(s.encode("utf-16-le")).to_bytes(1, "big") + s.encode("utf-16-le") + b"\x01" for s in strings)
    return b"MZ" + noise(1500) + heap + noise(800, b"x")


def test_asyncrat_settings():
    c = asyncrat.extract(asyncrat_sample())
    assert {(x["host"], x["port"]) for x in c["c2"]} == {
        (h, p) for h in ("rat.example-c2.net", "203.0.113.50") for p in (6606, 7707, 8808)
    }
    assert c["version"] == "0.5.8" and c["mutex"] == "AsyncMutex_6SI8OkPnk" and c["other"]["variant"] == "AsyncRAT"
    assert asyncrat.extract(asyncrat_sample(asyncrat.SALTS["DcRat"]))["other"]["variant"] == "DcRat"


def test_the_worker_selects_by_yara_and_drops_what_does_not_decode(tmp_path):
    files = {"beacon": beacon(), "mirai": mirai_sample(), "plain": ELF + noise(9000), "lying": cobaltstrike.HEADER[0]}
    targets = []
    for name, data in files.items():
        (tmp_path / name).write_bytes(data)
        targets.append((name, str(tmp_path / name)))
    targets.append(("missing", str(tmp_path / "nope")))
    found, lockdown = isolate.run("configs", {"targets": targets}, timeout=120)
    assert [(c["source"], c["family"]) for c in found] == [("beacon", "Cobalt Strike"), ("mirai", "Mirai")]
    assert configs.iocs(found) == [
        ("domain", "cdn.example-c2.com"), ("c2", "cdn.example-c2.com:443"),
        ("domain", "cnc.example-bots.net"), ("domain", "report.example-bots.net"),
    ]  # fmt: skip
    score, reasons = configs.findings(found)
    assert score == {"malware_configs": 2}
    assert reasons[0]["text"] == (
        "The Cobalt Strike configuration was decoded from beacon: C2 cdn.example-c2.com:443, campaign 305419896."
    )


def test_hostile_values_are_cut_and_bad_ports_dropped():
    c = configs.clean({"c2": [{"host": "x" * 5000, "port": 70000}], "other": {"k" * 99: "v" * 999}}, "F")
    assert len(c["c2"][0]["host"]) == configs.MAX_VALUE and c["c2"][0]["port"] is None
    assert configs.clean({"c2": [], "keys": []}, "F") is None and configs.clean("nonsense", "F") is None
    assert configs.iocs([c]) == []  # not a host name


@pytest.mark.asyncio
async def test_a_mock_run_reports_the_configuration_and_its_c2(tmp_path):
    from yemu.core.export import to_html
    from yemu.core.orchestrator import Orchestrator
    from yemu.core.report_model import build_report
    from yemu.core.vm_manager import MockVMManager
    from yemu.storage.db import Database

    sample = tmp_path / "bot"
    sample.write_bytes(mirai_sample())
    db = Database(str(tmp_path / "t.db"))
    await db.connect()
    try:
        aid = await Orchestrator(db, vm_manager=MockVMManager()).run_analysis(str(sample), execution_wait=1)
        report = build_report(await db.get_analysis_details(aid), await db.get_analysis_events(aid))
    finally:
        await db.close()
    assert report["configs"][0]["family"] == "Mirai" and report["verdict"] == "malicious"
    assert {"type": "domain", "value": "cnc.example-bots.net"}.items() <= next(
        i for i in report["iocs"] if i["value"] == "cnc.example-bots.net"
    ).items()
    assert "Configuration: Mirai" in to_html(report)
    assert os.environ.get("YEMU_HOME")
