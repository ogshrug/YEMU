"""Synthetic fixtures for njRAT, XWorm, Quasar, Remcos and Snake Keylogger, each built here to the family's documented
format around random bytes. No real malware."""

import base64
import hashlib
import hmac
import struct

from yemu.core import configs, isolate
from yemu.core.configs import asyncrat, dotnet, njrat, pe, quasar, remcos, snake, xworm

from .test_configs import asyncrat_sample, noise


def wide(text):
    return text.encode("utf-16-le")


def dotnet_sample(strings, extra=b""):
    """A .NET metadata root ("BSJB") whose #US heap holds these strings, between random bytes."""
    heap = bytearray(b"\0")
    for s in strings:
        raw = wide(s)
        n = len(raw) + 1
        heap += (bytes([n]) if n < 0x80 else bytes([0x80 | n >> 8, n & 0xFF])) + raw + b"\0"
    while len(heap) % 4:
        heap += b"\0"
    version = b"v4.0.30319\0\0"
    header = b"BSJB" + struct.pack("<HHII", 1, 1, 0, len(version)) + version + struct.pack("<HH", 0, 1)
    root = header + struct.pack("<II", len(header) + 12, len(heap)) + b"#US\0" + bytes(heap)
    return b"MZ" + noise(1022) + root + extra + noise(512, b"tail")


def test_the_user_string_heap_is_read_in_order():
    long = "x" * 200  # a two-byte length
    data = dotnet_sample(["first", long, "", "last"])
    assert dotnet.user_strings(data) == ["first", long, "", "last"]
    assert dotnet.user_strings(noise(5000)) == []
    assert dotnet.user_strings(b"BSJB" + b"\xff" * 40) == []  # a root that lies about its sizes


def njrat_sample():
    strings = ["server.exe", "TEMP", "rat.example-c2.net", "5552", "a3c1f0e9d2b84c7e", "|'|'|",
               base64.b64encode(b"HacKed").decode(), "0.7d", "netsh firewall delete allowedprogram"]  # fmt: skip
    return dotnet_sample(strings, wide("[ENTER]"))


def test_njrat():
    c = njrat.extract(njrat_sample())
    assert c["c2"] == [{"host": "rat.example-c2.net", "port": 5552, "protocol": "tcp"}]
    assert (c["campaign_id"], c["version"], c["mutex"]) == ("HacKed", "0.7d", "a3c1f0e9d2b84c7e")
    # a host kept in base64 by some builds
    b64_host = ["x", base64.b64encode(b"203.0.113.7").decode(), "1177", "key", "|'|'|", "SGk=", "0.7NC"]
    assert njrat.extract(dotnet_sample(b64_host))["c2"][0]["host"] == "203.0.113.7"
    assert njrat.extract(dotnet_sample(["no", "port", "|'|'|", "SGk="])) is None


def _aes_ecb(key, text):
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    pad = padding.PKCS7(128).padder()
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return base64.b64encode(enc.update(pad.update(text.encode()) + pad.finalize()) + enc.finalize()).decode()


def xworm_sample(mutex="Q8zP0kLmN3vB7xYt"):
    settings = ["c2.example-worm.net,198.51.100.23", "7000", "<123456789>", "<Xwormmm>", "XWorm V5.6", "USB.exe"]
    strings = [_aes_ecb(xworm.key(mutex), s) for s in settings] + [mutex, "INFO", "Microsoft"]
    return dotnet_sample(strings, b"".join(wide(s) for s in ("sendPlugin", "OfflineGet", "StartDDos")))


def test_xworm():
    c = xworm.extract(xworm_sample())
    assert [(x["host"], x["port"]) for x in c["c2"]] == [("c2.example-worm.net", 7000), ("198.51.100.23", 7000)]
    assert c["version"] == "XWorm V5.6" and c["mutex"] == "Q8zP0kLmN3vB7xYt"
    assert c["other"] == {"key": "<123456789>", "splitter": "<Xwormmm>", "install_name": "USB.exe", "settings": 6}
    # the mutex is what the key comes from: another one decrypts nothing
    wrong = xworm_sample().replace(wide("Q8zP0kLmN3vB7xYt"), wide("Q8zP0kLmN3vB7xYu"))
    assert xworm.extract(wrong) is None


def _quasar_encrypt(master, text, n):
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    aes_key, auth = asyncrat._keys(master.encode(), asyncrat.SALTS["AsyncRAT"])
    iv = hashlib.md5(text.encode() + bytes([n])).digest()
    pad = padding.PKCS7(128).padder()
    enc = Cipher(algorithms.AES(aes_key), modes.CBC(iv)).encryptor()
    ct = enc.update(pad.update(text.encode()) + pad.finalize()) + enc.finalize()
    return base64.b64encode(hmac.new(auth, iv + ct, hashlib.sha256).digest() + iv + ct).decode()


def quasar_sample(master="4A886EE72F3932EB3311C152EDED110A81EF6553"):
    settings = ["1.4.1", "c2.example-qsr.org:4782;198.51.100.9:4783;", "SubDir", "Client.exe",
                "QSR_MUTEX_t3stMutex99", "Quasar Client Startup", "Office04", "Logs"]  # fmt: skip
    strings = ["Quasar Client\nNo connection"] + [_quasar_encrypt(master, s, i) for i, s in enumerate(settings)]
    return dotnet_sample(strings + [master], b"Quasar.Common\0")


def test_quasar():
    c = quasar.extract(quasar_sample())
    assert [(x["host"], x["port"]) for x in c["c2"]] == [("c2.example-qsr.org", 4782), ("198.51.100.9", 4783)]
    assert (c["version"], c["mutex"], c["campaign_id"]) == ("1.4.1", "QSR_MUTEX_t3stMutex99", "Office04")
    assert c["other"]["install_name"] == "Client.exe" and c["other"]["startup_key"] == "Quasar Client Startup"
    assert c["keys"] == [{"kind": "aes_master_key", "value": "4A886EE72F3932EB3311C152EDED110A81EF6553"}]


def pe_with_resource(name, payload):
    """A PE32 with one .rsrc section holding RCDATA\\<name>\\0409 = payload."""
    sec_rva, sec_raw = 0x1000, 0x200
    tree = bytearray()
    tree += struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1) + struct.pack("<II", pe.RT_RCDATA, 0x80000000 | 0x18)
    tree += struct.pack("<IIHHHH", 0, 0, 0, 0, 1, 0) + struct.pack("<II", 0x80000000 | 0x60, 0x80000000 | 0x30)
    tree += struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1) + struct.pack("<II", 0x409, 0x48)
    tree += struct.pack("<IIII", sec_rva + 0x80, len(payload), 0, 0)
    tree += b"\0" * (0x60 - len(tree))
    tree += struct.pack("<H", len(name)) + wide(name)
    tree += b"\0" * (0x80 - len(tree)) + payload
    dos = b"MZ" + b"\0" * 0x3A + struct.pack("<I", 0x40)
    file_header = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, 0xE0, 0x102)
    optional = bytearray(0xE0)
    struct.pack_into("<H", optional, 0, 0x10B)
    struct.pack_into("<II", optional, 96 + 8 * 2, sec_rva, len(tree))
    section = struct.pack("<8sIIIIIIHHI", b".rsrc", len(tree), sec_rva, len(tree), sec_raw, 0, 0, 0, 0, 0x40000040)
    headers = dos + b"PE\0\0" + file_header + bytes(optional) + section
    return headers + b"\0" * (sec_raw - len(headers)) + bytes(tree) + noise(256)


REMCOS_FIELDS = [b"c2.example-rmc.net:2404:1\x1e198.51.100.40:2405:0\x1e", b"RemoteHost", b"1", b"\x01", b"\x01",
                 b"\x01", b"1", b"100000", b"\x00", b"6", wide("remcos.exe") + b"\0\0", b"\x00", b"\x00", b"0",
                 b"Rmc-T3ST42", b"0"]  # fmt: skip


def remcos_sample(compressed=False):
    clear = remcos.SEPARATOR.join(REMCOS_FIELDS)
    if compressed:  # LZNT1 with one stored (uncompressed) chunk
        clear = struct.pack("<H", 0x3000 | (len(clear) - 1)) + clear
    key = b"k3y-for-the-fixture"
    payload = bytes([len(key)]) + key + remcos.rc4(key, clear)
    return pe_with_resource("SETTINGS", payload) + b"Remcos v7.3.1 Pro\0"


def test_remcos():
    for compressed in (False, True):
        c = remcos.extract(remcos_sample(compressed))
        assert [(x["host"], x["port"], x["protocol"]) for x in c["c2"]] == [
            ("c2.example-rmc.net", 2404, "tls"), ("198.51.100.40", 2405, "tcp"),
        ]  # fmt: skip
        assert (c["campaign_id"], c["mutex"], c["version"]) == ("RemoteHost", "Rmc-T3ST42", "7.3.1 Pro")
        assert c["other"] == {"install_name": "remcos.exe"}
    assert pe.resource(remcos_sample(), "OTHER") is None and remcos.extract(b"MZ" + noise(500)) is None


def test_lznt1_back_references():
    # one literal "a", then a copy of 15 from one back: 16 "a" from a 4-byte chunk
    assert remcos.lznt1(b"\x03\xb0\x02a\x0c\x00") == b"a" * 16
    assert remcos.lznt1(b"\x03\xb0\x02a\xff\xff") == b"a"  # a reference past the start stops it


def _des(text):
    from cryptography.hazmat.primitives import padding

    pad = padding.PKCS7(64).padder()
    enc = snake._cipher(snake.des_key()).encryptor()
    return base64.b64encode(enc.update(pad.update(text.encode()) + pad.finalize()) + enc.finalize()).decode()


def snake_sample():
    settings = ["sender@example-mail.com", "Pa55-w0rd!", "mail.example-mail.com", "drop@example-mail.com",
                "1234567890:AAH" + "x" * 32, "987654321", "587"]  # fmt: skip
    return dotnet_sample([_des(s) for s in settings] + [snake.KEY, "Microsoft"])


def test_snake_keylogger():
    c = snake.extract(snake_sample())
    assert c["c2"] == [{"host": "mail.example-mail.com", "port": 587, "protocol": "smtp"}]
    assert {"kind": "smtp_password", "value": "Pa55-w0rd!"} in c["keys"]
    assert {"kind": "telegram_bot_token", "value": "1234567890:AAH" + "x" * 32} in c["keys"]
    assert c["other"] == {"smtp_user": "sender@example-mail.com", "receiver": "drop@example-mail.com",
                          "telegram_chat_id": "987654321", "settings": 7}  # fmt: skip


def test_the_worker_selects_each_new_family_by_yara(tmp_path):
    lower = asyncrat_sample().replace(wide("Input can not be null."), wide("input can not be null."))
    files = {"njrat": njrat_sample(), "xworm": xworm_sample(), "quasar": quasar_sample(), "remcos": remcos_sample(),
             "snake": snake_sample(), "asyncrat-0.5.8": lower}  # fmt: skip
    targets = []
    for name, data in files.items():
        (tmp_path / name).write_bytes(data)
        targets.append((name, str(tmp_path / name)))
    found, _lockdown = isolate.run("configs", {"targets": targets}, timeout=300)
    assert [(c["source"], c["family"]) for c in found] == [
        ("njrat", "njRAT"), ("xworm", "XWorm"), ("quasar", "QuasarRAT"), ("remcos", "Remcos"),
        ("snake", "Snake Keylogger"), ("asyncrat-0.5.8", "AsyncRAT"),
    ]  # fmt: skip
    iocs = configs.iocs(found)
    for host in ("rat.example-c2.net", "c2.example-worm.net", "c2.example-qsr.org", "c2.example-rmc.net"):
        assert ("domain", host) in iocs
    assert ("c2", "mail.example-mail.com:587") in iocs
