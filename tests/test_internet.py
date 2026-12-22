import asyncio
import importlib.util
import ipaddress
import json
import os
import socket
import struct

import pytest

from yemu import config as yemu_config
from yemu import paths
from yemu.core import gateway_vm, internet, online, report_model
from yemu.core.internet import ExitProblem, Internet, way_out
from yemu.core.orchestrator import Orchestrator
from yemu.core.qemu_backend import QemuBackend
from yemu.core.stages.common import AnalysisAborted
from yemu.core.vm_manager import MockVMManager
from yemu.storage.db import Database

SITE, OTHER = "93.184.215.14", "45.33.32.156"


def _gateway_module():
    spec = importlib.util.spec_from_file_location("gateway_guest", paths.PACKAGE_DIR / "guest" / "gateway.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class World:
    """The gateway program on loopback with the host side connected to it, and a "real internet" behind dial()."""

    def __init__(self, monkeypatch, ask=None):
        self.gw = _gateway_module()
        self.gw.TOKEN = b"t" * 64
        self.dialled, self.notes, self.servers = [], [], []
        self.exit_up = True
        monkeypatch.setattr(internet, "dial", self._dial)
        monkeypatch.setattr(internet, "resolve", self._resolve)
        self.answers = {"site.example": [SITE]}
        self.net = Internet(
            "proxy", "socks5://127.0.0.1:1", 0, "t" * 64, lambda m, s="INFO": self.notes.append((s, m)), ask
        )

    async def _site(self, reader, writer):
        try:
            while data := await reader.read(65536):
                writer.write(b"real:" + data)
                await writer.drain()
        except OSError:
            pass
        writer.close()

    async def _dial(self, proxy, ip, port):
        self.dialled.append((ip, port))
        return await asyncio.open_connection("127.0.0.1", self.site_port)

    async def _resolve(self, proxy, name):
        return name in self.answers, self.answers.get(name, [])

    async def __aenter__(self):
        site = await asyncio.start_server(self._site, "127.0.0.1", 0)
        hosts = await asyncio.start_server(self.gw.from_host, "127.0.0.1", 0)
        self.servers = [site, hosts]
        self.site_port = site.sockets[0].getsockname()[1]
        self.net.port = hosts.sockets[0].getsockname()[1]
        self.net._exit_alive = self._alive
        self.task = asyncio.create_task(self.net.run())
        self.net.open()
        return self

    async def _alive(self):
        if not self.exit_up:
            raise OSError("connection refused")

    async def __aexit__(self, *exc):
        self.task.cancel()
        await asyncio.gather(self.task, return_exceptions=True)
        for s in self.servers:
            s.close()

    async def connect(self, ip, port):
        """What the gateway does with one connection from the sample: (reader, writer), or None when refused."""
        reader, writer, answer = await self.gw.ask_host({"op": "tcp", "ip": ip, "port": port})
        return (reader, writer) if answer and answer.get("ok") else None


@pytest.mark.asyncio
async def test_web_ports_work_and_everything_dangerous_is_refused(monkeypatch):
    async with World(monkeypatch) as w:
        reader, writer = await w.connect(SITE, 443)
        writer.write(b"hello")
        assert await asyncio.wait_for(reader.read(100), 5) == b"real:hello"
        private = ["127.0.0.1", "10.0.2.2", "10.0.99.2", "192.168.1.1", "172.16.0.1", "169.254.169.254", "100.64.0.1"]
        private += ["224.0.0.1", "0.0.0.0", "255.255.255.255", "::1", "fe80::1", "::ffff:192.168.1.1", "nonsense", ""]
        for ip in private:
            assert await w.connect(ip, 443) is None, ip
        for port in (23, 25, 135, 139, 445, 465, 587, 2323, 3389, 5900, 5901):
            assert await w.connect(SITE, port) is None, port
        assert await w.connect(SITE, 4444) is None  # nobody to ask
        assert await w.connect(SITE, 0) is None and await w.connect(SITE, 99999) is None
    assert w.dialled == [(SITE, 443)]
    first = w.net.records[0]
    assert first["result"] == "connected" and first["bytes_out"] == 5 and first["bytes_in"] == 10
    assert all(r["result"].startswith("refused") for r in w.net.records[1:])


@pytest.mark.asyncio
async def test_other_ports_are_asked_about_once_but_blocked_ones_never(monkeypatch):
    asked = []

    async def ask(where):
        asked.append(where)
        return SITE in where

    async with World(monkeypatch, ask) as w:
        assert await w.connect(SITE, 8080) and await w.connect(SITE, 8080)
        assert await w.connect(OTHER, 8080) is None and await w.connect(SITE, 445) is None
        assert await w.connect("192.168.1.1", 8080) is None
        assert len(asked) == 2
        monkeypatch.setattr(internet, "MAX_QUESTIONS", 2)
        assert await w.connect(SITE, 9999) is None and len(asked) == 2  # a port scan can't flood the analyst


@pytest.mark.asyncio
async def test_the_kill_switch_closes_open_connections_and_refuses_new_ones(monkeypatch):
    monkeypatch.setattr(internet, "CHECK_EVERY", 0.05)
    async with World(monkeypatch) as w:
        reader, writer = await w.connect(SITE, 443)
        writer.write(b"x")
        assert await asyncio.wait_for(reader.read(100), 5) == b"real:x"
        w.exit_up = False
        try:
            ended = await asyncio.wait_for(reader.read(100), 5)
        except OSError:
            ended = b""
        assert ended == b"" and "stopped working" in w.net.closed and not w.net.over_limit
        w.exit_up = True
        await asyncio.sleep(1.2)  # the closed pool connections come back after a second
        assert await w.connect(SITE, 443) is None  # cut for good, even if the exit returns
    assert w.dialled == [(SITE, 443)]


@pytest.mark.asyncio
async def test_limits_cut_the_internet_and_become_a_finding(monkeypatch):
    monkeypatch.setattr(internet, "MAX_ADDRESSES", 2)
    async with World(monkeypatch) as w:
        assert await w.connect(SITE, 80) and await w.connect(OTHER, 80)
        assert await w.connect("8.8.8.8", 80) is None
        assert w.net.over_limit and "2 different addresses" in w.net.closed

    monkeypatch.setattr(internet, "MAX_NEW_PER_MINUTE", 3)
    async with World(monkeypatch) as w:
        for _ in range(3):
            assert await w.connect(SITE, 80)
        assert await w.connect(SITE, 80) is None and "3 connections in a minute" in w.net.closed

    monkeypatch.setattr(internet, "MAX_NEW_PER_MINUTE", 60)
    monkeypatch.setattr(internet, "MAX_OUT", 1000)
    async with World(monkeypatch) as w:
        _, writer = await w.connect(SITE, 80)
        writer.write(b"z" * 5000)
        for _ in range(100):
            if w.net.closed:
                break
            await asyncio.sleep(0.02)
        assert "sent" in w.net.closed and w.net.bytes_out <= 1000

    class Run:
        internet = w.net

    findings = {"reasons": []}
    online.add_findings(findings, Run)
    assert "over a limit" in findings["reasons"][0]["text"] and "records" not in findings["internet"]


@pytest.mark.asyncio
async def test_no_more_than_the_allowed_connections_are_open_at_once(monkeypatch):
    monkeypatch.setattr(internet, "MAX_OPEN", 2)
    async with World(monkeypatch) as w:
        first, second = await w.connect(SITE, 80), await w.connect(SITE, 80)
        third = asyncio.create_task(w.connect(SITE, 80))
        await asyncio.sleep(0.3)
        assert not third.done() and len(w.dialled) == 2
        first[1].close()
        assert await asyncio.wait_for(third, 5) and second


@pytest.mark.asyncio
async def test_names_are_looked_up_through_the_exit_and_odd_ones_refused(monkeypatch):
    async with World(monkeypatch) as w:

        async def ask(name, kind=1):
            return (await w.gw.ask_host({"op": "dns", "name": name, "type": kind}))[2]

        assert await ask("site.example") == {"found": True, "ips": [SITE]}
        assert await ask("gone.example") == {"found": False, "ips": []}
        assert await ask("site.example", 28) == {"found": True, "ips": []}  # AAAA: IPv4 only
        for bad in ("", "a b", "x&type=TXT", "a/../b", "-", "a..b", "x" * 300):
            assert await ask(bad) is None, bad
        assert await w.connect(SITE, 443)
        assert w.net.records[-1]["name"] == "site.example"


@pytest.mark.asyncio
async def test_lookups_are_reused_and_limited_without_cutting_the_run(monkeypatch):
    monkeypatch.setattr(internet, "MAX_NAMES_PER_MINUTE", 2)
    async with World(monkeypatch) as w:
        asked = []
        resolve = w._resolve

        async def counted(proxy, name):
            asked.append(name)
            return await resolve(proxy, name)

        monkeypatch.setattr(internet, "resolve", counted)
        for name in ("site.example", "SITE.example", "b.example", "c.example", "site.example"):
            await w.gw.ask_host({"op": "dns", "name": name, "type": 1})
        assert asked == ["site.example", "b.example"] and not w.net.closed
        assert "names in a minute" in w.net.records[3]["result"] and w.net.records[4]["result"] == "resolved"


@pytest.mark.asyncio
async def test_nothing_gets_out_before_the_sample_starts(monkeypatch):
    async with World(monkeypatch) as w:
        w.net.opened = False
        assert await w.connect(SITE, 443) is None and not w.dialled and not w.net.records
        w.net.open()
        assert await w.connect(SITE, 443)


@pytest.mark.asyncio
async def test_private_answers_are_dropped(monkeypatch):
    async def body(proxy, ip, host, path, accept="*/*", limit=0):
        data = [{"type": 5, "data": "x.example"}, *({"type": 1, "data": d} for d in ("192.168.1.1", "127.0.0.1", SITE))]
        return json.dumps({"Status": 0, "Answer": data}).encode()

    monkeypatch.setattr(internet, "https_get", body)
    assert await internet.resolve("socks5://x:1", "rebind.example") == (True, [SITE])


@pytest.mark.asyncio
async def test_tor_must_be_tor(monkeypatch):
    async def resolve(proxy, name):
        return True, [SITE]

    async def page(proxy, ip, host, path, **kw):
        return json.dumps({"IsTor": is_tor, "IP": OTHER}).encode()

    monkeypatch.setattr(internet, "resolve", resolve)
    monkeypatch.setattr(internet, "https_get", page)
    is_tor = True
    net = Internet("tor", "socks5://127.0.0.1:9050", 0, "t")
    await net.check_exit()
    assert net.address == OTHER
    is_tor = False
    with pytest.raises(ExitProblem, match="not a Tor proxy"):
        await net.check_exit()

    async def down(proxy, name):
        raise OSError("connection refused")

    monkeypatch.setattr(internet, "resolve", down)
    with pytest.raises(ExitProblem, match="connection refused"):
        await net.check_exit()


def test_an_exit_is_never_this_computers_own_address():
    with pytest.raises(ExitProblem, match="direct"):
        way_out({"tor_proxy": "", "proxy": "direct"}, "proxy")
    with pytest.raises(ExitProblem, match="first"):
        way_out({"tor_proxy": "", "proxy": ""}, "tor")
    with pytest.raises(ExitProblem, match="unknown"):
        way_out({"tor_proxy": "", "proxy": ""}, "direct")
    path = paths.config_file()
    path.write_text('[internet]\nproxy = "direct"\n', encoding="utf-8")
    with pytest.raises(yemu_config.ConfigError, match="not direct"):
        yemu_config.load()
    path.write_text('[internet]\nproxy = "socks5://me:secret@host:1"\n', encoding="utf-8")
    assert "secret" not in yemu_config.dumps(yemu_config.redacted(yemu_config.load()))


@pytest.mark.asyncio
async def test_the_gateway_wants_the_runs_token():
    gw = _gateway_module()
    gw.TOKEN = b"t" * 64
    server = await asyncio.start_server(gw.from_host, "127.0.0.1", 0)
    reader, writer = await asyncio.open_connection(*server.sockets[0].getsockname()[:2])
    writer.write(b"guess\n")
    assert await asyncio.wait_for(reader.read(1), 5) == b"" and gw.POOL.empty()
    server.close()


def test_dns_packets():
    gw = _gateway_module()
    query = b"\x12\x34\x01\x00\x00\x01" + bytes(6) + b"\x04site\x07example\x00" + struct.pack("!HH", 1, 1)
    name, kind, end = gw.question(query + b"trailing")
    assert (name, kind, end) == ("site.example", 1, len(query))
    reply = gw.answer_packet(query, end, [SITE], True)
    assert reply[:2] == b"\x12\x34" and reply[3] & 15 == 0 and reply.endswith(socket.inet_aton(SITE))
    assert gw.answer_packet(query, end, [], False)[3] & 15 == 3
    for bad in (b"", query[:12], query[:20], b"\x12\x34\x81" + query[3:], query[:12] + b"\xc0\x0c" + bytes(8)):
        with pytest.raises((ValueError, IndexError, struct.error)):
            gw.question(bad)


def test_vm_commands_leave_no_other_way_out(tmp_path, monkeypatch):
    backend = QemuBackend()
    backend.qemu_system, backend._accel = "qemu", "kvm"
    g = gateway_vm.GatewayVM(backend, "image.img")
    g.folder, g.port = tmp_path, 5000
    nets = [a for a in g.build_command() if a.startswith(("user,", "stream,"))]
    assert len(nets) == 2 and nets[0].startswith("stream,id=cable,server=on,addr.type=unix")
    assert "restrict=on" in nets[1] and nets[1].count("hostfwd=") == 1 and "hostfwd=tcp:127.0.0.1:5000-" in nets[1]
    vm = {"name": "v", "disk_path": "d", "ram_mb": 1, "cpus": 1, "network_mode": "user"}
    state = {"vnc_path": "v", "qga_path": "a", "qmp_path": "m", "relay_port": 7, "cable": "/tmp/x,y"}
    cmd = backend.build_command(vm, state)
    assert [a for a in cmd if a.startswith(("user,", "stream,"))] == [
        "stream,id=n0,server=off,addr.type=unix,addr.path=/tmp/x,,y"
    ]
    files = gateway_vm.seed_files("secret-token", "gw")
    assert b"secret-token" in files["user-data"] and b"ssh_pwauth: false" in files["user-data"]


async def _run(tmp_path, monkeypatch, exit_name="tor", check=None):
    async def fine(self):
        self.address = OTHER

    monkeypatch.setattr(Internet, "check_exit", check or fine)
    sample = tmp_path / "sample.sh"
    sample.write_bytes(b"#!/bin/sh\necho hi\n")
    cfg = yemu_config.load()
    cfg["analysis"]["execution_wait"] = 0
    db, messages, vm = Database(str(tmp_path / "t.db")), [], MockVMManager()
    await db.connect()
    try:
        orch = Orchestrator(db, vm_manager=vm, ui_callback=lambda m, s="INFO": messages.append(m), config=cfg)
        aid = await orch.run_analysis(str(sample), guest_os="mock-ubuntu", internet=exit_name)
        return report_model.build_report(await db.get_analysis_details(aid), []), messages, vm
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_an_internet_run_uses_the_gateway_and_says_so_in_the_report(tmp_path, monkeypatch):
    report, messages, vm = await _run(tmp_path, monkeypatch)
    assert report["status"] == "completed" and vm.cable == "mock-cable" and not vm.gateway.up
    assert report["internet"]["exit"] == "tor"
    assert f"REAL, through Tor (seen as {OTHER})" in report_model.internet_text(report["internet"])
    assert any("REAL INTERNET" in m for m in messages) and not any("Fake internet is up" in m for m in messages)

    report, messages, vm = await _run(tmp_path, monkeypatch, exit_name=None)
    assert vm.cable is None and not hasattr(vm, "gateway") and report_model.internet_text(report["internet"]) == ""


@pytest.mark.asyncio
async def test_no_exit_no_run(tmp_path, monkeypatch):
    async def broken(self):
        raise ExitProblem("Tor does not work: connection refused")

    report, messages, vm = await _run(tmp_path, monkeypatch, check=broken)
    assert report["status"] == "failed" and "the sample was not started" in report["error"]
    assert not hasattr(vm, "cable")  # the VM never started


def test_the_cli_refuses_an_exit_that_is_not_set_up(tmp_path, capsys):
    from yemu.cli import main

    sample = tmp_path / "a.sh"
    sample.write_text("x", encoding="utf-8")
    assert main(["analyze", str(sample), "--backend", "mock", "--internet", "proxy"]) == 2
    assert "set [internet].proxy first" in capsys.readouterr().err


@pytest.mark.asyncio
async def test_the_gateway_switches_off_once_yemu_is_gone(monkeypatch):
    async with World(monkeypatch) as w:
        waiting = asyncio.create_task(w.gw.until_alone(0.3, 0.02))
        await asyncio.sleep(0.8)
        assert w.gw.HOSTS and not waiting.done()
        w.net.cut("a test")  # a cut isn't YEMU's end: the host comes straight back
        w.task.cancel()
        await asyncio.wait_for(waiting, 5)
        assert not w.gw.HOSTS


def test_folders_of_dead_gateways_are_deleted_once_old(tmp_path, monkeypatch):
    monkeypatch.setattr(gateway_vm.tempfile, "gettempdir", lambda: str(tmp_path))
    for name in ("yemu-gw-old", "yemu-gw-new", "other-old"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "disk.qcow2").write_text("x", encoding="utf-8")
        if name.endswith("old"):
            os.utime(tmp_path / name, (1, 1))
    assert gateway_vm.sweep() == 1
    assert sorted(p.name for p in tmp_path.iterdir()) == ["other-old", "yemu-gw-new"]


@pytest.mark.asyncio
async def test_the_guest_systems_own_traffic_is_refused_and_not_counted(monkeypatch):
    async with World(monkeypatch) as w:
        w.net.refuse_names = ["*.Update.microsoft.com"]

        async def ask(name, kind=1):
            return (await w.gw.ask_host({"op": "dns", "name": name, "type": kind}))[2]

        for _ in range(3):
            assert await ask("slscr.update.Microsoft.com") == {"found": False, "ips": []}
        assert (await ask("site.example"))["ips"] == [SITE]
        assert await ask("site.example", 28) == await ask("7.0.2.10.in-addr.arpa", 12) == {"found": True, "ips": []}
        await ask("site.example", 16)  # TXT, which tunnels use, stays in the report
        assert [(r["name"], r["result"].split(":")[0]) for r in w.net.records] == [
            ("slscr.update.Microsoft.com", "refused"), ("site.example", "resolved"), ("site.example", "not answered"),
        ] and len(w.net._lookups) == 1  # fmt: skip


@pytest.mark.asyncio
async def test_a_run_that_fails_mid_wait_is_cut_off_and_recorded_before_scoring(tmp_path, monkeypatch):
    seen = {}

    def started_then_failed(self, run):  # the internet is open by now, before the wait that would close it
        raise AnalysisAborted("the guest agent stopped answering")

    real_score = Orchestrator._score_and_save

    async def score(self, run, status):
        seen["gateway_up"] = bool(run.gateway)
        seen["closed"] = run.internet_closed
        return await real_score(self, run, status)

    monkeypatch.setattr(Orchestrator, "_launched", started_then_failed)
    monkeypatch.setattr(Orchestrator, "_score_and_save", score)
    report, messages, vm = await _run(tmp_path, monkeypatch)
    assert report["status"] == "failed"
    assert seen == {"gateway_up": False, "closed": True}
    assert sum(m.startswith("Real internet: ") for m in messages) == 1  # recorded once, not again in the cleanup


# --- trying to break the rules (each attack tried in the review of the real-internet feature has a test here) ---


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "ip, port",
    [
        # the gateway's own addresses and QEMU's idea of the host, on the ports they listen on
        ("10.0.2.2", 8080), ("10.0.2.3", 53), ("10.0.2.3", 5353), ("10.0.99.2", 65000), ("10.0.99.3", 443),
        # shared, link-local (cloud metadata), documentation, benchmarking and reserved ranges
        ("100.64.0.1", 443), ("169.254.169.254", 80), ("192.0.0.8", 443), ("192.0.2.1", 443), ("198.18.0.1", 443),
        ("198.51.100.1", 443), ("203.0.113.1", 443), ("240.0.0.1", 443), ("239.255.255.250", 80),
        # other spellings of 127.0.0.1 and 10.0.0.1, and things that only look like an address
        ("127.1", 443), ("2130706433", 443), ("0x7f000001", 443), ("017700000001", 443), ("010.0.0.1", 443),
        (" 93.184.215.14", 443), ("93.184.215.14\n", 443), ("93.184.215.14:80", 443), ("93.184.215.14%1", 443),
        # IPv6: the guests have none, and mapped addresses are a way to name a private one
        ("::ffff:93.184.215.14", 443), ("::ffff:10.0.0.1", 443), ("2606:4700:4700::1111", 443), ("fe80::1", 80),
    ],
)  # fmt: skip
async def test_every_spelling_of_a_private_or_odd_address_is_refused(ip, port, monkeypatch):
    net = Internet("proxy", "socks5://127.0.0.1:1", 0, "t")
    assert await net.refusal(ip, port) == "not a public address"
    # the same on a Python whose ipaddress calls every special range global (3.10 did for 192.0.0.0/24)
    monkeypatch.setattr(ipaddress.IPv4Address, "is_global", property(lambda self: True))
    assert await net.refusal(ip, port) == "not a public address"


@pytest.mark.asyncio
async def test_a_hostile_gateways_odd_requests_get_nothing(monkeypatch):
    async with World(monkeypatch) as w:
        for request in (
            {"op": "tcp", "ip": SITE, "port": True},  # JSON's true is an int to Python
            {"op": "tcp", "ip": SITE, "port": 443.0}, {"op": "tcp", "ip": SITE, "port": "443"},
            {"op": "tcp", "ip": [SITE], "port": 443}, {"op": "tcp", "ip": SITE}, {"op": "smtp", "ip": SITE},
        ):  # fmt: skip
            _, writer, answer = await w.gw.ask_host(request)
            writer.close()
            assert answer is None, request
        for junk in (b"not json\n", b"[1, 2]\n", b'"tcp"\n', b"{" * 100_000 + b"\n"):
            reader, writer = await asyncio.wait_for(w.gw.POOL.get(), 5)
            writer.write(junk)
            assert await asyncio.wait_for(reader.read(10), 5) == b"", junk  # the host hangs up
        assert w.dialled == [] and not w.net.closed
        assert await w.connect(SITE, 443)  # and it still serves the next one
    assert w.dialled == [(SITE, 443)]


@pytest.mark.asyncio
async def test_a_gateway_that_dies_mid_run_cuts_it_and_nothing_else_gets_the_token(monkeypatch):
    monkeypatch.setattr(internet, "CHECK_EVERY", 0.05)
    up = {"gateway": True}
    async with World(monkeypatch) as w:
        w.net.gateway_up = lambda: up["gateway"]
        reader, writer = await w.connect(SITE, 443)
        up["gateway"] = False
        for _ in range(100):
            if w.net.closed:
                break
            await asyncio.sleep(0.05)
        assert w.net.closed == "the internet gateway VM stopped"
        assert await asyncio.wait_for(reader.read(10), 5) == b""  # the open connection is closed too

    # a gateway that is gone when the run starts: its port may belong to anything now, so nothing connects to it
    got = []

    async def impostor(reader, writer):
        got.append(await reader.readline())
        writer.close()

    server = await asyncio.start_server(impostor, "127.0.0.1", 0)
    net = Internet("proxy", "socks5://127.0.0.1:1", server.sockets[0].getsockname()[1], "secret-token",
                   gateway_up=lambda: False)  # fmt: skip
    await asyncio.wait_for(net.run(), 5)
    server.close()
    assert net.closed == "the internet gateway VM stopped" and got == []


@pytest.mark.asyncio
async def test_a_proxy_that_leads_out_as_this_computer_is_refused(monkeypatch):
    async def resolve(proxy, name):
        return True, [SITE]

    async def seen_as(way):
        return OTHER

    own = {"addresses": [OTHER]}

    async def own_addresses(public_address):
        if own["addresses"] is None:
            raise OSError("can't list the adapters")
        return own["addresses"]

    monkeypatch.setattr(internet, "resolve", resolve)
    monkeypatch.setattr(internet, "public_address", seen_as)
    monkeypatch.setattr(internet.vpn, "own_addresses", own_addresses)
    notes = []
    net = Internet("proxy", "http://127.0.0.1:3128", 0, "t", lambda m, s="INFO": notes.append((s, m)))
    with pytest.raises(ExitProblem, match="does not hide this computer"):  # e.g. a proxy with no way out of its own
        await net.check_exit()
    own["addresses"] = ["198.51.100.7"]
    await net.check_exit()
    assert net.address == OTHER and not notes
    for nothing in ([], None):  # nothing to compare with: allowed, and the analyst is told
        own["addresses"] = nothing
        notes.clear()
        await net.check_exit()
        assert notes and notes[0][0] == "WARN"


@pytest.mark.asyncio
async def test_names_are_only_ever_looked_up_through_the_exit(monkeypatch):
    dialled = []

    async def dial(way, ip, port):
        dialled.append((way, ip, port))
        raise OSError("no answer")

    monkeypatch.setattr(internet, "dial", dial)
    with pytest.raises(OSError, match="no DNS answer"):
        await internet.resolve("socks5://127.0.0.1:9050", "c2.example")
    assert dialled == [("socks5://127.0.0.1:9050", ip, 443) for ip in internet.RESOLVERS]  # DNS over HTTPS, no port 53


@pytest.mark.asyncio
async def test_dns_answers_only_give_public_ipv4_addresses(monkeypatch):
    async def body(proxy, ip, host, path, accept="*/*", limit=0):
        data = [
            {"type": 28, "data": "2606:4700:4700::1111"}, {"type": 1, "data": "::ffff:10.0.0.1"},
            {"type": 1, "data": " 8.8.8.8"}, {"type": 1, "data": 134744072}, {"type": 1, "data": None},
            {"type": 1, "data": "169.254.169.254"}, "not a record", {"type": 1, "data": SITE},
        ]  # fmt: skip
        return json.dumps({"Status": 0, "Answer": data}).encode()

    monkeypatch.setattr(internet, "https_get", body)
    assert await internet.resolve("socks5://x:1", "odd.example") == (True, [SITE])
