import asyncio
import socket
import sys

import pytest

from yemu import config as yemu_config
from yemu import paths
from yemu.core import internet, vpn
from yemu.core.internet import ExitProblem, Internet, way_out

TUNNEL = vpn.Adapter("My VPN", 7, "10.8.0.2", up=True, hardware=False, tunnel=True)
TAP = vpn.Adapter("Ethernet 2", 8, "10.9.0.2", up=True, hardware=False, tunnel=False, description="Bear Adapter V9")
CARD = vpn.Adapter("Ethernet", 3, "192.168.1.5", up=True, hardware=True, tunnel=False, gateway=True)
SWITCH = vpn.Adapter("vEthernet", 9, "172.20.0.1", True, False, False, description="Hyper-V Virtual Ethernet Adapter")


@pytest.fixture
def adapters(monkeypatch):
    found = [TUNNEL, TAP, CARD, SWITCH]
    monkeypatch.setattr(vpn, "adapters", lambda: found)
    return found


def test_only_a_vpns_adapter_is_taken(adapters, monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    assert vpn.candidates() == [TUNNEL, TAP]
    assert way_out({"vpn": "My VPN"}, "vpn") is TUNNEL
    for name, why in (("Ethernet", "not a VPN"), ("vEthernet", "not a VPN"), ("gone", "no network adapter")):
        with pytest.raises(ExitProblem, match=why):
            way_out({"vpn": name}, "vpn")
    with pytest.raises(ExitProblem, match="My VPN, Ethernet 2"):  # says what could be set
        way_out({"vpn": ""}, "vpn")
    adapters[0] = vpn.Adapter("My VPN", 7, "10.8.0.2", up=False, hardware=False, tunnel=True)
    with pytest.raises(ExitProblem, match="not connected"):
        way_out({"vpn": "My VPN"}, "vpn")
    monkeypatch.setattr(sys, "platform", "linux")  # there a bridge or a container's cable looks like TAP
    assert not vpn.could_be_vpn(TAP)


@pytest.mark.asyncio
async def test_a_vpn_must_hide_this_computers_address(adapters):
    seen = {"My VPN": "198.51.100.1", "Ethernet 2": "198.51.100.2", "Ethernet": "203.0.113.5"}

    async def ask(adapter):
        if not seen.get(adapter.name):
            raise OSError("no answer")
        return seen[adapter.name]

    assert await vpn.check(TUNNEL, ask) == "198.51.100.1" and await vpn.check(TAP, ask) == "198.51.100.2"
    seen["My VPN"] = seen["Ethernet"]
    with pytest.raises(OSError, match="own address"):
        await vpn.check(TUNNEL, ask)
    seen.update({"My VPN": "198.51.100.1", "Ethernet": ""})  # the VPN blocks the normal way: nothing to compare with
    assert await vpn.check(TUNNEL, ask) == "198.51.100.1"
    with pytest.raises(OSError, match="can't tell"):
        await vpn.check(TAP, ask)
    seen["My VPN"] = ""
    with pytest.raises(OSError, match="no internet traffic"):
        await vpn.check(TUNNEL, ask)


@pytest.mark.asyncio
async def test_the_run_is_cut_when_the_vpn_changes(adapters, monkeypatch):
    monkeypatch.setattr(internet, "CHECK_EVERY", 0.01)
    net = Internet("vpn", TUNNEL, 0, "t")
    assert net.shown == "VPN (My VPN)" and "10.8.0.2" not in str(net.summary())
    watch = asyncio.create_task(net._watch_exit())
    await asyncio.sleep(0.05)
    assert not net.closed
    adapters[0] = vpn.Adapter("My VPN", 7, "10.8.0.77", up=True, hardware=False, tunnel=True)
    await asyncio.wait_for(watch, 5)
    assert "reconnected" in net.closed


@pytest.mark.asyncio
async def test_connections_are_tied_before_they_start(monkeypatch):
    order = []
    monkeypatch.setattr(vpn, "_tie", lambda sock, adapter: order.append((adapter.name, sock.getsockopt(6, 1) >= 0)))
    server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
    reader, writer = await internet.dial(TUNNEL, *server.sockets[0].getsockname()[:2])
    assert order[0][0] == "My VPN" and await reader.read() == b""
    writer.close()
    server.close()

    def broken(sock, adapter):
        raise PermissionError("not allowed")

    monkeypatch.setattr(vpn, "_tie", broken)
    with pytest.raises(PermissionError):  # never an untied connection instead
        await internet.dial(TUNNEL, "127.0.0.1", 1)


def test_this_computers_adapters_are_listed():
    found = vpn.adapters()
    assert found and len({a.index for a in found}) == len(found) and all(a.name for a in found)
    assert any(a.address == "127.0.0.1" for a in found)
    assert "127.0.0.1" not in [a.address for a in vpn.candidates()]


@pytest.mark.skipif(sys.platform != "win32", reason="Windows sockets")
def test_a_tie_to_a_missing_adapter_fails():
    with socket.socket() as s, pytest.raises(OSError):
        vpn._tie(s, vpn.Adapter("gone", 99999, "127.0.0.1", True, False, True))


def test_the_vpn_setting_is_a_name():
    paths.config_file().write_text("[internet]\nvpn = 5\n", encoding="utf-8")
    with pytest.raises(yemu_config.ConfigError, match="vpn"):
        yemu_config.load()
