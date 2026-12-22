import asyncio
import importlib.util

import pytest

from yemu.core import relay as relay_module
from yemu.core.orchestrator import Orchestrator
from yemu.core.relay import Relay, proxy_problem, relayable
from yemu.core.stages.common import FAKENET_SCRIPT


def _fakenet():
    spec = importlib.util.spec_from_file_location("fakenet_relay", FAKENET_SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_proxy_settings_and_public_only():
    assert proxy_problem("") is None and proxy_problem("direct") is None
    assert proxy_problem("socks5://127.0.0.1:9050") is None and proxy_problem("http://u:p@proxy:3128") is None
    assert proxy_problem("ftp://x:1") and proxy_problem("socks5://host")
    assert relayable("45.33.32.156")
    assert not any(
        relayable(ip) for ip in ("127.0.0.1", "10.0.2.2", "192.168.1.1", "169.254.1.1", "224.0.0.1", "nonsense")
    )
    with pytest.raises(ValueError):
        Relay(1, "direct").allow("127.0.0.1", 80)  # never the host's own or private addresses


async def _socks5_proxy(reader, writer):
    """A minimal no-auth SOCKS5 proxy, enough to check the relay's handshake."""
    head = await reader.readexactly(2)  # version, number of auth methods
    await reader.readexactly(head[1])
    writer.write(b"\x05\x00")
    req = await reader.readexactly(10)  # IPv4 CONNECT
    ip, port = ".".join(map(str, req[4:8])), int.from_bytes(req[8:10], "big")
    up_r, up_w = await asyncio.open_connection(ip, port)
    writer.write(b"\x05\x00\x00\x01" + bytes(4) + b"\x00\x00")
    await writer.drain()

    async def pipe(a, b):
        while data := await a.read(4096):
            b.write(data)
            await b.drain()
        b.close()

    await asyncio.gather(pipe(reader, up_w), pipe(up_r, writer))


@pytest.mark.asyncio
@pytest.mark.parametrize("through_socks", [False, True])
async def test_an_approved_connection_reaches_the_real_server_and_others_are_refused(
    tmp_path, through_socks, monkeypatch
):
    fn = _fakenet()
    fn.LOG = str(tmp_path / "fakenet.log")

    async def echo(reader, writer):
        writer.write(b"C2:" + await reader.read(100))
        await writer.drain()
        writer.close()

    real = await asyncio.start_server(echo, "127.0.0.1", 0)  # stands in for the real C2 server
    real_port = real.sockets[0].getsockname()[1]
    socks = await asyncio.start_server(_socks5_proxy, "127.0.0.1", 0)
    proxy = f"socks5://127.0.0.1:{socks.sockets[0].getsockname()[1]}" if through_socks else "direct"
    # the guest side: where the host relay's connections arrive, and the address the sample connects to
    from_host = await asyncio.start_server(fn.from_host, "127.0.0.1", 0)
    sample_side = await asyncio.start_server(fn.handle, "127.0.0.1", 0)
    sample_port = sample_side.sockets[0].getsockname()[1]
    fn.RELAYED.add(("127.0.0.1", sample_port))

    relay = Relay(from_host.sockets[0].getsockname()[1], proxy)
    task = asyncio.create_task(relay.run())
    # the relay dials the address the sample asked for; loopback stands in for a public one here
    relay.allowed.add(("127.0.0.1", sample_port))
    original = relay_module.dial

    async def dial(through, ip, port):  # the sample's destination is the fake listener; the real server is elsewhere
        return await original(through, "127.0.0.1", real_port)

    monkeypatch.setattr(relay_module, "dial", dial)
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", sample_port)
        writer.write(b"beacon")
        await writer.drain()
        assert await asyncio.wait_for(reader.read(100), 10) == b"C2:beacon"
        writer.close()

        relay.allowed.clear()  # not approved: the host refuses, the sample gets a closed connection
        reader, writer = await asyncio.open_connection("127.0.0.1", sample_port)
        writer.write(b"x")
        await writer.drain()
        assert await asyncio.wait_for(reader.read(100), 10) == b""
        await asyncio.sleep(0.2)
        assert [r["result"] for r in relay.records][-1] == "refused"
        assert relay.records[0]["result"] == "relayed" and relay.records[0]["bytes_in"] == len(b"C2:beacon")
    finally:
        task.cancel()
        for server in (real, socks, from_host, sample_side):
            server.close()


class _Run:
    relay, asked_hint = None, False


@pytest.mark.asyncio
async def test_hard_coded_address_policy(monkeypatch):
    notes = []
    orch = Orchestrator(db=None, vm_manager=object(), ui_callback=lambda m, s="INFO": notes.append(m), config=None)
    orch.config = {"fakenet": {"unknown_ips": "answer"}}
    assert await orch._decide(_Run(), "45.33.32.156", 4444, "x.exe") == "fake"
    orch.config["fakenet"]["unknown_ips"] = "fail"
    assert await orch._decide(_Run(), "45.33.32.156", 4444, "x.exe") == "fail"
    orch.config["fakenet"]["unknown_ips"] = "ask"
    run = _Run()
    assert await orch._decide(run, "45.33.32.156", 4444, "x.exe") == "fail" and "unknown_ips" in notes[-1]

    asked = []

    async def ask(question):
        asked.append(question)
        return "real"

    orch.ask = ask
    run.relay = Relay(1, "direct")
    assert await orch._decide(run, "45.33.32.156", 4444, "x.exe") == "real"
    assert asked[0]["choices"] == ["fake", "real", "fail"] and "45.33.32.156:4444" in asked[0]["text"]
    await orch._decide(run, "10.1.2.3", 80, "x.exe")  # a private address is never offered the real internet
    assert asked[1]["choices"] == ["fake", "fail"]
