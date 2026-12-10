import asyncio
import os
import sys

import pytest

from yemu import config as yemu_config
from yemu import paths
from yemu.core import relay as relay_mod
from yemu.core.relay import Relay, redact_proxy


def test_redact_proxy():
    assert redact_proxy("socks5://alice:s3cret@127.0.0.1:1080") == "socks5://***@127.0.0.1:1080"
    assert redact_proxy("http://bob@[::1]:8080") == "http://***@[::1]:8080"
    assert redact_proxy("socks5://127.0.0.1:9050") == "socks5://127.0.0.1:9050"
    assert redact_proxy("direct") == "direct" and redact_proxy("") == ""


def test_config_output_hides_secrets():
    cfg = yemu_config.load()
    cfg["intel"]["auth_key"] = "KEY123"
    cfg["fakenet"]["relay_proxy"] = "socks5://u:pw@10.0.0.1:1080"
    out = yemu_config.redacted(cfg)
    assert out["intel"]["auth_key"] == "***" and "pw" not in out["fakenet"]["relay_proxy"]
    assert cfg["intel"]["auth_key"] == "KEY123"  # the real config is untouched


async def _guest_server(handler):
    srv = await asyncio.start_server(handler, "127.0.0.1", 0)
    return srv, srv.sockets[0].getsockname()[1]


@pytest.mark.asyncio
async def test_relay_survives_an_overlong_line_and_never_logs_the_password(monkeypatch):
    sent = {"n": 0}

    async def guest(reader, writer):
        sent["n"] += 1
        writer.write(b"A" * 70000 if sent["n"] == 1 else b"1.2.3.4:80\n")
        await writer.drain()
        await asyncio.sleep(0.2)
        writer.close()

    monkeypatch.setattr(relay_mod, "POOL_SIZE", 1)
    srv, port = await _guest_server(guest)
    messages = []
    relay = Relay(port, "socks5://alice:s3cret@127.0.0.1:1", lambda m, s="INFO": messages.append(m))
    task = asyncio.create_task(relay.run())
    for _ in range(50):
        await asyncio.sleep(0.1)
        if relay.records:
            break
    assert not task.done()  # the long line didn't kill it
    assert relay.records and relay.records[0]["result"] == "refused"
    assert all("s3cret" not in str(r) for r in relay.records) and all("s3cret" not in m for m in messages)
    task.cancel()
    srv.close()


@pytest.mark.asyncio
async def test_relay_records_are_capped(monkeypatch):
    monkeypatch.setattr(relay_mod, "MAX_RECORDS", 3)
    relay = Relay(1, "direct")

    class W:
        def close(self):
            pass

    for _ in range(5):
        await relay._serve(None, W(), b"1.2.3.4:80\n")
    assert len(relay.records) == 3 and relay.dropped == 2


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX ownership check")
def test_shared_vm_folder_must_be_ours(tmp_path, monkeypatch):
    (tmp_path / "vms").mkdir(mode=0o777)
    os.chmod(tmp_path / "vms", 0o777)
    d = paths._private_shared(tmp_path / "vms")
    assert (os.stat(d).st_mode & 0o777) == 0o711
    monkeypatch.setattr(os, "getuid", lambda: os.stat(d).st_uid + 1)
    with pytest.raises(RuntimeError, match="not a folder owned by you"):
        paths._private_shared(d)


@pytest.mark.asyncio
async def test_manual_sessions_never_run_on_a_clone(monkeypatch, tmp_path):
    from yemu.core import orchestrator as orch_mod
    from yemu.core.vm_manager import MockVMManager
    from yemu.storage.db import Database

    held = orch_mod.lock_vm("mock-ubuntu")  # the VM is busy
    sample = tmp_path / "s.bin"
    sample.write_bytes(b"x")
    db = Database(str(tmp_path / "t.db"))
    await db.connect()
    cfg = yemu_config.load()
    cfg["analysis"]["parallel"] = 4
    backend = MockVMManager()
    cloned = []
    orig = backend.prepare_clone

    async def spy(*a, **k):
        cloned.append(a)
        return await orig(*a, **k)

    monkeypatch.setattr(backend, "prepare_clone", spy)
    messages = []
    o = orch_mod.Orchestrator(db, vm_manager=backend, ui_callback=lambda m, s="INFO": messages.append(m), config=cfg)
    try:
        assert await o.run_analysis(str(sample), guest_os="mock-ubuntu", run_gui=True) is None
        assert not cloned and "busy" in messages[-1]
    finally:
        held.close()
        await db.close()
