import asyncio
import base64
import json

import pytest
import pytest_asyncio

from yemu.core import qga
from yemu.core.provisioning import ProvisioningError, provision_vm
from yemu.core.qemu_backend import QemuBackend
from yemu.core.qga import AgentError, GuestAgent
from yemu.core.vm_backend import PROVISION_NETWORK, VMSpec
from yemu.core.vm_catalog import CATALOG
from yemu.core.vm_manager import MockVMManager


class FakeAgent:
    """Speaks enough of the QEMU guest agent protocol for the client under test."""

    def __init__(self):
        self.files = {}
        self.handles = {}
        self.commands = []
        self.connections = []

    async def handle(self, reader, writer):
        self.connections.append(writer)
        while line := await reader.readline():
            req = json.loads(line)
            cmd, args = req["execute"], req.get("arguments", {})
            self.commands.append(cmd)
            if cmd == "guest-sync-delimited":
                writer.write(b"\xff" + json.dumps({"return": args["id"]}).encode() + b"\n")
            elif cmd == "guest-ping":
                writer.write(b'{"return": {}}\n')
            elif cmd == "guest-exec":
                self.last_exec = args
                writer.write(b'{"return": {"pid": 42}}\n')
            elif cmd == "guest-exec-status":
                out = base64.b64encode(b"hello from guest").decode()
                writer.write(json.dumps({"return": {"exited": True, "exitcode": 0, "out-data": out}}).encode() + b"\n")
            elif cmd == "guest-file-open":
                handle = len(self.handles) + 1
                self.handles[handle] = [args["path"], args["mode"], 0]
                self.files.setdefault(args["path"], b"") if "r" in args["mode"] else self.files.__setitem__(
                    args["path"], b""
                )
                writer.write(json.dumps({"return": handle}).encode() + b"\n")
            elif cmd == "guest-file-write":
                path = self.handles[args["handle"]][0]
                self.files[path] += base64.b64decode(args["buf-b64"])
                writer.write(b'{"return": {"count": 1}}\n')
            elif cmd == "guest-file-read":
                h = self.handles[args["handle"]]
                data = self.files[h[0]][h[2] : h[2] + args["count"]]
                h[2] += len(data)
                eof = h[2] >= len(self.files[h[0]])
                writer.write(
                    json.dumps(
                        {"return": {"count": len(data), "buf-b64": base64.b64encode(data).decode(), "eof": eof}}
                    ).encode()
                    + b"\n"
                )
            elif cmd == "guest-file-close":
                writer.write(b'{"return": {}}\n')
            else:
                writer.write(json.dumps({"error": {"class": "CommandNotFound", "desc": cmd}}).encode() + b"\n")
            await writer.drain()
        writer.close()


@pytest_asyncio.fixture
async def agent_server():
    agent = FakeAgent()
    server = await asyncio.start_server(agent.handle, "127.0.0.1", 0, limit=4 * 1024 * 1024)
    agent.port = server.sockets[0].getsockname()[1]
    yield agent
    qga.forget()
    server.close()
    await server.wait_closed()


@pytest.mark.asyncio
async def test_guest_agent_exec_and_file_round_trip(agent_server, tmp_path):
    src = tmp_path / "sample.bin"
    src.write_bytes(bytes(range(256)) * 500)  # >1 chunk
    async with GuestAgent("127.0.0.1", agent_server.port) as qga:
        await qga.ping()
        code, out, _ = await qga.exec("/bin/sh", ["-c", "echo hi"])
        assert (code, out) == (0, "hello from guest")
        await qga.write_file("/malware_sample", str(src))
    assert agent_server.files["/malware_sample"] == src.read_bytes()

    dst = tmp_path / "back.bin"
    async with GuestAgent("127.0.0.1", agent_server.port) as qga:
        await qga.read_file("/malware_sample", str(dst))
    assert dst.read_bytes() == src.read_bytes()


@pytest.mark.asyncio
async def test_guest_agent_sync_skips_a_stale_reply_larger_than_the_buffer():
    # the guest agent is one channel: a reply a previous client never read is still queued when the next connects
    async def handle(reader, writer):
        req = json.loads(await reader.readline())
        writer.write(b'{"return": {"out-data": "' + b"A" * (5 * 1024 * 1024) + b'"}}\n')
        writer.write(b"\xff" + json.dumps({"return": req["arguments"]["id"]}).encode() + b"\n")
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    try:
        async with GuestAgent("127.0.0.1", server.sockets[0].getsockname()[1]):
            pass  # connected and synced past the stale data
    finally:
        server.close()


@pytest.mark.asyncio
async def test_guest_agent_keeps_one_connection_and_replaces_a_broken_one(agent_server):
    # QEMU on Windows keeps a socket for every client that ever hung up, so operations share one connection
    for _ in range(3):
        async with GuestAgent("127.0.0.1", agent_server.port) as qga_conn:
            await qga_conn.ping()
    assert len(agent_server.connections) == 1
    agent_server.connections[0].close()  # e.g. QEMU restarted
    await asyncio.sleep(0.1)
    async with GuestAgent("127.0.0.1", agent_server.port) as qga_conn:
        await qga_conn.ping()
    assert len(agent_server.connections) == 2


@pytest.mark.asyncio
async def test_guest_agent_surfaces_errors(agent_server):
    async with GuestAgent("127.0.0.1", agent_server.port) as qga:
        with pytest.raises(AgentError):
            await qga.execute("guest-not-a-command")


def _backend_with(accel):
    b = QemuBackend(config={"qemu": {"bin_dir": "", "accel": accel, "extra_args": ["-snapshot"]}})
    b.qemu_system = "qemu-system-x86_64"
    return b


@pytest.mark.parametrize(
    "mode,expect_netdev",
    [
        ("restricted", "user,id=n0,restrict=on"),
        ("user", "user,id=n0"),
    ],
)
def test_build_command_network_modes(mode, expect_netdev):
    b = _backend_with("tcg")
    vm = {
        "name": "t",
        "ram_mb": 1024,
        "cpus": 1,
        "disk_path": "d.qcow2",
        "cloud_init_path": "seed.iso",
        "network_mode": mode,
    }
    cmd = b.build_command(vm, {"qmp_port": 1, "qga_port": 2, "vnc_display": 100})
    assert cmd[cmd.index("-netdev") + 1] == expect_netdev
    assert "file=seed.iso,media=cdrom,readonly=on" in cmd
    assert "virtserialport,chardev=qga0,name=org.qemu.guest_agent.0" in cmd
    assert cmd[-1] == "-snapshot"  # extra_args appended


def test_build_command_whpx_avoids_cpu_max():
    cmd = _backend_with("whpx").build_command(
        {"name": "t", "ram_mb": 512, "cpus": 1, "disk_path": "d.qcow2"},
        {"qmp_port": 1, "qga_port": 2, "vnc_display": 100},
    )
    assert cmd[cmd.index("-accel") + 1] == "whpx,kernel-irqchip=off"
    assert "-cpu" not in cmd


def test_the_console_window_is_sdl_on_windows():
    import os

    vm = {"name": "t", "ram_mb": 512, "cpus": 1, "disk_path": "d.qcow2"}
    state = {"qmp_port": 1, "qga_port": 2, "vnc_display": 100}
    cmd = _backend_with("tcg").build_command(vm, {**state, "display": True})
    assert cmd[cmd.index("-display") + 1] == ("sdl" if os.name == "nt" else "gtk")
    assert "-display" not in _backend_with("tcg").build_command(vm, state)  # headless: VNC only


@pytest.mark.asyncio
async def test_define_and_switch_network_updates_isolation():
    b = _backend_with("tcg")
    await b.define_vm(
        VMSpec(name="iso-test", disk_path="d.qcow2", network=PROVISION_NETWORK, cloud_init_path="seed.iso")
    )
    assert await b.find_internet_facing_networks("iso-test") == ["QEMU user-mode NAT"]
    await b.switch_network("iso-test", PROVISION_NETWORK, "malware-analysis")
    assert await b.find_internet_facing_networks("iso-test") == []
    assert b._load("iso-test")["cloud_init_path"] is None
    assert b.list_vms() == ["iso-test"]
    await b.delete_vm("iso-test")
    assert b.list_vms() == []


@pytest.mark.asyncio
@pytest.mark.parametrize("name", [".", "..", "../x", "a/b", "a\b", "", "bad name!", "-x", "x" * 65])
async def test_vm_names_never_leave_the_vm_folder(name):
    b = _backend_with("tcg")
    await b.define_vm(VMSpec(name="keep", disk_path="d.qcow2"))
    assert await b.delete_vm(name) is False  # "." or ".." used to remove every VM, or the whole VM folder
    assert b.list_vms() == ["keep"]
    with pytest.raises(ValueError, match="Invalid VM name"):
        b.vm_disk_path(name)
    assert b._load(name) is None and await b.vm_state(name) in ("stopped", "unknown")
    assert await b.delete_vm("missing") is False
    assert await b.delete_vm("keep") is True and b.list_vms() == []


class FakeProvisioner:
    CLOUD_IMAGES = {"ubuntu": "https://example.invalid/ubuntu.img"}
    guest_password = "pw123"
    download_dir = "."

    def download_file(self, url, filename=None, progress_callback=None):
        if progress_callback:
            progress_callback(5, 10)
        return "base.img"

    def create_cloud_init_iso(self, vm_name, user_data):
        return "seed.iso"

    def get_default_user_data(self, distro, desktop):
        return f"distro: {distro}"


class RecordingMock(MockVMManager):
    def __init__(self, failed_step=""):
        super().__init__()
        self.calls = []
        self.failed_step = failed_step

    async def run_command(self, vm_name, command, shell="/bin/sh", timeout=60):
        for marker in ("YEMU_TOOLS_OK", "YEMU_DESKTOP_OK"):
            if marker in command:
                return marker
        if ".err" in command:
            return self.failed_step
        if command.startswith("tail "):
            return "E: Unable to locate package yara"
        return "done"

    async def switch_network(self, vm_name, from_network, to_network):
        self.calls.append(("switch", from_network, to_network))
        return True

    async def define_vm(self, spec):
        self.calls.append(("define", spec.network, spec.cloud_init_path))
        return True

    async def create_snapshot(self, vm_name, snapshot_name="clean-baseline", description=""):
        self.calls.append(("snapshot", snapshot_name))
        return True


@pytest.mark.asyncio
async def test_provisioning_flow_isolates_before_snapshot():
    backend = RecordingMock()
    messages = []
    password = await provision_vm(
        backend, "vm1", provisioner=FakeProvisioner(), progress=lambda m, f: messages.append((m, f))
    )
    assert password == "pw123"
    assert backend.passwords == {"analyst": "pw123"}  # through the agent: the seed ISO holds no password
    assert backend.calls == [
        ("define", PROVISION_NETWORK, "seed.iso"),
        ("switch", PROVISION_NETWORK, "malware-analysis"),
        ("snapshot", "clean-baseline"),
    ]
    assert messages[-1] == ("vm1 is ready.", 1.0)


@pytest.mark.asyncio
async def test_provisioning_refuses_a_bad_name_before_anything_else():
    backend = RecordingMock()
    messages = []
    with pytest.raises(ProvisioningError, match="VM name"):
        await provision_vm(
            backend, "bad name!", provisioner=FakeProvisioner(), progress=lambda m, _: messages.append(m)
        )
    assert backend.calls == [] and messages == []


@pytest.mark.asyncio
async def test_provisioning_reports_the_failed_guest_step():
    backend = RecordingMock(failed_step="FAILED: apt-get install -y yara")
    with pytest.raises(ProvisioningError, match="apt-get install -y yara(.|\n)*Unable to locate package"):
        await provision_vm(backend, "vm1", provisioner=FakeProvisioner())
    assert ("snapshot", "clean-baseline") not in backend.calls  # never snapshot a half-built guest


@pytest.mark.asyncio
async def test_provisioning_stops_when_the_agent_refuses_commands(monkeypatch):
    class Refusing(RecordingMock):
        async def run_command(self, vm_name, command, shell="/bin/sh", timeout=60):
            return ""  # what run_command returns when guest-exec is blocked

    async def no_sleep(_):
        pass

    monkeypatch.setattr("yemu.core.provisioning.asyncio.sleep", no_sleep)
    with pytest.raises(ProvisioningError, match="refuses to run commands"):
        await provision_vm(Refusing(), "vm1", provisioner=FakeProvisioner())


@pytest.mark.parametrize("key", list(CATALOG))
def test_catalog_user_data_installs_the_agent_first_and_logs_in_the_analyst(key):
    import yaml

    from yemu.core.vm_provisioner import VMProvisioner

    data = yaml.safe_load(VMProvisioner().get_default_user_data(key, desktop=True))
    assert data["users"][1]["name"] == "analyst" and "sudo" not in data["users"][1]  # samples run as it
    assert "chpasswd" not in data and "password" not in str(data)
    script = data["write_files"][0]["content"]
    assert script.index("setenforce 0") < script.index("qemu-guest-agent") < script.index("strace")
    assert script.index("strace") < script.index("lightdm")
    assert "autologin-user=analyst" in script and script.rstrip().endswith("touch /var/lib/yemu-provisioned")
    assert (
        "lightdm"
        not in yaml.safe_load(VMProvisioner().get_default_user_data(key, desktop=False))["write_files"][0]["content"]
    )


def test_build_command_uses_unix_sockets_when_given():
    cmd = _backend_with("tcg").build_command(
        {"name": "t", "ram_mb": 512, "cpus": 1, "disk_path": "d.qcow2"},
        {"qmp_path": "/s/qmp", "qga_path": "/s/qga", "vnc_display": 100},
    )
    assert "socket,id=qga0,path=/s/qga,server=on,wait=off" in cmd
    assert cmd[cmd.index("-qmp") + 1] == "unix:/s/qmp,server=on,wait=off"
    assert not any("tcp:" in a or "port=" in a for a in cmd)


@pytest.mark.asyncio
async def test_run_command_raises_on_guest_timeout(monkeypatch):
    from yemu.core.vm_backend import GuestCommandError

    class Hung:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            pass

        async def exec(self, *args, **kwargs):
            return None, "", ""  # what GuestAgent.exec returns when the command outlives its timeout

    b = _backend_with("tcg")
    monkeypatch.setattr(b, "_agent", lambda *a, **k: Hung())
    with pytest.raises(GuestCommandError):
        await b.run_command("t", "sleep 999", timeout=1)


def test_build_command_captures_on_the_host():
    cmd = _backend_with("tcg").build_command(
        {"name": "t", "ram_mb": 512, "cpus": 1, "disk_path": "d.qcow2"},
        {"qmp_port": 1, "qga_port": 2, "vnc_display": 100, "capture": "C:/a,b/1.pcap"},
    )
    assert "filter-dump,id=cap0,netdev=n0,file=C:/a,,b/1.pcap" in cmd  # commas escaped for QEMU


@pytest.mark.asyncio
async def test_read_file_stops_at_max_bytes(agent_server, tmp_path):
    agent_server.files["/big"] = b"x" * 200_000
    out = tmp_path / "big"
    async with GuestAgent("127.0.0.1", agent_server.port) as qga:
        with pytest.raises(AgentError):
            await qga.read_file("/big", str(out), max_bytes=100_000)


@pytest.mark.asyncio
async def test_a_slow_qmp_does_not_forget_a_live_qemu(monkeypatch):
    import json

    from yemu.core import qemu_backend

    monkeypatch.setattr(qemu_backend, "_qemu_alive", lambda pid: pid == 1234)

    b = _backend_with("tcg")
    await b.define_vm(VMSpec(name="slow", disk_path="d.qcow2"))

    async def silent(reader, writer):  # accepts, never answers: a busy QEMU
        await reader.read()
        writer.close()  # Python 3.12's server.wait_closed() waits for every connection's own close

    server = await asyncio.start_server(silent, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    run = b._vm_dir("slow") / "run.json"

    def state(pid, qmp_port):
        run.write_text(json.dumps({"qmp_port": qmp_port, "qga_port": 1, "pid": pid}), encoding="utf-8")

    async with server:
        state(1234, port)  # alive, just slow: still running, run.json kept so Stop can kill it
        assert await b.is_running("slow") and run.exists()
        state(99, port)  # QEMU is gone (or its pid now belongs to another program)
        assert not await b.is_running("slow") and not run.exists()


@pytest.mark.asyncio
async def test_console_tools_open_no_window(monkeypatch):
    """From the desktop app, each qemu-img/taskkill without CREATE_NO_WINDOW flashed a console window on Windows."""
    import subprocess

    from yemu.core import qemu_backend
    from yemu.core.qemu_tools import NO_WINDOW

    calls = []

    def run(cmd, **kwargs):
        calls.append(kwargs)
        return subprocess.CompletedProcess(cmd, 0, stdout='{"snapshots": []}', stderr="")

    async def exec_(*args, **kwargs):
        calls.append(kwargs)
        raise OSError("not started")

    monkeypatch.setattr(qemu_backend.subprocess, "run", run)
    monkeypatch.setattr(qemu_backend.asyncio, "create_subprocess_exec", exec_)
    b = _backend_with("tcg")
    b.qemu_img = "qemu-img"
    await b.define_vm(VMSpec(name="w", disk_path="d.qcow2"))
    b.list_snapshots("w")
    monkeypatch.setattr(qemu_backend.os, "name", "nt")
    b._kill(1234)
    with pytest.raises(OSError):
        await b._run_tool("qemu-img", "info", "d.qcow2")
    assert len(calls) == 3 and all(c.items() >= NO_WINDOW.items() for c in calls)


@pytest.mark.asyncio
async def test_first_boot_discs_are_removed_once_detached_and_with_the_vm():
    from yemu import paths

    b = _backend_with("tcg")
    store = paths.vm_storage_dir()
    seed, answers, other = (store / n for n in ("a-cloud-init.iso", "b-windows-auto.iso", "a-windows.iso"))
    for f in (seed, answers, other):
        f.write_bytes(b"x")
    await b.define_vm(VMSpec(name="a", disk_path="d.qcow2", network=PROVISION_NETWORK, cloud_init_path=str(seed)))
    await b.switch_network("a", PROVISION_NETWORK, "malware-analysis")
    assert not seed.exists() and other.exists()  # a Windows ISO someone downloaded stays
    await b.define_vm(VMSpec(name="b", disk_path="d.qcow2", windows_auto_path=str(answers)))
    await b.delete_vm("b")  # e.g. provisioning failed before the switch: the answer file holds the password
    assert not answers.exists()


@pytest.mark.asyncio
async def test_a_silent_agent_is_tried_again(monkeypatch):
    monkeypatch.setattr(qga, "RETRY_PAUSE", 0)
    agent, quiet = FakeAgent(), []

    async def handle(reader, writer):
        if len(quiet) < 2:  # accepts, then says nothing: a stalled guest
            quiet.append(writer)
            await reader.read()
            return writer.close()
        await agent.handle(reader, writer)

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    with pytest.raises(asyncio.TimeoutError):
        async with GuestAgent("127.0.0.1", port, timeout=0.2):
            pass
    async with GuestAgent("127.0.0.1", port, timeout=0.2, tries=3) as conn:
        await conn.ping()
    assert len(quiet) == 2
    qga.forget()
    server.close()
