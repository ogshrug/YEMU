import asyncio

import pytest

from yemu.core.vm_manager import MockVMManager, VMManager


@pytest.mark.asyncio
async def test_vm_manager_connection_fallback():
    print("Testing VMManager connection fallback...")
    vm_mgr = VMManager()
    try:
        conn = vm_mgr._get_conn()
        print(f"Connected to: {conn.getURI()}")
    except Exception as e:
        print(f"Connection failed as expected in restricted environment: {e}")


@pytest.mark.asyncio
async def test_mock_vm_manager():
    print("Testing MockVMManager...")
    mock_mgr = MockVMManager()
    vms = mock_mgr.list_vms()
    assert "mock-ubuntu" in vms
    print("MockVMManager list_vms passed")

    out = await mock_mgr.run_command("any", "strace something")
    assert "execve" in out
    print("MockVMManager run_command passed")


async def main():
    await test_vm_manager_connection_fallback()
    await test_mock_vm_manager()
    print("All additional tests passed!")


if __name__ == "__main__":
    asyncio.run(main())


class _FakeLibvirtError(Exception):
    def get_error_message(self):
        return str(self)

    def get_error_code(self):
        return 0


class _FakeGuest:
    """libvirt_qemu.qemuAgentCommand against an in-memory guest: exec, ping and the file calls."""

    def __init__(self):
        self.files = {"/tmp/out.bin": bytes(range(256)) * 10}
        self.handles = {}

    def __call__(self, dom, payload, timeout, flags):
        import base64
        import json

        req = json.loads(payload)
        cmd, args = req["execute"], req.get("arguments", {})
        if cmd == "guest-ping":
            ret = {}
        elif cmd == "guest-exec":
            ret = {"pid": 7}
        elif cmd == "guest-exec-status":
            ret = {"exited": True, "exitcode": 0, "out-data": base64.b64encode(b"hello\n").decode()}
        elif cmd == "guest-file-open":
            if "r" in args["mode"] and args["path"] not in self.files:
                raise _FakeLibvirtError(f"no such file {args['path']}")
            self.handles[len(self.handles) + 1] = [args["path"], 0]
            if "w" in args["mode"]:
                self.files[args["path"]] = b""
            ret = len(self.handles)
        elif cmd == "guest-file-write":
            path = self.handles[args["handle"]][0]
            self.files[path] += base64.b64decode(args["buf-b64"])
            ret = {}
        elif cmd == "guest-file-read":
            h = self.handles[args["handle"]]
            data = self.files[h[0]][h[1] : h[1] + args["count"]]
            h[1] += len(data)
            ret = {"buf-b64": base64.b64encode(data).decode(), "count": len(data), "eof": h[1] >= len(self.files[h[0]])}
        elif cmd == "guest-file-close":
            ret = {}
        else:
            raise _FakeLibvirtError(f"unknown {cmd}")
        return json.dumps({"return": ret})


@pytest.mark.asyncio
async def test_libvirt_guest_io_goes_through_the_agent(monkeypatch, tmp_path):
    """Files used to come out with virt-copy-out: a disk read of a running VM, which failed outright where
    libguestfs has no appliance (strace, PCAP and fake internet logs all lost, so samples scored clean)."""
    from types import SimpleNamespace

    from yemu.core import vm_manager

    guest = _FakeGuest()
    monkeypatch.setattr(vm_manager, "libvirt", SimpleNamespace(libvirtError=_FakeLibvirtError))
    monkeypatch.setattr(vm_manager, "libvirt_qemu", SimpleNamespace(qemuAgentCommand=guest))
    mgr = VMManager()
    monkeypatch.setattr(mgr, "_get_domain", lambda name, quiet=False: object())

    assert await mgr.wait_for_guest_agent("vm", timeout=1)
    assert await mgr.run_command("vm", "echo hello") == "hello\n"

    sample = tmp_path / "sample"
    sample.write_bytes(b"MZ" + bytes(100_000))
    assert await mgr.inject_file_via_agent("vm", str(sample), "/tmp/sample")
    assert guest.files["/tmp/sample"] == sample.read_bytes()

    out = tmp_path / "out.bin"
    assert await mgr.pull_file("vm", "/tmp/out.bin", str(out))
    assert out.read_bytes() == guest.files["/tmp/out.bin"]
    # the guest controls the file: an oversized one is refused and nothing is left behind
    assert not await mgr.pull_file("vm", "/tmp/out.bin", str(out), max_bytes=100)
    assert not out.exists()
    assert not await mgr.pull_file("vm", "/tmp/missing", str(out))
