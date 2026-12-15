"""Draw a real VM's screen with the app's own VNC client: `python tests/e2e/screen.py <backend> <vm>`."""

import asyncio
import sys

from yemu import config as yemu_config
from yemu.core import rfb, vnc_tls
from yemu.core.vm_backend import create_backend


def draw(endpoint):
    c = rfb.Client(rfb.connect(endpoint))
    c.handshake(vnc_tls.client_context(endpoint["tls"]) if endpoint.get("tls") else None)
    c.pointer(c.width // 2, c.height // 2, 0)
    c.key(0xFF0D, True)  # Return at the login prompt: the console draws something
    c.key(0xFF0D, False)
    lit = 0
    for _ in range(20):
        lit += sum(len(change[5]) - change[5].count(0) for change in c.read_update() if change[0] == "raw")
        if lit:
            break
        c.request()
    print(f"{c.width}x{c.height} {c.name!r}, {lit} lit bytes")
    c.sock.close()
    return lit


async def main(backend, name):
    vm = create_backend(backend, ui_callback=lambda m, s="INFO": print(f"[{s}] {m}"), config=yemu_config.load())
    if not await vm.start_vm(name):
        return "the VM didn't start"
    try:
        if not await vm.wait_for_guest_agent(name, timeout=300):
            return "no guest agent"
        endpoint = await vm.vnc_endpoint(name)
        print("endpoint:", sorted(endpoint or {}))
        if not endpoint:
            return "the backend offers no screen"
        return None if await asyncio.to_thread(draw, endpoint) else "the screen stayed black"
    finally:
        await vm.stop_vm(name)


failed = asyncio.run(main(*sys.argv[1:3]))
print(f"FAIL  {failed}" if failed else "PASS  the screen was drawn")
sys.exit(1 if failed else 0)
