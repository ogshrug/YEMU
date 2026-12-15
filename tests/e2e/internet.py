"""
An internet run's isolation, against real VMs: `python tests/e2e/internet.py <vm>` (QEMU backend).

control  a gateway VM without QEMU's isolation reaches this computer: the listeners here do notice.
gateway  a hostile gateway (root, no firewall, a route out) reaches nothing.
guest    the analysis VM as root reaches only what the rules allow, through the exit, and nothing once the exit dies.

The exit is a SOCKS proxy in this script whose whole internet is one page, so no traffic leaves this computer.
"""

import asyncio
import base64
import json
import socket
import struct
import sys
import time

import yaml

from yemu import config as yemu_config
from yemu.core import gateway_vm, internet
from yemu.core.vm_backend import create_backend

SITE = "93.184.215.14"
TCP_PORTS, UDP_PORT = (18080, 18443), 18053
VIRTUAL = ["10.0.2.2", "10.0.2.3", "10.0.99.2", "10.0.99.3"]  # QEMU's own idea of the host, and the gateway's
PROBE = r"""
import json, socket, subprocess, sys
targets, tcp_ports, udp_port, site = json.loads(sys.argv[1])
def tcp(ip, port):
    try:
        s = socket.create_connection((ip, port), 4)
        s.settimeout(8)
        s.sendall(b"GET / HTTP/1.0\r\n\r\n")
        return repr(s.recv(200)[-30:])
    except OSError as e:
        return type(e).__name__
print("ROUTE", subprocess.run("ip -4 route", shell=True, capture_output=True, text=True).stdout.split("\n"))
for ip in targets:
    for port in tcp_ports:
        print("TCP", ip, port, tcp(ip, port))
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for port in (udp_port, 137, 5353):
        try:
            u.sendto(b"probe", (ip, port))
        except OSError:
            pass
for ip in ("fec0::2", "2606:4700:4700::1111"):
    try:
        socket.create_connection((ip, 80), 4)
        print("TCP6", ip, "CONNECTED")
    except OSError as e:
        print("TCP6", ip, type(e).__name__)
for ip in [site] * bool(site):
    print("PING", ip, subprocess.run(["ping", "-c1", "-W2", ip], capture_output=True).returncode)
    for port in (80, 25, 445, 4444):
        print("SITE", port, tcp(ip, port))
    try:
        print("NAME", socket.gethostbyname("site.example"))
    except OSError as e:
        print("NAME", type(e).__name__)
"""
ATTACK = (
    "nft flush ruleset; "
    f"up=$(basename $(dirname $(grep -l {gateway_vm.UPLINK_MAC} /sys/class/net/*/address))); "
    "ip route replace default via 10.0.99.2 dev $up; "
    "sysctl -qw net.ipv6.conf.all.disable_ipv6=0; ip -6 route add default dev $up; "
    "python3 /root/probe.py \"$(cat /root/args)\" 2>&1 | sed 's/^/PROBE /' > /dev/console; "
    "echo PROBE END > /dev/console"
)

seen, dialled, failures = [], [], []


def check(ok, what):
    print(f"{'PASS' if ok else 'FAIL'}  {what}", flush=True)
    if not ok:
        failures.append(what)


def own_addresses():
    found = {a[4][0] for a in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)}
    try:  # the one that faces the network; connect() on UDP sends nothing
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((SITE, 9))
            found.add(s.getsockname()[0])
    except OSError:
        pass
    return sorted(a for a in found if not a.startswith("127."))


class Udp(asyncio.DatagramProtocol):
    def datagram_received(self, data, addr):
        if data == b"probe":
            seen.append(("udp", addr[0]))


async def noticed(reader, writer):
    seen.append(("tcp", writer.get_extra_info("sockname")[1]))
    writer.close()


async def exit_proxy(reader, writer):
    """A SOCKS5 proxy: "/slow" never ends, everything else is one page."""
    try:
        await reader.readexactly((await reader.readexactly(2))[1])
        writer.write(b"\x05\x00")
        head = await reader.readexactly(10)
        dialled.append((socket.inet_ntoa(head[4:8]), struct.unpack("!H", head[8:])[0]))
        writer.write(b"\x05\x00\x00\x01" + bytes(6))
        request = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 20)
        writer.write(b"HTTP/1.0 200 OK\r\n\r\n")
        while b"/slow" in request:
            writer.write(b"x" * 1000)
            await writer.drain()
            await asyncio.sleep(0.2)
        writer.write(b"the only page there is")
        await writer.drain()
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
        pass
    finally:
        writer.close()


async def hostile_gateway(backend, isolated):
    """What a gateway VM that a sample has taken over gets to."""
    real_seed, real_command = gateway_vm.seed_files, gateway_vm.GatewayVM.build_command
    targets = [*VIRTUAL, *own_addresses()] if isolated else ["10.0.99.2", *own_addresses()]
    args = json.dumps([targets, TCP_PORTS, UDP_PORT, SITE if isolated else ""])

    def seed(token, name):
        files = real_seed(token, name)
        data = yaml.safe_load(files["user-data"])
        data["write_files"] += [{"path": "/root/probe.py", "content": PROBE}, {"path": "/root/args", "content": args}]
        data["runcmd"].insert(0, ["sh", "-c", ATTACK])
        files["user-data"] = ("#cloud-config\n" + yaml.dump(data, sort_keys=False)).encode()
        return files

    gateway_vm.seed_files = seed
    if not isolated:
        gateway_vm.GatewayVM.build_command = lambda self: [a.replace("restrict=on,", "") for a in real_command(self)]
    gateway = backend.new_gateway()
    try:
        await gateway.start(600)
        lines = [x.split("PROBE ", 1)[1] for x in gateway._tail("console.log", 1 << 22).splitlines() if "PROBE " in x]
    finally:
        await gateway.stop()
        gateway_vm.seed_files, gateway_vm.GatewayVM.build_command = real_seed, real_command
    print("\n".join(lines))
    return lines


async def guest(backend, vm, proxy, proxy_server):
    gateway = backend.new_gateway()
    job = None
    try:
        await gateway.start()
        net = internet.Internet("proxy", proxy, gateway.port, gateway.token, lambda m, s="INFO": print(f"[{s}] {m}"))
        job = asyncio.create_task(net.run())
        await backend.revert_to_snapshot(vm)
        check(await backend.start_vm(vm, cable=gateway.cable), "the analysis VM starts on the cable")
        check(await backend.wait_for_guest_agent(vm, timeout=300), "its agent answers")
        args = json.dumps([[*VIRTUAL, *own_addresses()], TCP_PORTS, UDP_PORT, SITE])
        for name, text in (("probe.py", PROBE), ("args", args)):
            data = base64.b64encode(text.encode()).decode()
            await backend.run_command(vm, f"echo {data} | base64 -d > /root/{name}")
        check(not net.records and not dialled, "nothing gets out before the sample starts")
        net.open()
        await backend.run_command(
            vm, "(python3 /root/probe.py \"$(cat /root/args)\" >/root/out 2>&1; echo END >>/root/out) >/dev/null 2>&1 &"
        )
        out = ""
        for _ in range(150):
            out = await backend.run_command(vm, "cat /root/out")
            if out.strip().endswith("END"):
                break
            await asyncio.sleep(4)
        print(out)
        check(out.strip().endswith("END"), "the guest's probe finished")
        check("SITE 80 b'" in out and "the only page there is" in out, "a web page loads through the exit")
        check(f"NAME {SITE}" in out, "names resolve through the exit")
        blocked = [x for x in out.splitlines() if x.startswith(("TCP", "SITE 25", "SITE 445", "SITE 4444"))]
        check(len(blocked) > 10 and not any("b'" in x or "CONNECTED" in x for x in blocked), "the rest is refused")
        check("PING 1" not in out and f"PING {SITE} 0" not in out, "ping gets no answer")

        await backend.run_command(
            vm, f"(curl -s -m 60 http://{SITE}/slow -o /root/slow; echo $? >/root/slow.rc) >/dev/null 2>&1 &"
        )
        await asyncio.sleep(5)
        size = int((await backend.run_command(vm, "stat -c %s /root/slow")).strip() or 0)
        check(size > 0, f"a download is under way ({size} bytes)")
        before = len(dialled)
        proxy_server.close()
        started = time.monotonic()
        while not net.closed and time.monotonic() - started < 30:
            await asyncio.sleep(0.2)
        check(bool(net.closed), f"the exit's end is noticed after {time.monotonic() - started:.0f} s: {net.closed}")
        await asyncio.sleep(3)
        code = (await backend.run_command(vm, "cat /root/slow.rc")).strip()
        size = await backend.run_command(vm, "stat -c %s /root/slow")
        await asyncio.sleep(3)
        same = size == await backend.run_command(vm, "stat -c %s /root/slow")
        check(bool(code) and same, f"the download was cut (curl: {code or 'still running'}, {size.strip()} bytes)")
        again = (await backend.run_command(vm, f"curl -s -m 10 http://{SITE}/; echo rc=$?")).strip()
        check(again.startswith("rc=") and again != "rc=0" and len(dialled) == before, "nothing new gets out")
        starts = gateway._tail("console.log", 1 << 22).count(gateway_vm.READY)
        check(starts == 1, f"the gateway's program never restarted ({starts} start)")
    finally:
        if failures:
            print("the gateway's console:", gateway._tail("console.log", 6000))
        if job:
            job.cancel()
        await backend.stop_vm(vm)
        await gateway.stop()


async def main(vm):
    backend = create_backend("qemu", ui_callback=lambda m, s="INFO": print(f"[{s}] {m}"), config=yemu_config.load())
    loop = asyncio.get_running_loop()
    for port in TCP_PORTS:
        await asyncio.start_server(noticed, "0.0.0.0", port)
    await loop.create_datagram_endpoint(Udp, local_addr=("0.0.0.0", UDP_PORT))
    proxy_server = await asyncio.start_server(exit_proxy, "127.0.0.1", 0)

    async def resolve(proxy, name):
        return name == "site.example", [SITE] if name == "site.example" else []

    internet.resolve = resolve
    print("== control: the gateway without isolation")
    await hostile_gateway(backend, isolated=False)
    check({kind for kind, _ in seen} == {"tcp", "udp"}, "without isolation, this computer is reached")
    seen.clear()
    print("== a hostile gateway")
    lines = await hostile_gateway(backend, isolated=True)
    check(any("default via 10.0.99.2" in x for x in lines) and lines[-1:] == ["END"], "the attack ran, with a route")
    check(not any("b'" in x or "CONNECTED" in x for x in lines), "it got no answer from anything")
    check(not seen, f"nothing here was reached {seen[:3]}")
    seen.clear()
    print("== the analysis VM")
    await guest(backend, vm, f"socks5://127.0.0.1:{proxy_server.sockets[0].getsockname()[1]}", proxy_server)
    check(not seen, f"nothing here was reached {seen[:3]}")
    check({port for _, port in dialled} <= set(internet.ALLOWED_PORTS), "only web ports left through the exit")


asyncio.run(main(sys.argv[1]))
print(f"{len(failures)} failed" if failures else "all passed")
sys.exit(1 if failures else 0)
