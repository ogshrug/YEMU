"""
The VPN exit against a real WireGuard tunnel (Linux, as root): `sudo python tests/e2e/vpn.py`.

The same address is served twice: at the far end of the tunnel ("VPN"), and over an ordinary link ("NORMAL") that the
routing table prefers. A connection tied to the tunnel must only ever reach the first, and must fail, not fall back,
once the tunnel is gone. Everything stays in network namespaces on this computer.
"""

import asyncio
import subprocess
import sys
import time

from yemu.core import vpn

SITE, NAME = "198.51.100.10", "yemuvpn0"
SERVER = """
import socket, sys
s = socket.create_server(("", 443))
while True:
    c, peer = s.accept()
    c.sendall(sys.argv[1].encode())
    c.close()
"""
failures = []


def sh(command, text=None):
    return subprocess.run(command, shell=True, check=True, input=text, capture_output=True, text=True).stdout.strip()


def check(good, what):
    print(("ok    " if good else "FAIL  ") + what, flush=True)
    if not good:
        failures.append(what)


def link(ns, name, host_ip, peer_ip):
    """A namespace with the site in it, and a cable to it."""
    sh(f"ip netns add {ns}")
    sh(f"ip link add {name} type veth peer name eth0 netns {ns}")
    sh(f"ip addr add {host_ip}/30 dev {name} && ip link set {name} up")
    sh(f"ip -n {ns} addr add {peer_ip}/30 dev eth0 && ip -n {ns} link set eth0 up && ip -n {ns} link set lo up")
    sh(f"ip -n {ns} addr add {SITE}/32 dev lo")


async def ask(adapter):
    """What the site answers through the adapter (None: whatever the system picks)."""
    try:
        if adapter:
            opened = vpn.dial(adapter, SITE, 443)
        else:
            opened = asyncio.open_connection(SITE, 443)
        reader, writer = await asyncio.wait_for(opened, 5)
        answer = (await asyncio.wait_for(reader.read(20), 5)).decode()
        writer.close()
        return answer
    except (OSError, asyncio.TimeoutError) as e:
        return type(e).__name__


async def main():
    link("yemu-normal", "yemunormal", "10.77.1.1", "10.77.1.2")
    link("yemu-peer", "yemupeer", "10.77.2.1", "10.77.2.2")
    sh(f"ip route add {SITE}/32 via 10.77.1.2 dev yemunormal metric 10")

    here, there = sh("wg genkey"), sh("wg genkey")
    sh(f"ip link add {NAME} type wireguard")
    sh("ip -n yemu-peer link add wg0 type wireguard")
    sh(f"wg set {NAME} private-key /dev/stdin peer {sh('wg pubkey', there)} endpoint 10.77.2.2:51820 "
       "allowed-ips 0.0.0.0/0", here)  # fmt: skip
    sh(f"ip netns exec yemu-peer wg set wg0 private-key /dev/stdin listen-port 51820 peer {sh('wg pubkey', here)} "
       "allowed-ips 10.77.3.1/32", there)  # fmt: skip
    sh(f"ip addr add 10.77.3.1/24 dev {NAME} && ip link set {NAME} up")
    sh("ip -n yemu-peer addr add 10.77.3.2/24 dev wg0 && ip -n yemu-peer link set wg0 up")

    servers = [
        subprocess.Popen(["ip", "netns", "exec", ns, sys.executable, "-c", SERVER, word])
        for ns, word in (("yemu-normal", "NORMAL"), ("yemu-peer", "VPN"))
    ]
    try:
        time.sleep(2)
        names = [a.name for a in vpn.candidates()]
        check(NAME in names and "yemunormal" not in names and "lo" not in names, f"only tunnels are offered: {names}")
        for name in ("yemunormal", "lo"):
            try:
                vpn.find(name)
                check(False, f"{name} is refused")
            except OSError as e:
                check("not a VPN" in str(e), f"{name} is refused: {e}")
        tunnel = vpn.find(NAME)
        check(await ask(None) == "NORMAL", "control: an ordinary connection takes the normal way")
        check(await ask(tunnel) == "VPN", "a tied connection takes the tunnel, against the routing table")

        sh("ip -n yemu-peer link set wg0 down")
        got = await ask(tunnel)
        check(got not in ("VPN", "NORMAL"), f"the VPN's server is gone: the connection fails ({got})")
        sh(f"ip link set {NAME} down")
        got = await ask(tunnel)
        check(got not in ("VPN", "NORMAL"), f"the adapter is down: the connection fails ({got})")
        try:
            vpn.alive(tunnel)
            check(False, "the kill switch notices")
        except OSError as e:
            check(True, f"the kill switch notices: {e}")
        sh(f"ip link del {NAME}")
        got = await ask(tunnel)
        check(got not in ("VPN", "NORMAL"), f"the adapter is gone: the connection fails ({got})")
        check(await ask(None) == "NORMAL", "control: the normal way still works")
    finally:
        for server in servers:
            server.kill()


def clean():
    for command in (f"ip link del {NAME}", "ip netns del yemu-normal", "ip netns del yemu-peer"):
        subprocess.run(command, shell=True, capture_output=True)


clean()
try:
    asyncio.run(main())
finally:
    clean()
print(f"{len(failures)} failure(s)")
sys.exit(1 if failures else 0)
