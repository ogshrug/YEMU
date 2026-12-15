"""
The gateway VM of an internet run (QEMU backend): a throwaway Ubuntu server image whose first network card is a
private cable to the analysis VM and whose second is QEMU's restrict=on network, which the host can connect into and
nothing can leave. yemu/guest/gateway.py runs in it. Every start gets a new disk on top of the pinned cloud image, so
nothing a sample does to it lasts, and it is never on a network that reaches anything.
"""

import asyncio
import logging
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import yaml

from yemu import paths
from yemu.core.qemu_tools import NO_WINDOW

HOST = "127.0.0.1"
IMAGE_DISTRO = "ubuntu"
RAM_MB = 1024  # Ubuntu 26.04 can run out while it boots with 768
HOST_PORT = 65000  # in the gateway: where the host's connections come in
DNS_PORT, TCP_PORT = 5353, 8080
CABLE_MAC, UPLINK_MAC = "52:54:00:79:65:01", "52:54:00:79:65:02"
CABLE_NET = "10.0.2"  # what QEMU's own network uses, so the analysis VM sees the addresses it always does
UPLINK_NET = "10.0.99.0/24"
MAX_SOCKET_PATH = 100  # sockaddr_un holds 108 bytes
READY = "YEMU gateway ready"
FOLDER_PREFIX = "yemu-gw-"

NFT = f"""flush ruleset
table inet yemu {{
  chain from_cable {{
    type nat hook prerouting priority dstnat; policy accept;
    iifname "CABLE" meta nfproto ipv4 udp dport 53 redirect to :{DNS_PORT}
    iifname "CABLE" meta nfproto ipv4 meta l4proto tcp redirect to :{TCP_PORT}
  }}
  chain incoming {{
    type filter hook input priority filter; policy drop;
    iifname "lo" accept
    iifname "CABLE" udp dport {{ 67, {DNS_PORT} }} accept
    iifname "CABLE" tcp dport {TCP_PORT} accept
    iifname "UPLINK" tcp dport {HOST_PORT} accept
    iifname "UPLINK" udp sport 67 udp dport 68 accept
  }}
  chain routed {{ type filter hook forward priority filter; policy drop; }}
  chain outgoing {{
    type filter hook output priority filter; policy drop;
    oifname "lo" accept
    ct state established accept
    oifname "CABLE" udp sport 67 accept
    oifname "UPLINK" udp sport 68 udp dport 67 accept
  }}
}}
"""

# the network cards by their address: a card that is already up when cloud-init wants to rename it keeps its name
FIREWALL = f"""set -e
card() {{
  for dir in /sys/class/net/*; do
    if [ "$(cat "$dir/address")" = "$1" ]; then basename "$dir"; return 0; fi
  done
  return 1
}}
cable=$(card {CABLE_MAC})
uplink=$(card {UPLINK_MAC})
sed "s/CABLE/$cable/; s/UPLINK/$uplink/" /etc/yemu/gateway.nft | /usr/sbin/nft -f -
"""

UNIT = f"""[Unit]
Description=YEMU internet gateway
After=network.target
StartLimitIntervalSec=0
[Service]
ExecStartPre=/bin/sh /etc/yemu/firewall.sh
ExecStart=/usr/bin/python3 -I /etc/yemu/gateway.py /etc/yemu/token {DNS_PORT} {TCP_PORT} {HOST_PORT}
ExecStartPost=/bin/sh -c 'echo "{READY}" > /dev/console'
Restart=always
RestartSec=1
"""

# the cable's DHCP server: the analysis VM gets an address, and this VM as its router and DNS server
DHCP = f"""[Network]
DHCPServer=yes
IPv6AcceptRA=no
LinkLocalAddressing=no
[DHCPServer]
PoolOffset=15
PoolSize=20
EmitDNS=yes
DNS={CABLE_NET}.3
EmitRouter=yes
"""


def seed_files(token, name):
    """The cloud-init seed: no accounts, no SSH, no packages; only the gateway."""
    script = (paths.PACKAGE_DIR / "guest" / "gateway.py").read_text(encoding="utf-8")
    user_data = {
        "users": [],
        "ssh_pwauth": False,
        "package_update": False,
        "write_files": [
            {"path": "/etc/yemu/token", "permissions": "0600", "content": token},
            {"path": "/etc/yemu/gateway.py", "permissions": "0644", "content": script},
            {"path": "/etc/yemu/gateway.nft", "permissions": "0644", "content": NFT},
            {"path": "/etc/yemu/firewall.sh", "permissions": "0644", "content": FIREWALL},
            {"path": "/etc/systemd/system/yemu-gateway.service", "permissions": "0644", "content": UNIT},
            {"path": "/etc/systemd/network/10-netplan-cable.network.d/yemu.conf", "permissions": "0644",
             "content": DHCP},
        ],
        # bootcmd comes too early for write_files; runcmd is the last stage
        "runcmd": [
            ["systemctl", "daemon-reload"],
            ["networkctl", "reload"],
            ["sh", "-c", "systemctl start yemu-gateway.service || journalctl -n 20 -u yemu-gateway > /dev/console"],
        ],
    }  # fmt: skip
    network = {
        "version": 2,
        "ethernets": {
            "cable": {"match": {"macaddress": CABLE_MAC}, "addresses": [f"{CABLE_NET}.2/24",
                      f"{CABLE_NET}.3/24"], "link-local": [], "optional": True},
            "uplink": {"match": {"macaddress": UPLINK_MAC}, "dhcp4": True, "link-local": [],
                       "optional": True},
        },
    }  # fmt: skip
    return {
        "user-data": ("#cloud-config\n" + yaml.dump(user_data, sort_keys=False)).encode(),
        "meta-data": f"instance-id: {name}\nlocal-hostname: gateway\n".encode(),
        "network-config": yaml.dump(network, sort_keys=False).encode(),
    }


def _quote(path):
    return str(path).replace(",", ",,")


def sweep(max_age_hours=24):
    """Delete gateway folders a killed YEMU left behind (the VM itself switches off); returns how many."""
    cutoff, removed = time.time() - max_age_hours * 3600, 0
    for folder in Path(tempfile.gettempdir()).glob(f"{FOLDER_PREFIX}*"):
        try:
            if folder.is_dir() and not folder.is_symlink() and folder.stat().st_mtime < cutoff:
                shutil.rmtree(folder, ignore_errors=True)
                removed += not folder.exists()
        except OSError:
            pass
    return removed


class GatewayVM:
    def __init__(self, backend, image=None):
        self.backend, self.image = backend, str(image or "")  # no image: the pinned one, downloaded once
        self.token = secrets.token_hex(32)
        self.folder: Path | None = None
        self.port = 0  # on the host, leads into the gateway's HOST_PORT
        self.proc: subprocess.Popen | None = None
        self.logger = logging.getLogger(__name__)

    @property
    def cable(self):
        return str(self.folder / "cable") if self.folder else ""

    def build_command(self):
        b, folder = self.backend, self.folder
        assert folder is not None
        accel = "whpx,kernel-irqchip=off" if b.accel == "whpx" else b.accel
        cpu = {"kvm": ["-cpu", "host"], "hvf": ["-cpu", "host"], "tcg": ["-cpu", "max"]}.get(b.accel, [])
        return [
            b.qemu_system, "-name", "yemu-gateway", "-machine", "q35", "-accel", accel, *cpu,
            "-m", str(RAM_MB), "-smp", "1", "-nodefaults", "-display", "none", "-monitor", "none",
            "-drive", f"file={_quote(folder / 'disk.qcow2')},if=virtio,format=qcow2",
            "-drive", f"file={_quote(folder / 'seed.iso')},media=cdrom,readonly=on,format=raw",
            "-netdev", f"stream,id=cable,server=on,addr.type=unix,addr.path={_quote(self.cable)}",
            "-device", f"virtio-net-pci,netdev=cable,mac={CABLE_MAC}",
            # restrict=on: nothing in the gateway can open a connection to the host, the LAN or the internet
            "-netdev", f"user,id=uplink,restrict=on,ipv6=off,net={UPLINK_NET},"
                       f"hostfwd=tcp:{HOST}:{self.port}-:{HOST_PORT}",
            "-device", f"virtio-net-pci,netdev=uplink,mac={UPLINK_MAC}",
            "-serial", f"file:{folder / 'console.log'}",
        ]  # fmt: skip

    async def start(self, timeout=240):
        from yemu.core.qemu_backend import _free_port
        from yemu.core.vm_provisioner import VMProvisioner

        await asyncio.to_thread(sweep)
        self.folder = Path(tempfile.mkdtemp(prefix=FOLDER_PREFIX))  # only this user can open it
        try:
            if len(self.cable.encode()) > MAX_SOCKET_PATH:
                raise RuntimeError(f"the temporary folder's path is too long for the VMs' cable: {self.cable}")
            if not self.image:
                self.image = str(await asyncio.to_thread(VMProvisioner().download_cloud_image, IMAGE_DISTRO))
            await self.backend._run_tool(
                self.backend.qemu_img, "create", "-q", "-f", "qcow2", "-b", self.image, "-F", "qcow2",
                str(self.folder / "disk.qcow2"),
            )  # fmt: skip
            name = f"yemu-gateway-{secrets.token_hex(4)}"
            seed = seed_files(self.token, name)
            await asyncio.to_thread(VMProvisioner()._build_iso, seed, "cidata", str(self.folder / "seed.iso"))
            self.port = _free_port()
            kwargs = NO_WINDOW if sys.platform == "win32" else {"start_new_session": True}
            with open(self.folder / "qemu.log", "ab") as log:
                self.proc = subprocess.Popen(
                    self.build_command(), stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, **kwargs
                )
            for _ in range(timeout * 2):
                if self.proc.poll() is not None:
                    raise RuntimeError(f"QEMU stopped: {self._tail('qemu.log')}")
                console = self._tail("console.log", 1 << 16)
                if READY in console:
                    return
                if "Kernel panic" in console:
                    raise RuntimeError(f"its system crashed while starting: {console[-300:]}")
                await asyncio.sleep(0.5)
            raise RuntimeError(f"it wasn't ready within {timeout} s: {self._tail('console.log', 300)}")
        except BaseException:
            await self.stop()
            raise

    def running(self):
        return self.proc is not None and self.proc.poll() is None

    def _tail(self, name, size=800):
        if self.folder is None:
            return ""
        try:
            return (self.folder / name).read_text(encoding="utf-8", errors="replace")[-size:].strip()
        except OSError:
            return ""

    async def stop(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.kill()  # its disk is thrown away: nothing to shut down cleanly
            await asyncio.to_thread(self.proc.wait, 15)
        if self.folder:
            for _ in range(10):  # Windows lets go of the files a moment after the process ends
                await asyncio.to_thread(shutil.rmtree, self.folder, True)
                if not self.folder.exists():
                    break
                await asyncio.sleep(0.5)
            else:
                self.logger.warning(f"Could not delete the gateway's folder {self.folder}")
            self.folder = None
