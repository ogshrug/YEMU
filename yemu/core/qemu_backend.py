"""
Standalone QEMU backend: no libvirt, works on Windows (WHPX) and Linux (KVM),
falling back to TCG emulation.

Each VM is a directory under <vm storage>/qemu/<name>/ holding:
  vm.json   the VMSpec plus the network mode
  run.json  runtime state while the VM is up (pid, QMP/QGA sockets or ports, VNC display)
  console.log  serial console, handy when a guest fails to boot

Networking uses QEMU user-mode (slirp): "user" is NAT (provisioning only),
"restricted" blocks all traffic leaving the guest (analysis), "none" has no NIC.
Snapshots are qcow2 internal disk snapshots taken with the VM powered off.
"""

import asyncio
import base64
import contextlib
import glob
import hashlib
import json
import os
import random
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import Any

from yemu import paths
from yemu.core import programs, screenshots, smbios, vnc_tls
from yemu.core.qemu_tools import NO_WINDOW, choose_accel, find_binary
from yemu.core.qga import QMP, AgentError, GuestAgent, forget
from yemu.core.vm_backend import (
    PROVISION_NETWORK,
    VM_NAME_RULE,
    GuestCommandError,
    MemoryDumpError,
    VMBackend,
    VMSpec,
    shell_args,
    valid_vm_name,
)

HOST = "127.0.0.1"
POLL = 0.25  # seconds between looks at a QEMU that is starting, stopping or writing a dump
# guest port the host-side internet relay connects into (yemu/core/relay.py); forwarded from 127.0.0.1 only
RELAY_GUEST_PORT = 65000
CLONE_SUFFIX = ".clone"  # <vm>.clone<n>: the throwaway copies parallel analyses run on
# what a disguised guest reports instead of QEMU's names (SMBIOS, ACPI and disk): an ordinary office PC
DISGUISE = {
    "oem_id": "DELL  ",
    "oem_table_id": "CBX3    ",
    "bios": "type=0,vendor=Dell Inc.,version=1.18.0,date=05/09/2023",
    "system": "type=1,manufacturer=Dell Inc.,product=OptiPlex 7090,version=1,family=OptiPlex",
    "board": "type=2,manufacturer=Dell Inc.,product=0K6CP5,version=A01",
    "chassis": "type=3,manufacturer=Dell Inc.",
    "memory": "type=17,loc_pfx=DIMM,bank=BANK,manufacturer=Samsung,part=M378A1K43EB2-CWE,speed=3200",
    "disk_model": "SAMSUNG MZVLB512HBJQ-000L7",
    "dvd_model": "HL-DT-ST DVD+-RW GU90N",  # Windows remembers every drive it saw, the install DVD too
}
CPU_MAKERS = {"GenuineIntel": "Intel(R) Corporation", "AuthenticAMD": "Advanced Micro Devices, Inc."}
# Intel NIC prefixes: a new VM's MAC address isn't QEMU's 52:54:00
INTEL_OUIS = ("3c:fd:fe", "a0:36:9f", "b4:96:91", "00:1b:21")


def disguise_serial(name, length=7):
    """A stable, service-tag-like serial for one VM."""
    digest = hashlib.sha256(name.encode()).digest()
    alphabet = "0123456789BCDFGHJKLMNPQRSTVWXYZ"
    return "".join(alphabet[b % len(alphabet)] for b in digest[:length])


def host_cpu():
    """(vendor, brand) of this PC's processor, or None: a disguised WHPX guest reports them instead of QEMU's."""
    try:
        if sys.platform == "win32":
            import winreg

            key = r"HARDWARE\DESCRIPTION\System\CentralProcessor\0"
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as k:
                vendor = winreg.QueryValueEx(k, "VendorIdentifier")[0]
                brand = winreg.QueryValueEx(k, "ProcessorNameString")[0]
        else:
            info = dict(
                line.split(":", 1)
                for line in open("/proc/cpuinfo", encoding="utf-8").read().splitlines()
                if ":" in line
            )
            vendor, brand = info["vendor_id"], info["model name"]
    except (OSError, KeyError, ValueError, ImportError):
        return None
    vendor, brand = str(vendor).strip(), " ".join(str(brand).split())
    if vendor not in ("GenuineIntel", "AuthenticAMD") or not brand or not brand.isprintable():
        return None
    return vendor, brand[:47]  # the brand string is 48 bytes with its terminator


def whpx_cpu(disguise):
    """-cpu for a Windows guest under WHPX: with the disguise, the host's own vendor and name in place of QEMU's
    "QEMU Virtual CPU", and no hypervisor bit."""
    cpu = WINDOWS_WHPX_CPU
    found = host_cpu() if disguise else None
    if found:
        cpu += f",vendor={found[0]},model-id={found[1].replace(',', ',,')}" + HIDE_HYPERVISOR
    return cpu


def new_mac():
    return random.choice(INTEL_OUIS) + "".join(f":{random.randrange(256):02x}" for _ in range(3))


# QMP and the guest agent take no password, so where the host can, they listen on unix sockets in a private
# folder rather than on loopback TCP, which any local process (or a NAT guest, via 10.0.2.2) can reach
WINDOWS_WHPX_CPU = "qemu64,+ssse3,+sse4.1,+sse4.2,+popcnt,+xsave,+avx,+aes,+pclmulqdq,-svm"
HIDE_HYPERVISOR = ",-hypervisor"
UNIX_SOCKETS = sys.platform != "win32"


def _endpoint(state, kind) -> tuple[str, int | None]:
    """(address, port) of a running VM's "qmp" or "qga" channel; port None means a unix socket."""
    path = state.get(f"{kind}_path")
    return (path, None) if path else (HOST, state[f"{kind}_port"])


PCAP_HEADER = 24  # bytes of a pcap file's global header; packet records follow it


def capture_parts(path):
    """The captures QEMU wrote after the guest's restarts (<path>.part1, .part2...), in order."""
    parts = glob.glob(glob.escape(path) + ".part*")
    return sorted((p for p in parts if p.rsplit(".part", 1)[1].isdigit()), key=lambda p: int(p.rsplit(".part", 1)[1]))


def join_capture(path):
    """Appends the packets of the restarts' captures to the first one (QEMU is done with that file; the last part
    may still be open, so parts are removed where the OS lets them be)."""
    parts = capture_parts(path)
    if not parts or not os.path.exists(path):
        return
    with open(path, "ab") as dst:
        for part in parts:
            with open(part, "rb") as src:
                src.seek(PCAP_HEADER)
                shutil.copyfileobj(src, dst)
    for part in parts:
        try:
            os.remove(part)
        except OSError:
            pass


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((HOST, 0))
        return s.getsockname()[1]


def _qemu_alive(pid):
    """Whether pid is a running QEMU (not just a live pid: Windows reuses them, and Stop kills by pid)."""
    if not pid:
        return False
    if sys.platform == "win32":
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(0x1000, False, int(pid))  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return False
        try:
            code, name, size = ctypes.c_ulong(), ctypes.create_unicode_buffer(1024), ctypes.c_ulong(1024)
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)) or code.value != 259:  # STILL_ACTIVE
                return False
            if not kernel32.QueryFullProcessImageNameW(handle, 0, name, ctypes.byref(size)):
                return False
            return "qemu" in Path(name.value).name.lower()
        finally:
            kernel32.CloseHandle(handle)
    try:
        return "qemu" in Path(f"/proc/{int(pid)}/comm").read_text(encoding="utf-8").lower()
    except OSError:  # no /proc (macOS): a live pid is the best we know
        try:
            os.kill(int(pid), 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            pass
        return True


# QEMU's own console window; see build_command
CONSOLE_WINDOW = "sdl" if os.name == "nt" else "gtk"


def _free_vnc_display():
    for display in range(100, 1000):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind((HOST, 5900 + display))
                return display
            except OSError:
                continue
    raise RuntimeError("No free VNC display between :100 and :999")


def _network_mode(network_name):
    return "user" if network_name == PROVISION_NETWORK else "restricted"


def _remove_seeds(vm_name):
    """The first-boot discs YEMU made for a VM (cloud-init seed, Windows answer file), never the Windows ISOs."""
    for suffix in ("cloud-init.iso", "windows-auto.iso"):
        with contextlib.suppress(OSError):
            os.remove(os.path.join(str(paths.vm_storage_dir()), f"{vm_name}-{suffix}"))


class QemuBackend(VMBackend):
    name = "qemu"
    nat_reaches_host = True  # slirp NAT maps 10.0.2.2 to the host's 127.0.0.1
    host_capture = True
    supports_internet = True

    def __init__(self, ui_callback=None, config=None):
        super().__init__(ui_callback=ui_callback)
        qcfg = (config or {}).get("qemu", {})
        self.bin_dir = qcfg.get("bin_dir", "")
        self.accel_pref = qcfg.get("accel", "auto")
        self.extra_args = list(qcfg.get("extra_args", []))
        self.disguise = bool(qcfg.get("disguise", True))
        self.memory_snapshots = bool(qcfg.get("memory_snapshots", True))
        self.qemu_system = find_binary("qemu-system-x86_64", self.bin_dir)
        self.qemu_img = find_binary("qemu-img", self.bin_dir)
        self._accel = None
        self._export_lock = asyncio.Lock()  # one snapshot export at a time in this process
        self._loadvm: dict[str, str] = {}  # vm -> the memory snapshot its next start restores (revert_to_snapshot)
        self._resumed: set[str] = set()  # VMs whose current run started from a memory snapshot
        self._keep_relay: dict[str, int] = {}  # vm -> relay port its next start reuses (restart after a reboot)

    # --- helpers ---
    def available(self):
        return bool(self.qemu_system and self.qemu_img)

    @property
    def accel(self):
        if self._accel is None:
            self._accel = choose_accel(self.qemu_system, self.accel_pref) if self.qemu_system else "tcg"
        return self._accel

    def _root(self):
        return paths.vm_storage_dir() / "qemu"

    def _vm_dir(self, vm_name):
        if not valid_vm_name(vm_name):  # the name is a path component, and delete_vm removes this folder
            raise ValueError(f"Invalid VM name {vm_name!r}. {VM_NAME_RULE}")
        return self._root() / vm_name

    def _load(self, vm_name):
        if not valid_vm_name(vm_name):
            return None
        cfg = self._vm_dir(vm_name) / "vm.json"
        if not cfg.is_file():
            return None
        return json.loads(cfg.read_text(encoding="utf-8"))

    def _save(self, vm_name, data):
        d = self._vm_dir(vm_name)
        d.mkdir(parents=True, exist_ok=True)
        (d / "vm.json").write_text(json.dumps(data, indent=2), encoding="utf-8")

    def _run_state(self, vm_name):
        if not valid_vm_name(vm_name):
            return None
        f = self._vm_dir(vm_name) / "run.json"
        if not f.is_file():
            return None
        try:
            return json.loads(f.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return None

    def _require(self, vm_name):
        vm = self._load(vm_name)
        if vm is None:
            msg = f"VM '{vm_name}' not found. Create it with 'yemu vm create {vm_name}' or Prepare New VM."
            self._notify_ui(msg, "CRITICAL")
            raise RuntimeError(msg)
        return vm

    async def _run_tool(self, *args, timeout=120):
        proc = await asyncio.create_subprocess_exec(
            *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, **NO_WINDOW
        )
        try:
            out, err = await asyncio.wait_for(proc.communicate(), timeout)
        except asyncio.TimeoutError:
            proc.kill()
            raise RuntimeError(f"{Path(args[0]).name} timed out") from None
        if proc.returncode != 0:
            raise RuntimeError(f"{Path(args[0]).name} {args[1]} failed: {err.decode(errors='replace').strip()}")
        return out.decode(errors="replace")

    async def is_running(self, vm_name):
        state = self._run_state(vm_name)
        if not state:
            return False
        try:
            await QMP(*_endpoint(state, "qmp"), timeout=2).command("query-status")
            return True
        except (ConnectionRefusedError, FileNotFoundError):
            pass  # nothing listens on QMP any more: QEMU has exited
        except (OSError, asyncio.TimeoutError, AgentError, json.JSONDecodeError):
            # a slow answer (a loaded host, a display window) is not an exit: forgetting a live QEMU here
            # left it running with its disk, and nothing could stop it again
            if _qemu_alive(state.get("pid")):
                return True
        self._clear_run(vm_name, state)
        return False

    def _clear_run(self, vm_name, state):
        if state.get("qga_port") or state.get("qga_path"):
            forget(*_endpoint(state, "qga"))
        if state.get("socket_dir"):
            shutil.rmtree(state["socket_dir"], ignore_errors=True)
        vnc_tls.remove(self._vm_dir(vm_name) / "vnc-tls")
        (self._vm_dir(vm_name) / "run.json").unlink(missing_ok=True)

    def _agent(self, vm_name, timeout=10, tries=1):
        state = self._run_state(vm_name)
        if not state:
            raise AgentError(f"VM '{vm_name}' is not running")
        return GuestAgent(*_endpoint(state, "qga"), timeout=timeout, tries=tries)

    def _kill(self, pid):
        try:
            if os.name == "nt":
                subprocess.run(
                    [programs.system("taskkill"), "/PID", str(pid), "/F", "/T"], capture_output=True, **NO_WINDOW
                )
            else:
                os.kill(pid, getattr(signal, "SIGKILL", signal.SIGTERM))
        except (OSError, ProcessLookupError):
            pass

    async def _wait_stopped(self, vm_name, timeout):
        deadline = asyncio.get_running_loop().time() + timeout
        while asyncio.get_running_loop().time() < deadline:
            if not await self.is_running(vm_name):
                return True
            await asyncio.sleep(POLL)
        return False

    async def _graceful_stop(self, vm_name, timeout=120):
        if not await self.is_running(vm_name):
            return True
        try:
            async with self._agent(vm_name, timeout=5) as qga:
                await qga.shutdown()
        except (OSError, asyncio.TimeoutError, AgentError):
            try:
                await QMP(*_endpoint(self._run_state(vm_name), "qmp")).command("system_powerdown")
            except (OSError, asyncio.TimeoutError, AgentError, AttributeError, KeyError):
                pass
        if await self._wait_stopped(vm_name, timeout):
            return True
        self.logger.warning(f"{vm_name} did not power off in {timeout}s, forcing stop")
        return await self.stop_vm(vm_name)

    def build_command(self, vm, state):
        """QEMU argv for a VM definition and allocated ports (kept separate for testing)."""
        accel, windows = self.accel, vm.get("os_type") == "windows"
        # Linux guests were brought up on WHPX with the userspace irqchip; Windows spins at boot without the
        # in-kernel one
        accel_arg = "whpx,kernel-irqchip=off" if accel == "whpx" and not windows else accel
        machine = "q35"
        if self.disguise:  # ACPI tables say BOCHS/BXPC otherwise
            machine += f",x-oem-id={DISGUISE['oem_id']},x-oem-table-id={DISGUISE['oem_table_id']}"
        cmd = [
            self.qemu_system,
            "-name",
            vm["name"],
            "-machine",
            machine,
            "-accel",
            accel_arg,
        ]
        if self.disguise:  # firmware, system, board and chassis strings: QEMU's give a VM away
            serial = disguise_serial(vm.get("clone_of") or vm["name"])
            for key in ("bios", "system", "board", "chassis"):
                cmd += ["-smbios", DISGUISE[key] + (f",serial={serial}" if key in ("system", "chassis") else "")]
            # QEMU's processor and memory entries name QEMU: this PC's processor, and an ordinary memory module
            vendor, brand = host_cpu() or ("GenuineIntel", "Intel(R) Core(TM) i7-10700 CPU @ 2.90GHz")
            maker = CPU_MAKERS[vendor].replace(",", ",,")
            cmd += ["-smbios", f"type=4,sock_pfx=CPU,manufacturer={maker},version={brand.replace(',', ',,')}"]
            cmd += ["-smbios", f"{DISGUISE['memory']},serial={serial}"]
            # and the structures a PC has that QEMU writes none of (yemu/core/smbios.py), written by start_vm
            for path in state.get("smbios_files", []):
                cmd += ["-smbios", "file=" + str(path).replace(",", ",,")]
        # WHPX crashes ("Unexpected VP exit code 4") with -cpu max; its default model works for Linux, but
        # Windows 11 24H2 triple-faults on it: Setup needs x86-64-v2 (SSE4.2, POPCNT), the installed system
        # also XSAVE/AVX/AES. Vendor-neutral, so the same VM boots on Intel and AMD hosts
        if accel in ("kvm", "hvf"):
            cmd += ["-cpu", "host"]
        elif accel == "tcg":
            cmd += ["-cpu", "max"]
        elif windows:
            cmd += ["-cpu", whpx_cpu(self.disguise)]
        if self.restarts_on_reboot(vm):
            cmd += ["-no-reboot"]
        cmd += ["-m", str(vm["ram_mb"]), "-smp", str(vm["cpus"])]
        media = [vm.get(k) for k in ("iso_path", "cloud_init_path", "windows_auto_path", "virtio_win_path")]
        if windows:
            # SATA disk and e1000e NIC: Windows Setup has drivers for both, so it installs without virtio-win
            cmd += [
                "-drive",
                f"file={vm['disk_path']},if=none,id=d0,format=qcow2",
                "-device",
                "ide-hd,drive=d0,bus=ide.0,bootindex=0"
                + (
                    f",model={DISGUISE['disk_model']},serial=S4EN{disguise_serial(vm['name'], 8)}"
                    if self.disguise
                    else ""
                ),
            ]
            cmd += ["-rtc", "base=localtime"]
            for i, cd in enumerate(m for m in media if m):
                cmd += ["-drive", f"file={cd},if=none,id=cd{i},media=cdrom,readonly=on"]
                # the disk boots first; while it's still empty, the BIOS falls through to the install ISO
                dvd = f",model={DISGUISE['dvd_model']}" if self.disguise else ""
                cmd += ["-device", f"ide-cd,drive=cd{i},bus=ide.{i + 1}{dvd}" + (",bootindex=1" if i == 0 else "")]
        else:
            cmd += ["-drive", f"file={vm['disk_path']},if=virtio,format=qcow2"]
            for cd in media:
                if cd:
                    cmd += ["-drive", f"file={cd},media=cdrom,readonly=on"]
        mode = vm.get("network_mode", "restricted")
        if mode != "none":
            restrict = ",restrict=on" if mode == "restricted" else ""
            nic = "e1000e" if windows else "virtio-net-pci"
            # the relay forward reaches into the guest only; nothing in the guest can use it to get out
            relay = (
                f",hostfwd=tcp:{HOST}:{state['relay_port']}-:{RELAY_GUEST_PORT}"
                if state.get("relay_port") and mode == "restricted"
                else ""
            )
            # only VMs made since 0.9.14 have one: a guest's network config may be tied to the old address
            mac = f",mac={vm['mac']}" if vm.get("mac") else ""
            netdev = f"user,id=n0{restrict}{relay}"
            if state.get("cable"):  # an internet run: the only thing at the other end is the gateway VM
                netdev = f"stream,id=n0,server=off,addr.type=unix,addr.path={state['cable'].replace(',', ',,')}"
            cmd += ["-netdev", netdev, "-device", f"{nic},netdev=n0{mac}"]
            if state.get("capture"):
                cmd += ["-object", f"filter-dump,id=cap0,netdev=n0,file={state['capture'].replace(',', ',,')}"]
        else:
            cmd += ["-nic", "none"]
        if state.get("qga_path"):
            qga, qmp = f"path={state['qga_path']}", f"unix:{state['qmp_path']}"
        else:
            qga, qmp = f"host={HOST},port={state['qga_port']}", f"tcp:{HOST}:{state['qmp_port']}"
        if not state.get("vnc_path"):  # verify-peer: only a viewer with this start's client certificate gets in
            folder = (state.get("vnc_tls") or str(self._vm_dir(vm["name"]) / "vnc-tls")).replace(",", ",,")
            cmd += ["-object", f"tls-creds-x509,id=vnctls,dir={folder},endpoint=server,verify-peer=on"]
        cmd += [
            "-chardev",
            f"socket,id=qga0,{qga},server=on,wait=off",
            "-device",
            "virtio-serial-pci",
            "-device",
            "virtserialport,chardev=qga0,name=org.qemu.guest_agent.0",
            "-qmp",
            f"{qmp},server=on,wait=off",
            "-vnc",
            f"unix:{state['vnc_path']}" if state.get("vnc_path") else f"{HOST}:{state['vnc_display']},tls-creds=vnctls",
            "-serial",
            f"file:{self._vm_dir(vm['name']) / 'console.log'}",
            "-monitor",
            "none",
        ]
        # an absolute pointer, so the mouse lines up with the guest desktop in a window or a VNC viewer
        cmd += ["-device", "qemu-xhci", "-device", "usb-tablet"]
        if state.get("display"):
            # a window of QEMU's own: works without a VNC viewer, and closing it powers the VM off. SDL on Windows:
            # with the GTK window, an interactive session's Ubuntu guest froze about a minute after boot under WHPX
            # (QMP and the agent stopped answering) in three runs of three; with SDL, or none, it never did.
            cmd += ["-display", CONSOLE_WINDOW]
        if state.get("loadvm"):
            cmd += ["-loadvm", state["loadvm"]]  # disk and RAM as they were: the guest is up at once
        return cmd + self.extra_args

    # --- inventory ---
    def list_vms(self):
        root = self._root()
        if not root.is_dir():
            return []
        return sorted(
            d.name
            for d in root.iterdir()
            if (d / "vm.json").is_file() and not (self._load(d.name) or {}).get("clone_of")
        )

    def list_snapshots(self, vm_name):
        vm = self._load(vm_name)
        if not vm or not self.qemu_img:
            return []
        try:
            out = subprocess.run(
                [self.qemu_img, "info", "-U", "--output=json", vm["disk_path"]],
                capture_output=True,
                text=True,
                timeout=30,
                **NO_WINDOW,
            )
            return [s["name"] for s in json.loads(out.stdout).get("snapshots", [])]
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as e:
            self.logger.error(f"Failed to list snapshots for {vm_name}: {e}")
            return []

    def new_gateway(self):
        from yemu.core.gateway_vm import GatewayVM

        return GatewayVM(self)

    async def vm_state(self, vm_name):
        return "running" if await self.is_running(vm_name) else "stopped"

    def guest_os(self, vm_name):
        return "windows" if (self._load(vm_name) or {}).get("os_type") == "windows" else "linux"

    def created(self, vm_name):
        try:
            st = self._vm_dir(vm_name).stat()
        except OSError:
            return None
        # when the VM's folder was made: st_ctime is that only on Windows (elsewhere: the last metadata change)
        made = getattr(st, "st_birthtime", None) or (st.st_ctime if os.name == "nt" else None)
        return datetime.fromtimestamp(made).date() if made else None

    async def verify_environment(self, vm_name):
        if not self.available():
            return False, "QEMU not found (install QEMU or set [qemu].bin_dir)"
        if self._load(vm_name) is None:
            return False, f"VM {vm_name} not found"
        return True, "OK"

    async def find_internet_facing_networks(self, vm_name):
        vm = self._load(vm_name)
        if vm and vm.get("network_mode") == "user":
            return ["QEMU user-mode NAT"]
        return []

    # --- lifecycle ---
    @staticmethod
    def _write_smbios(vm_dir, vm):
        """The extra SMBIOS structures (yemu/core/smbios.py), one file each, as -smbios file= takes them."""
        folder = vm_dir / "smbios"
        folder.mkdir(exist_ok=True)
        files = []
        for i, blob in enumerate(smbios.desktop(int(vm["ram_mb"]))):
            path = folder / f"{i:02d}.bin"
            path.write_bytes(blob)
            files.append(str(path))
        return files

    async def start_vm(self, vm_name, display=False, capture=None, cable=None):
        """cable: the gateway VM's socket (gateway_vm); the VM's network card then leads there and nowhere else."""
        vm = self._require(vm_name)
        if await self.is_running(vm_name):
            return True
        vm_dir = self._vm_dir(vm_name)
        state: dict[str, Any] = {
            "display": bool(display),
            "vnc_display": _free_vnc_display(),
            "capture": capture,
            "cable": cable,
        }
        if UNIX_SOCKETS:
            # mkdtemp: mode 0700, and a short path (unix socket paths max out near 100 bytes)
            state["socket_dir"] = sock = tempfile.mkdtemp(prefix="yemu-")
            state["qmp_path"], state["qga_path"] = f"{sock}/qmp", f"{sock}/qga"
            state["vnc_path"] = f"{sock}/vnc"  # only this user can reach it
        else:
            state["qmp_port"], state["qga_port"] = _free_port(), _free_port()
            # TCP only: on 127.0.0.1 with certificates for this start, so only this account can connect
            state["vnc_tls"] = str(vnc_tls.make(vm_dir / "vnc-tls"))
        # a restart after the guest rebooted keeps the relay's port: the run's relay is already listening for it
        state["relay_port"] = self._keep_relay.pop(vm_name, None) or _free_port()
        loadvm = self._loadvm.pop(vm_name, None)
        if loadvm and cable:  # its memory was saved on the other network: revert the disk alone and cold boot
            await self._run_tool(self.qemu_img, "snapshot", "-a", loadvm, vm["disk_path"])
            loadvm = None
        if loadvm:
            state["loadvm"] = loadvm
        if self.disguise:
            state["smbios_files"] = self._write_smbios(vm_dir, vm)
        self._resumed.discard(vm_name)
        cmd = self.build_command(vm, state)
        self.logger.info(f"Starting QEMU ({self.accel}): {' '.join(cmd)}")
        log = open(vm_dir / "qemu.log", "ab")
        kwargs: dict[str, Any] = {"stdout": log, "stderr": subprocess.STDOUT, "stdin": subprocess.DEVNULL}
        if sys.platform == "win32":
            kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW
        else:
            kwargs["start_new_session"] = True
        try:
            proc = subprocess.Popen(cmd, **kwargs)
        except OSError as e:
            self._clear_run(vm_name, state)
            self._notify_ui(f"Failed to launch QEMU: {e}", "CRITICAL")
            return False
        finally:
            log.close()
        state["pid"] = proc.pid
        (vm_dir / "run.json").write_text(json.dumps(state), encoding="utf-8")

        deadline = asyncio.get_running_loop().time() + 30
        while asyncio.get_running_loop().time() < deadline:
            if proc.poll() is not None:
                tail = (vm_dir / "qemu.log").read_text(encoding="utf-8", errors="replace")[-800:]
                self._clear_run(vm_name, state)
                if loadvm:  # the memory snapshot doesn't fit this QEMU or VM any more: revert the disk, cold boot
                    self.logger.warning(f"Restoring {vm_name}'s memory snapshot failed: {tail.strip()[-300:]}")
                    await self._run_tool(self.qemu_img, "snapshot", "-a", loadvm, vm["disk_path"])
                    return await self.start_vm(vm_name, display=display, capture=capture)
                self._notify_ui(f"QEMU exited during start: {tail.strip()}", "CRITICAL")
                return False
            try:
                # probe directly: is_running would drop run.json while QEMU is still opening the socket
                await QMP(*_endpoint(state, "qmp"), timeout=2).command("query-status")
                if loadvm:
                    self._resumed.add(vm_name)
                return True
            except (OSError, asyncio.TimeoutError, AgentError, json.JSONDecodeError):
                await asyncio.sleep(POLL)
        self._notify_ui("QEMU did not open its QMP socket in time.", "CRITICAL")
        self._kill(proc.pid)
        self._clear_run(vm_name, state)
        return False

    async def stop_vm(self, vm_name):
        state = self._run_state(vm_name)
        if not state:
            return True
        try:
            await QMP(*_endpoint(state, "qmp")).command("quit")
        except (OSError, asyncio.TimeoutError, AgentError, KeyError):
            pass
        if not await self._wait_stopped(vm_name, 10):
            self._kill(state.get("pid"))
            await asyncio.sleep(1)
        self._clear_run(vm_name, state)
        if state.get("capture"):  # a restart's capture the run didn't take in (it was still open then)
            for part in capture_parts(re.sub(r"\.part\d+$", "", state["capture"])):
                try:
                    os.remove(part)
                except OSError:
                    pass
        return True

    # --- clones: more than one analysis of a VM at a time ---
    supports_clones = True

    def _clone_name(self, vm_name, slot):
        return f"{vm_name}{CLONE_SUFFIX}{int(slot)}"

    async def _snapshot_stamp(self, disk, snapshot_name):
        """Identifies one snapshot: a snapshot taken again under the same name gets a new stamp."""
        info = json.loads(await self._run_tool(self.qemu_img, "info", "-U", "--output=json", disk))
        for s in info.get("snapshots", []):
            if s.get("name") == snapshot_name:
                return f"{s.get('date-sec', 0)}-{s.get('date-nsec', 0)}-{s.get('id', '')}"
        raise RuntimeError(f"snapshot '{snapshot_name}' not found")

    async def _base_image(self, vm, snapshot_name):
        """The snapshot exported to its own read-only qcow2, which clones' disks build on (made once per
        snapshot; a new snapshot gets a new file, so clones still running on the old one keep working)."""
        stamp = await self._snapshot_stamp(vm["disk_path"], snapshot_name)
        base = Path(vm["disk_path"]).with_name(f"base-{snapshot_name}-{stamp}.qcow2")
        async with self._export_lock:
            if base.is_file():
                return base
            self._notify_ui(f"Exporting snapshot '{snapshot_name}' for parallel runs (once per snapshot)...")
            part = base.with_name(f"{base.name}.{os.getpid()}.part")  # another process may export too
            part.unlink(missing_ok=True)
            # -U: the VM itself may be running an analysis; a snapshot's clusters don't change while it exists
            await self._run_tool(
                self.qemu_img, "convert", "-U", "-O", "qcow2", "-l", f"snapshot.name={snapshot_name}",
                vm["disk_path"], str(part), timeout=3600,
            )  # fmt: skip
            os.replace(part, base)
        for old in base.parent.glob(f"base-{snapshot_name}-*.qcow2"):
            if old != base:
                try:  # still open by a running clone on Windows: it goes next time
                    old.unlink()
                except OSError:
                    pass
        return base

    async def _new_overlay(self, clone, base):
        disk = Path(clone["disk_path"])
        disk.unlink(missing_ok=True)
        await self._run_tool(self.qemu_img, "create", "-q", "-f", "qcow2", "-b", str(base), "-F", "qcow2", str(disk))

    async def prepare_clone(self, vm_name, slot, snapshot_name="clean-baseline"):
        vm = self._require(vm_name)
        if vm.get("clone_of"):
            raise ValueError(f"{vm_name} is itself a clone")
        name = self._clone_name(vm_name, slot)
        existing = self._load(name)
        if existing is not None and existing.get("clone_of") != vm_name:
            raise RuntimeError(f"A VM named {name} already exists; rename it to run {vm_name} in parallel.")
        await self.stop_vm(name)  # left over from a run that was killed
        base = await self._base_image(vm, snapshot_name)
        media = ("iso_path", "cloud_init_path", "windows_auto_path", "virtio_win_path")
        clone = {k: v for k, v in vm.items() if k not in media}
        clone.update(
            name=name,
            clone_of=vm_name,
            disk_path=str(self._vm_dir(name) / "disk.qcow2"),
            # analysis clones never get the NAT network, whatever the VM was last switched to
            network_mode="none" if vm.get("network_mode") == "none" else "restricted",
        )
        self._save(name, clone)
        await self._new_overlay(clone, base)
        return name

    async def discard_clone(self, clone_name):
        vm = self._load(clone_name)
        if vm is None or not vm.get("clone_of"):
            return
        await self.stop_vm(clone_name)
        shutil.rmtree(self._vm_dir(clone_name), ignore_errors=True)

    def resumed(self, vm_name):
        return vm_name in self._resumed

    async def sync_clock(self, vm_name):
        try:
            async with self._agent(vm_name, timeout=10) as qga:
                await qga.execute("guest-set-time", {"time": time.time_ns()})
            return True
        except (OSError, asyncio.TimeoutError, AgentError, json.JSONDecodeError) as e:
            self.logger.info(f"Could not set {vm_name}'s clock: {e}")
            return False

    def saves_memory(self, vm):
        """WHPX can't save a running guest's RAM (no migration); KVM and TCG can."""
        return self.memory_snapshots and self.accel in ("kvm", "tcg") and not vm.get("clone_of")

    async def _memory_snapshot(self, disk, snapshot_name):
        """True when the disk's snapshot holds the guest's RAM too (taken with savevm)."""
        try:
            info = json.loads(await self._run_tool(self.qemu_img, "info", "-U", "--output=json", disk))
        except (RuntimeError, ValueError):
            return False
        return any(s.get("name") == snapshot_name and s.get("vm-state-size", 0) > 0 for s in info.get("snapshots", []))

    async def revert_to_snapshot(self, vm_name, snapshot_name="clean-baseline"):
        vm = self._require(vm_name)
        await self.stop_vm(vm_name)
        self._loadvm.pop(vm_name, None)
        if self.saves_memory(vm) and await self._memory_snapshot(vm["disk_path"], snapshot_name):
            self._loadvm[vm_name] = snapshot_name  # start_vm restores disk and RAM together (-loadvm)
            return True
        if vm.get("clone_of"):  # a fresh disk on the snapshot's export
            try:
                await self._new_overlay(vm, await self._base_image(self._require(vm["clone_of"]), snapshot_name))
                return True
            except RuntimeError as e:
                raise RuntimeError(f"Failed to revert to snapshot: {e}") from e
        try:
            await self._run_tool(self.qemu_img, "snapshot", "-a", snapshot_name, vm["disk_path"])
            return True
        except RuntimeError as e:
            raise RuntimeError(f"Failed to revert to snapshot: {e}") from e

    async def create_snapshot(self, vm_name, snapshot_name="clean-baseline", description="Clean state"):
        vm = self._require(vm_name)
        if (
            self.saves_memory(vm)
            and await self.is_running(vm_name)
            and await self._save_running(vm_name, snapshot_name)
        ):
            await self._graceful_stop(vm_name)
            return True
        # Disk snapshots need a quiesced, powered-off guest
        await self._graceful_stop(vm_name)
        try:
            if snapshot_name in self.list_snapshots(vm_name):
                await self._run_tool(self.qemu_img, "snapshot", "-d", snapshot_name, vm["disk_path"])
            await self._run_tool(self.qemu_img, "snapshot", "-c", snapshot_name, vm["disk_path"])
            return True
        except RuntimeError as e:
            self.logger.error(f"Failed to create snapshot: {e}")
            return False

    async def _save_running(self, vm_name, snapshot_name):
        """savevm: the disk and the running guest's RAM under one name, so a run starts the guest already up."""
        state = self._run_state(vm_name) or {}
        try:
            qmp = QMP(*_endpoint(state, "qmp"), timeout=600)
            out = await qmp.command("human-monitor-command", {"command-line": f"savevm {snapshot_name}"})
        except (OSError, asyncio.TimeoutError, AgentError, KeyError, json.JSONDecodeError) as e:
            self.logger.warning(f"savevm failed on {vm_name}: {e}")
            return False
        if isinstance(out, str) and out.strip():  # HMP reports errors as text
            self.logger.warning(f"savevm failed on {vm_name}: {out.strip()}")
            return False
        return await self._memory_snapshot(self._require(vm_name)["disk_path"], snapshot_name)

    def restarts_on_reboot(self, vm):
        """WHPX crashes ("Unexpected VP exit code 4") when a Windows guest reboots itself, so those VMs run with
        -no-reboot: QEMU exits instead, and the agent wait cold-starts them again."""
        return self.accel == "whpx" and vm.get("os_type") == "windows"

    async def wait_for_guest_agent(self, vm_name, timeout=300):
        self.logger.info(f"Waiting for guest agent on {vm_name} (timeout {timeout}s)...")
        state = self._run_state(vm_name) or {}
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while loop.time() < deadline:
            if not await self.is_running(vm_name):
                if self.restarts_on_reboot(self._load(vm_name) or {}):
                    self.logger.info(f"{vm_name} rebooted; starting it again")
                    capture = state.get("capture")
                    if capture:  # QEMU would start the file again: the rest goes into a part (join_capture)
                        base = re.sub(r"\.part\d+$", "", capture)
                        capture = f"{base}.part{len(capture_parts(base)) + 1}"
                    if state.get("relay_port"):
                        self._keep_relay[vm_name] = state["relay_port"]
                    if await self.start_vm(
                        vm_name, display=state.get("display", False), capture=capture, cable=state.get("cable")
                    ):
                        state = self._run_state(vm_name) or state
                        continue
                self.logger.warning(f"VM {vm_name} is not running")
                return False
            try:
                async with self._agent(vm_name, timeout=5) as qga:
                    await qga.ping()
                return True
            except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, AgentError, json.JSONDecodeError):
                await asyncio.sleep(1)
        self.logger.warning(f"Guest agent timeout for VM {vm_name}.")
        return False

    async def move_pointer(self, vm_name, x, y):
        state = self._run_state(vm_name)
        if not state:
            return False
        events = [{"type": "abs", "data": {"axis": axis, "value": int(v)}} for axis, v in (("x", x), ("y", y))]
        try:
            await QMP(*_endpoint(state, "qmp"), timeout=2).command("input-send-event", {"events": events})
            return True
        except (OSError, asyncio.TimeoutError, AgentError, KeyError, json.JSONDecodeError):
            return False

    async def click_pointer(self, vm_name, double=False):
        state = self._run_state(vm_name)
        if not state:
            return False
        qmp = QMP(*_endpoint(state, "qmp"), timeout=2)
        try:
            for n in range(2 if double else 1):
                if n:
                    await asyncio.sleep(0.12)  # well inside Windows' 500 ms double-click time
                for down in (True, False):
                    event = {"type": "btn", "data": {"down": down, "button": "left"}}
                    await qmp.command("input-send-event", {"events": [event]})
            return True
        except (OSError, asyncio.TimeoutError, AgentError, KeyError, json.JSONDecodeError):
            return False

    async def screenshot(self, vm_name, path):
        state = self._run_state(vm_name)
        if not state:
            return False
        try:
            # QEMU draws the PNG itself, on the host, from the display's framebuffer
            await QMP(*_endpoint(state, "qmp"), timeout=10).command(
                "screendump", {"filename": str(path), "format": "png"}
            )
        except (OSError, asyncio.TimeoutError, AgentError, KeyError, json.JSONDecodeError):
            return False
        return screenshots.is_png(path)

    async def dump_memory(self, vm_name, path, timeout=600):
        state = self._run_state(vm_name)
        if not state:
            return False
        qmp = QMP(*_endpoint(state, "qmp"), timeout=10)
        try:
            size = (await qmp.command("query-memory-size-summary") or {}).get("base-memory", 0)
            free = shutil.disk_usage(Path(path).parent).free
            if size and free < size + (1 << 30):
                raise MemoryDumpError(f"{free >> 20} MB free on the host; the guest's {size >> 20} MB need more")
            # QEMU writes the ELF core itself, on the host; detached, so QMP stays free to poll it
            await qmp.command("dump-guest-memory", {"paging": False, "protocol": f"file:{path}", "detach": True})
            deadline = asyncio.get_running_loop().time() + timeout
            while asyncio.get_running_loop().time() < deadline:
                status = await qmp.command("query-dump") or {}
                if status.get("status") == "completed":
                    return True
                if status.get("status") == "failed":
                    raise MemoryDumpError("QEMU could not write the dump")
                await asyncio.sleep(POLL)
        except (OSError, asyncio.TimeoutError, AgentError, KeyError, json.JSONDecodeError) as e:
            raise MemoryDumpError(f"QEMU: {str(e) or type(e).__name__}") from e
        raise MemoryDumpError(f"the dump took longer than {timeout} s")

    async def open_gui(self, vm_name):
        state = self._run_state(vm_name)
        if not state:
            self._notify_ui(f"VM {vm_name} is not running.", "CRITICAL")
            return False
        if state.get("display"):
            return True  # started with its own window
        if not state.get("vnc_path"):
            self._notify_ui(
                f"{vm_name} is running without a window, and its screen only opens in the YEMU app (VMs, Console). "
                "Stop it and start it with --console for a window.",
                "WARN",
            )
            return False
        address = f"unix:{state['vnc_path']}"
        for viewer in ("remote-viewer", "vncviewer", "tvnviewer", "gvncviewer"):
            exe = programs.which(viewer)
            if exe:
                target = f"vnc://{address}" if viewer == "remote-viewer" else address
                subprocess.Popen([exe, target])
                self._notify_ui(f"The VM's screen is at {address}.")
                return True
        self._notify_ui(f"No VNC viewer found. Connect one to {address} to see the VM.", "WARN")
        return True

    async def vnc_endpoint(self, vm_name):
        state = self._run_state(vm_name)
        if not state or state.get("display"):
            return None
        if state.get("vnc_path"):
            return {"path": state["vnc_path"]}
        if not state.get("vnc_tls"):
            return None  # started by an older YEMU
        return {"host": HOST, "port": 5900 + state["vnc_display"], "tls": state["vnc_tls"]}

    # --- guest I/O ---
    async def set_user_password(self, vm_name, user, password):
        args = {"username": user, "password": base64.b64encode(password.encode()).decode(), "crypted": False}
        try:
            async with self._agent(vm_name, timeout=30) as qga:
                await qga.execute("guest-set-user-password", args)
        except (OSError, asyncio.TimeoutError, AgentError, json.JSONDecodeError, ValueError) as e:
            raise GuestCommandError(f"guest agent failed: {str(e) or type(e).__name__}") from e

    async def run_command(self, vm_name, command, shell="/bin/sh", timeout=60):
        self.logger.info(f"Running command in {vm_name}: {command}")
        try:
            async with self._agent(vm_name, timeout=30, tries=3) as qga:
                code, out, err = await qga.exec(shell, shell_args(shell, command), timeout=timeout)
        except (OSError, asyncio.TimeoutError, AgentError, json.JSONDecodeError, ValueError) as e:
            # ValueError: a reply over the stream limit (copy large guest files with pull_file instead)
            raise GuestCommandError(f"guest agent failed: {str(e) or type(e).__name__}") from e
        if code is None:
            raise GuestCommandError(f"timed out after {timeout}s in the guest: {command[:80]}")
        return out

    async def inject_file_via_agent(self, vm_name, local_path, guest_path):
        try:
            async with self._agent(vm_name, timeout=30) as qga:
                await qga.write_file(guest_path, local_path)
            return True
        except (OSError, asyncio.TimeoutError, AgentError) as e:
            self.logger.error(f"inject_file_via_agent failed: {e}")
            return False

    async def inject_file(self, vm_name, local_path, guest_path):
        # No offline disk access without libguestfs; boot the guest and use the agent
        if not await self.is_running(vm_name):
            if not await self.start_vm(vm_name) or not await self.wait_for_guest_agent(vm_name):
                return False
        return await self.inject_file_via_agent(vm_name, local_path, guest_path)

    async def pull_file(self, vm_name, guest_path, local_path, max_bytes=None):
        try:
            async with self._agent(vm_name, timeout=30, tries=3) as qga:
                await qga.read_file(guest_path, local_path, max_bytes=max_bytes)
            return True
        except (OSError, asyncio.TimeoutError, AgentError) as e:
            self.logger.error(f"Pull failed: {e}")
            Path(local_path).unlink(missing_ok=True)
            return False

    # --- provisioning ---
    async def ensure_network(self, network_name="malware-analysis", nat=False):
        return True  # user-mode networking needs no host setup

    def vm_disk_path(self, vm_name):
        return str(self._vm_dir(vm_name) / "disk.qcow2")

    async def create_disk(self, disk_path, size_gb, backing_file=None):
        Path(disk_path).parent.mkdir(parents=True, exist_ok=True)
        cmd = [self.qemu_img, "create", "-f", "qcow2"]
        if backing_file:
            cmd += ["-b", str(Path(backing_file).resolve()), "-F", "qcow2"]
        cmd += [disk_path, f"{size_gb}G"]
        try:
            await self._run_tool(*cmd, timeout=60)
            return disk_path
        except RuntimeError as e:
            self.logger.error(f"Disk creation failed: {e}")
            return False

    async def define_vm(self, spec: VMSpec):
        if await self.is_running(spec.name):
            await self.stop_vm(spec.name)
        data = asdict(spec)
        data["network_mode"] = _network_mode(spec.network)
        data["mac"] = (self._load(spec.name) or {}).get("mac") or new_mac()  # redefining keeps the address
        self._save(spec.name, data)
        return True

    async def switch_network(self, vm_name, from_network, to_network):
        vm = self._require(vm_name)
        await self._graceful_stop(vm_name)
        vm["network"] = to_network
        vm["network_mode"] = _network_mode(to_network)
        # install media (cloud-init seed, Windows ISOs) are only needed on first boot
        for key in ("cloud_init_path", "iso_path", "windows_auto_path", "virtio_win_path"):
            vm[key] = None
        self._save(vm_name, vm)
        _remove_seeds(vm_name)  # the Windows answer file holds the password: don't leave it lying about
        return True

    async def delete_vm(self, vm_name):
        """False (and nothing removed) if there is no such VM."""
        if self._load(vm_name) is None:
            return False
        for name in os.listdir(self._root()):  # clones left behind by runs that were killed
            if name.startswith(vm_name + CLONE_SUFFIX) and (self._load(name) or {}).get("clone_of") == vm_name:
                await self.discard_clone(name)
        await self.stop_vm(vm_name)
        shutil.rmtree(self._vm_dir(vm_name), ignore_errors=True)
        _remove_seeds(vm_name)
        return True
