"""
The contract every hypervisor backend implements. The orchestrator and UI only talk
to this interface, so adding a backend (e.g. Hyper-V on Windows) means adding one
subclass and registering it in create_backend().
"""

import base64
import logging
import re
import sys
from abc import ABC, abstractmethod
from dataclasses import dataclass

PROVISION_NETWORK = "yemu-provision"
# VM names become folder and domain names: no separators, and no leading dot ("." and ".." are folders)
VM_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,63}")
VM_NAME_RULE = "Use letters, digits, '.', '_' or '-' for the VM name (up to 64, not starting with '.' or '-')."


def valid_vm_name(name):
    return bool(VM_NAME.fullmatch(name or ""))


class MemoryDumpError(RuntimeError):
    """The guest's memory could not be written out (no room on the host, or the hypervisor refused)."""


class GuestCommandError(RuntimeError):
    """A guest command could not be run, or did not finish in time; its output is unknown."""


POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"


def shell_args(shell, command):
    """argv after `shell` that runs `command`. PowerShell gets it base64-encoded, so no quoting can break it."""
    if shell.lower().endswith("powershell.exe"):
        return [
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
            base64.b64encode(command.encode("utf-16-le")).decode(),
        ]
    return ["/c" if shell.lower().endswith("cmd.exe") else "-c", command]


def lock_vm(vm_name):
    """An open file holding an exclusive OS lock on vm_name, or None if another run (any process) holds it.
    Closing the file, or the process exiting, releases it."""
    from yemu import paths

    f = open(paths.locks_dir() / (re.sub(r"[^A-Za-z0-9._-]", "_", vm_name) + ".lock"), "a+b")
    try:
        if sys.platform == "win32":
            import msvcrt

            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        return None
    return f


@dataclass
class VMSpec:
    """Backend-neutral VM definition; each backend renders it (libvirt XML, QEMU argv...)."""

    name: str
    disk_path: str
    ram_mb: int = 2048
    cpus: int = 2
    network: str = "malware-analysis"
    os_type: str = "linux"
    iso_path: str | None = None
    cloud_init_path: str | None = None
    virtio_win_path: str | None = None
    windows_auto_path: str | None = None


class VMBackend(ABC):
    name = "base"

    def __init__(self, ui_callback=None):
        self.logger = logging.getLogger(type(self).__module__)
        self.ui_callback = ui_callback

    def _notify_ui(self, msg, severity="INFO"):
        if self.ui_callback:
            self.ui_callback(msg, severity)
        else:  # nobody to tell: at least log it
            self.logger.log({"WARN": logging.WARNING, "CRITICAL": logging.ERROR}.get(severity, logging.INFO), msg)

    # --- inventory ---
    @abstractmethod
    def list_vms(self): ...

    @abstractmethod
    def list_snapshots(self, vm_name): ...

    async def vm_state(self, vm_name):
        """'running', 'stopped' or 'unknown'."""
        return "unknown"

    def guest_os(self, vm_name):
        """'linux' or 'windows': which analysis pipeline the VM's guest needs."""
        return "linux"

    def created(self, vm_name):
        """The day the VM was made, where the backend can tell (see vm_records), else None."""
        return None

    @abstractmethod
    async def verify_environment(self, vm_name):
        """Return (ok: bool, message: str)."""

    # True when a guest on this backend's NAT network can reach services on the host's loopback
    nat_reaches_host = False
    # True when reverting to a snapshot also brings back the network the VM had then: it's checked again
    snapshot_restores_network = False
    # True when new_gateway() gives a gateway VM for internet runs (gateway_vm.GatewayVM)
    supports_internet = False

    def new_gateway(self):
        raise NotImplementedError(f"{self.name} has no internet gateway")

    # True when start_vm(capture=path) records the guest's traffic on the host
    host_capture = False

    @abstractmethod
    async def find_internet_facing_networks(self, vm_name):
        """Return descriptions of interfaces that can reach the host LAN / internet."""

    # --- lifecycle ---
    @abstractmethod
    async def start_vm(self, vm_name, display=False, capture=None, cable=None):
        """display: show the VM's screen in a window, where the backend can open one itself.
        capture: a host path to write the guest's network traffic to (pcap), on backends with host_capture.
        cable: the gateway VM to connect the guest's network card to, and to nothing else (supports_internet)."""

    @abstractmethod
    async def stop_vm(self, vm_name): ...

    @abstractmethod
    async def revert_to_snapshot(self, vm_name, snapshot_name="clean-baseline"): ...

    @abstractmethod
    async def create_snapshot(self, vm_name, snapshot_name="clean-baseline", description="Clean state"): ...

    @abstractmethod
    async def wait_for_guest_agent(self, vm_name, timeout=300): ...

    async def move_pointer(self, vm_name, x, y):
        """Moves the guest's mouse to (x, y), each 0 to 32767 across the screen. False where it can't."""
        return False

    async def click_pointer(self, vm_name, double=False):
        """A left click (or a double-click) where the guest's pointer is. False where it can't."""
        return False

    async def screenshot(self, vm_name, path):
        """Saves a PNG of the guest's screen to path (a host file). False where it can't."""
        return False

    async def dump_memory(self, vm_name, path):
        """Writes the running guest's RAM to path (a host file, an ELF core Volatility reads). False where it can't;
        raises MemoryDumpError when it tried and failed."""
        return False

    # True when prepare_clone can run more analyses of one VM at a time ([analysis].parallel)
    supports_clones = False

    async def prepare_clone(self, vm_name, slot, snapshot_name="clean-baseline"):
        """A throwaway copy of vm_name in snapshot_name's state, for one run while vm_name is busy: its name."""
        raise NotImplementedError(f"the {self.name} backend can't run a VM more than once at a time")

    async def discard_clone(self, clone_name):
        """Stops a clone from prepare_clone and removes it."""
        return None

    @abstractmethod
    async def open_gui(self, vm_name): ...

    async def vnc_endpoint(self, vm_name):
        """Where the app can draw the VM's screen: {"path": unix socket}, {"fd": a connected socket, the caller's
        to close} or {"host", "port", "tls": folder of vnc_tls.make}; None when the backend or its display can't."""
        return None

    # --- guest I/O ---
    @abstractmethod
    async def run_command(self, vm_name, command, shell="/bin/sh", timeout=60):
        """The command's stdout. Raises GuestCommandError when the agent fails or the command times out."""

    @abstractmethod
    async def inject_file(self, vm_name, local_path, guest_path):
        """Copy a file into a (possibly stopped) guest."""

    def resumed(self, vm_name):
        """True when the VM's current run started from a memory snapshot (the guest was already up)."""
        return False

    async def sync_clock(self, vm_name):
        """Set the guest's clock to the host's through the guest agent; False when that failed."""
        return True

    @abstractmethod
    async def set_user_password(self, vm_name, user, password):
        """Give a guest account a new password through the guest agent (guest-set-user-password): no command line,
        so it's never in a log. Raises GuestCommandError."""

    async def inject_file_via_agent(self, vm_name, local_path, guest_path):
        """Copy a file into a running guest. Backends without a live channel fall back to inject_file."""
        return await self.inject_file(vm_name, local_path, guest_path)

    @abstractmethod
    async def pull_file(self, vm_name, guest_path, local_path, max_bytes=None):
        """Copy a guest file to the host; False (and no local file) on failure or when over max_bytes."""

    # --- provisioning ---
    @abstractmethod
    async def ensure_network(self, network_name="malware-analysis", nat=False): ...

    @abstractmethod
    async def create_disk(self, disk_path, size_gb, backing_file=None): ...

    @abstractmethod
    async def define_vm(self, spec):
        """Create or replace a VM from a VMSpec."""

    def vm_disk_path(self, vm_name):
        """Where provisioning should put this VM's disk."""
        from yemu import paths

        return str(paths.vm_storage_dir() / f"{vm_name}.qcow2")

    @abstractmethod
    async def switch_network(self, vm_name, from_network, to_network):
        """Re-attach a stopped VM's interfaces from one network to another."""


BACKENDS = ("auto", "libvirt", "qemu", "mock")


def create_backend(name="auto", ui_callback=None, config=None):
    """
    Build a backend by name. "auto" prefers libvirt (Linux), then standalone QEMU
    (Windows/Linux), then the mock backend, so the UI and CLI stay usable anywhere.
    """
    import os

    from yemu import config as yemu_config
    from yemu.core.qemu_backend import QemuBackend
    from yemu.core.vm_manager import MockVMManager, VMManager

    logger = logging.getLogger(__name__)
    config = config or yemu_config.load()
    if name == "mock":
        return MockVMManager(ui_callback=ui_callback)
    if name == "libvirt":
        return VMManager(ui_callback=ui_callback)
    if name == "qemu":
        return QemuBackend(ui_callback=ui_callback, config=config)
    if name != "auto":
        raise ValueError(f"Unknown VM backend '{name}'. Choose from: {', '.join(BACKENDS)}")

    reasons = []
    if os.name == "posix":
        backend = VMManager(ui_callback=ui_callback)
        try:
            backend._get_conn()
            return backend
        except Exception as e:
            reasons.append(f"libvirt: {e}")

    qemu = QemuBackend(ui_callback=ui_callback, config=config)
    if qemu.available():
        return qemu
    reasons.append("qemu: qemu-system-x86_64 / qemu-img not found")

    reason = "; ".join(reasons)
    logger.warning(f"No VM backend available ({reason}); using mock backend")
    if ui_callback:
        ui_callback(f"No VM backend available ({reason}). Running in Mock Mode.", "WARN")
    return MockVMManager(ui_callback=ui_callback)
