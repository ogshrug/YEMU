"""
A VPN as the way out of an internet run: every connection is tied to the VPN's network adapter, so the system can't
send it another way. When the VPN drops, or never carried internet traffic, connections fail; they don't fall back
to the normal one.

The adapter is chosen by name ([internet].vpn), and a name proves nothing, so check() also compares the address the
internet sees through it with the one it sees through this computer's normal adapters.
"""

import asyncio
import ctypes
import os
import socket
import struct
import sys
from dataclasses import dataclass
from pathlib import Path

IP_UNICAST_IF = 31  # Windows: the adapter a socket sends through
SO_BINDTODEVICE = 25  # Linux: the same
WINDOWS_TUNNELS = (23, 53, 131)  # PPP, virtual (Wintun: WireGuard, OpenVPN, Tailscale) and tunnel adapters
LINUX_TUNNELS = (512, 65534)  # PPP, and no link layer at all (WireGuard, tun)
# virtual adapters that lead to this computer's own network, which Windows reports as Ethernet like some VPNs' (TAP)
NOT_VPNS = ("hyper-v", "vmware", "virtualbox", "multiplexor", "bridge", "bluetooth", "wan miniport", "loopback")


@dataclass(frozen=True)
class Adapter:
    name: str
    index: int
    address: str  # its IPv4 address; "" when it has none
    up: bool
    hardware: bool  # a network card
    tunnel: bool  # surely a tunnel, by its type
    gateway: bool = False  # the system can reach the internet through it
    description: str = ""

    def __str__(self):
        return f"VPN ({self.name})"


# --- the adapters of this computer ---
def _windows_adapters():
    if sys.platform != "win32":
        raise OSError("not Windows")
    from ctypes import wintypes

    class Link(ctypes.Structure):  # the start every address list item shares
        pass

    Link._fields_ = [
        ("length", wintypes.ULONG), ("flags", wintypes.DWORD), ("next", ctypes.POINTER(Link)),
        ("sockaddr", ctypes.c_void_p), ("sockaddr_length", ctypes.c_int),
    ]  # fmt: skip

    class Addresses(ctypes.Structure):  # IP_ADAPTER_ADDRESSES_LH, up to the gateways
        pass

    Addresses._fields_ = [
        ("length", wintypes.ULONG), ("index", wintypes.DWORD), ("next", ctypes.POINTER(Addresses)),
        ("guid", ctypes.c_char_p), ("unicast", ctypes.POINTER(Link)), ("anycast", ctypes.c_void_p),
        ("multicast", ctypes.c_void_p), ("dns", ctypes.c_void_p), ("suffix", ctypes.c_wchar_p),
        ("description", ctypes.c_wchar_p), ("name", ctypes.c_wchar_p), ("mac", ctypes.c_ubyte * 8),
        ("mac_length", wintypes.ULONG), ("flags", wintypes.ULONG), ("mtu", wintypes.ULONG),
        ("type", wintypes.DWORD), ("status", ctypes.c_int), ("index6", wintypes.DWORD),
        ("zones", wintypes.ULONG * 16), ("prefix", ctypes.c_void_p), ("send_speed", ctypes.c_uint64),
        ("receive_speed", ctypes.c_uint64), ("wins", ctypes.c_void_p), ("gateway", ctypes.POINTER(Link)),
    ]  # fmt: skip

    class Row(ctypes.Structure):  # MIB_IF_ROW2, up to the hardware flag; the rest is padding
        _fields_ = [
            ("luid", ctypes.c_uint64), ("index", wintypes.ULONG), ("guid", ctypes.c_ubyte * 16),
            ("alias", ctypes.c_wchar * 257), ("description", ctypes.c_wchar * 257), ("mac_length", wintypes.ULONG),
            ("mac", ctypes.c_ubyte * 32), ("permanent_mac", ctypes.c_ubyte * 32), ("mtu", wintypes.ULONG),
            ("type", wintypes.ULONG), ("tunnel", ctypes.c_int), ("media", ctypes.c_int), ("medium", ctypes.c_int),
            ("access", ctypes.c_int), ("direction", ctypes.c_int), ("flags", ctypes.c_ubyte),
            ("rest", ctypes.c_ubyte * 1024),
        ]  # fmt: skip

    def ipv4(link):
        while link:
            at = link.contents.sockaddr
            if at and ctypes.cast(at, ctypes.POINTER(ctypes.c_ushort))[0] == socket.AF_INET:
                return socket.inet_ntoa(ctypes.string_at(at + 4, 4))
            link = link.contents.next
        return ""

    api = ctypes.WinDLL("iphlpapi")
    size = wintypes.ULONG(1 << 15)
    for _ in range(4):  # the list can grow between two calls
        buffer = ctypes.create_string_buffer(size.value)
        # IPv4 only; without anycast, multicast and DNS servers, with gateways
        error = api.GetAdaptersAddresses(socket.AF_INET, 0x2 | 0x4 | 0x8 | 0x80, None, buffer, ctypes.byref(size))
        if error != 111:  # ERROR_BUFFER_OVERFLOW: size now says how much it takes
            break
    if error:
        raise OSError(f"the network adapters can't be listed (error {error})")
    found, item = [], ctypes.cast(buffer, ctypes.POINTER(Addresses))
    while item:
        a = item.contents
        row = Row(index=a.index)
        known = api.GetIfEntry2(ctypes.byref(row)) == 0
        found.append(
            Adapter(
                name=a.name or "", index=a.index, address=ipv4(a.unicast), up=a.status == 1,
                hardware=not known or bool(row.flags & 0b101),  # a card, or something with a connector
                tunnel=a.type in WINDOWS_TUNNELS, gateway=bool(ipv4(a.gateway)), description=a.description or "",
            )
        )  # fmt: skip
        item = a.next
    return found


def _linux_adapters(root="/sys/class/net", routes="/proc/net/route"):
    if sys.platform == "win32":
        raise OSError("not Linux")
    import fcntl

    gateways = set()
    for line in Path(routes).read_text(encoding="ascii").splitlines()[1:]:
        fields = line.split()
        if len(fields) > 7 and fields[1] == "00000000" and fields[7] == "00000000":
            gateways.add(fields[0])
    found = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for folder in sorted(Path(root).iterdir()):
            try:
                index = int((folder / "ifindex").read_text())
                kind = int((folder / "type").read_text())
                flags = int((folder / "flags").read_text(), 16)
            except (OSError, ValueError):
                continue  # not an adapter, or gone meanwhile
            try:
                request = struct.pack("256s", folder.name.encode()[:15])
                address = socket.inet_ntoa(fcntl.ioctl(s.fileno(), 0x8915, request)[20:24])  # SIOCGIFADDR
            except OSError:
                address = ""
            found.append(
                Adapter(
                    name=folder.name, index=index, address=address, up=bool(flags & 1),
                    hardware=(folder / "device").exists(), tunnel=kind in LINUX_TUNNELS,
                    gateway=folder.name in gateways,
                )
            )  # fmt: skip
    return found


def adapters():
    if sys.platform == "win32":
        return _windows_adapters()
    if sys.platform.startswith("linux"):
        return _linux_adapters()
    raise OSError("a VPN as the way out works on Windows and Linux only")


def could_be_vpn(adapter):
    if adapter.hardware or adapter.name == "lo":
        return False
    if adapter.tunnel:
        return True
    # a TAP adapter looks like a network card; on Linux so do bridges and containers' cables, so there it's refused
    return sys.platform == "win32" and not any(word in adapter.description.lower() for word in NOT_VPNS)


def candidates():
    """The adapters that are up and may be a VPN's."""
    return [a for a in adapters() if a.up and a.address and could_be_vpn(a)]


def find(name):
    """The VPN's adapter, ready to use. Raises OSError with a reason for the analyst."""
    adapter = next((a for a in adapters() if a.name == name), None)
    if adapter is None:
        raise OSError(f"there is no network adapter named {name!r}")
    if not could_be_vpn(adapter):
        raise OSError(f"{name!r} is not a VPN's adapter")
    if not adapter.up or not adapter.address:
        raise OSError(f"the VPN is not connected ({name})")
    return adapter


def alive(adapter):
    """Raises OSError when the adapter isn't the one the run started with any more."""
    now = find(adapter.name)
    if (now.index, now.address) != (adapter.index, adapter.address):
        raise OSError("the VPN reconnected")


# --- connections ---
def _tie(sock, adapter):
    if sys.platform == "win32":
        sock.setsockopt(socket.IPPROTO_IP, IP_UNICAST_IF, struct.pack("!I", adapter.index))
    else:
        sock.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, os.fsencode(adapter.name) + b"\0")
    sock.bind((adapter.address, 0))


async def dial(adapter, ip, port):
    """A connection to ip:port that can only leave through the adapter."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setblocking(False)
        _tie(sock, adapter)
        await asyncio.get_running_loop().sock_connect(sock, (ip, port))
        return await asyncio.open_connection(sock=sock)
    except BaseException:
        sock.close()
        raise


async def own_addresses(public_address):
    """The addresses the internet sees for this computer's own network cards (those with a way out), each asked
    through the card itself. OSError when the cards can't be listed."""
    cards = [a for a in adapters() if a.hardware and a.up and a.address and a.gateway]
    answers = await asyncio.gather(*(public_address(a) for a in cards), return_exceptions=True)
    return [a for a in answers if isinstance(a, str)]


async def check(adapter, public_address):
    """The address the internet sees through the adapter. public_address(adapter) asks for it. Raises OSError when
    the adapter leads out as this computer itself."""
    try:
        seen = await public_address(adapter)
    except (OSError, ValueError, asyncio.TimeoutError, asyncio.IncompleteReadError) as e:
        raise OSError(f"it carries no internet traffic ({e or 'no answer in time'})") from e
    own = await own_addresses(public_address)  # a VPN may block the normal way out: nothing to compare with
    if seen in own:
        raise OSError("the internet sees this computer's own address through it")
    if not own and not adapter.tunnel:
        raise OSError("YEMU can't tell whether it hides this computer's own address")
    return seen
