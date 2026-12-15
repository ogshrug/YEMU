"""
A small VNC (RFB 3.8) client for drawing a VM's screen in the app: Raw and CopyRect updates, desktop resizes,
pointer and key events. Nothing else: no clipboard (the guest's cut text is read and dropped) and no file transfer.
The connection is a private one (a unix socket, or a descriptor libvirt hands over) or mutual TLS (vnc_tls.py);
VNC's own password login isn't supported, because it needs DES.

The server is QEMU or libvirt on this machine, but what it draws is the guest's, so every size, rectangle and
length is checked before it's used: a message that doesn't fit ends the connection.
"""

import socket
import ssl
import struct

from yemu.core import vnc_tls

MAX_SIDE = 8192
MAX_NAME = 4096
MAX_CUT_TEXT = 1 << 20
RAW, COPY_RECT, DESKTOP_SIZE = 0, 1, -223
NO_AUTH, VENCRYPT = 1, 19  # security types
X509_NONE = 260  # VeNCrypt: TLS with certificates, then no login
# 32 bits a pixel, true colour, little endian, red at bit 16: bytes B G R X, which is QImage's Format_RGB32
PIXEL_FORMAT = struct.pack(">BBBBHHHBBB3x", 32, 24, 0, 1, 255, 255, 255, 16, 8, 0)


class RFBError(Exception):
    pass


def connect(endpoint, timeout=10):
    """A socket to {"path"} (unix), {"fd"} (already connected) or {"host", "port"}."""
    if "fd" in endpoint:
        s = socket.socket(fileno=endpoint["fd"])
        s.settimeout(timeout)
        return s
    if endpoint.get("path"):
        if not hasattr(socket, "AF_UNIX"):
            raise RFBError("unix sockets aren't available here")
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect(endpoint["path"])
        return s
    s = socket.create_connection((endpoint["host"], int(endpoint["port"])), timeout=timeout)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return s


class Client:
    def __init__(self, sock):
        self.sock = sock
        self.width = self.height = 0
        self.name = ""

    def _read(self, n):
        data = bytearray()
        while len(data) < n:
            chunk = self.sock.recv(min(n - len(data), 1 << 20))
            if not chunk:
                raise RFBError("the VM's screen closed the connection")
            data += chunk
        return bytes(data)

    def _size(self, w, h):
        if not (0 < w <= MAX_SIDE and 0 < h <= MAX_SIDE):
            raise RFBError(f"screen size {w}x{h} out of range")
        self.width, self.height = w, h

    def _start_tls(self, context):
        self._read(2)  # the server's highest VeNCrypt version: 0.2 is the one everything speaks
        self.sock.sendall(b"\0\2")
        if self._read(1)[0]:
            raise RFBError("the VM's screen refused VeNCrypt 0.2")
        count = self._read(1)[0]
        if X509_NONE not in struct.unpack(f">{count}I", self._read(4 * count)):
            raise RFBError("the VM's screen doesn't offer TLS with certificates")
        self.sock.sendall(struct.pack(">I", X509_NONE))
        if self._read(1)[0] != 1:
            raise RFBError("the VM's screen couldn't start TLS")
        try:
            self.sock = vnc_tls.TLSSocket(self.sock, context)
        except ssl.SSLError as e:
            raise RFBError(f"TLS to the VM's screen failed: {e.reason or e}") from e

    def handshake(self, tls=None):
        """tls: an ssl context (vnc_tls.client_context); with it, a server that doesn't do TLS is refused."""
        version = self._read(12)
        if not version.startswith(b"RFB 003."):
            raise RFBError("not a VNC server")
        self.sock.sendall(b"RFB 003.008\n")
        count = self._read(1)[0]
        if count == 0:
            (n,) = struct.unpack(">I", self._read(4))
            raise RFBError("refused: " + self._read(min(n, 300)).decode("latin-1", "replace"))
        types = self._read(count)
        if tls and VENCRYPT in types:
            self.sock.sendall(bytes([VENCRYPT]))
            self._start_tls(tls)
        elif NO_AUTH in types and not tls:
            self.sock.sendall(bytes([NO_AUTH]))
        else:
            raise RFBError(f"no usable security type in {list(types)}")
        (result,) = struct.unpack(">I", self._read(4))
        if result:
            raise RFBError("the VM's screen refused the connection")
        self.sock.sendall(b"\x01")  # shared: QEMU's own window or another viewer may stay connected
        w, h = struct.unpack(">HH", self._read(4))
        self._read(16)  # the server's pixel format: replaced below
        (n,) = struct.unpack(">I", self._read(4))
        if n > MAX_NAME:
            raise RFBError("server name too long")
        self.name = self._read(n).decode("utf-8", "replace")
        self._size(w, h)
        self.sock.sendall(b"\x00\x00\x00\x00" + PIXEL_FORMAT)
        encodings = (RAW, COPY_RECT, DESKTOP_SIZE)
        self.sock.sendall(struct.pack(f">BxH{len(encodings)}i", 2, len(encodings), *encodings))
        self.request(incremental=False)

    # --- client to server ---
    def request(self, incremental=True):
        self.sock.sendall(struct.pack(">BBHHHH", 3, int(incremental), 0, 0, self.width, self.height))

    def pointer(self, x, y, buttons):
        x = max(0, min(int(x), self.width - 1))
        y = max(0, min(int(y), self.height - 1))
        self.sock.sendall(struct.pack(">BBHH", 5, buttons & 0xFF, x, y))

    def key(self, keysym, down):
        self.sock.sendall(struct.pack(">BBxxI", 4, int(bool(down)), keysym & 0xFFFFFFFF))

    # --- server to client ---
    def read_update(self):
        """The next message, as a list of changes: ("resize", w, h), ("raw", x, y, w, h, bytes) or
        ("copy", x, y, w, h, src_x, src_y). Bells and the guest's clipboard come back as []."""
        kind = self._read(1)[0]
        if kind == 0:
            self._read(1)
            (count,) = struct.unpack(">H", self._read(2))
            return [self._rect() for _ in range(count)]
        if kind == 2:
            return []  # bell
        if kind == 3:
            self._read(3)
            (n,) = struct.unpack(">I", self._read(4))
            if n > MAX_CUT_TEXT:
                raise RFBError("clipboard text too long")
            self._read(n)  # the guest's clipboard: never used
            return []
        raise RFBError(f"unexpected message {kind}")

    def _rect(self):
        x, y, w, h, encoding = struct.unpack(">HHHHi", self._read(12))
        if encoding == DESKTOP_SIZE:
            self._size(w, h)
            return ("resize", w, h)
        if x + w > self.width or y + h > self.height:
            raise RFBError(f"rectangle {w}x{h}+{x}+{y} outside the {self.width}x{self.height} screen")
        if encoding == RAW:
            return ("raw", x, y, w, h, self._read(w * h * 4))
        if encoding == COPY_RECT:
            sx, sy = struct.unpack(">HH", self._read(4))
            if sx + w > self.width or sy + h > self.height:
                raise RFBError("copy source outside the screen")
            return ("copy", x, y, w, h, sx, sy)
        raise RFBError(f"unrequested encoding {encoding}")
