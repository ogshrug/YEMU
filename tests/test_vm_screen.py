import asyncio
import socket
import ssl
import struct
import subprocess
import threading
import time

import pytest

from yemu.core import rfb, vnc_tls
from yemu.core.qemu_backend import QemuBackend, _free_vnc_display
from yemu.core.qemu_tools import find_binary
from yemu.core.vm_manager import vnc_index
from yemu.core.vm_provisioner import VMProvisioner


def _server_init(w=64, h=48, name=b"guest"):
    return struct.pack(">HH", w, h) + b"\0" * 16 + struct.pack(">I", len(name)) + name


def _update(*rects):
    return b"\0\0" + struct.pack(">H", len(rects)) + b"".join(rects)


def _rect(x, y, w, h, enc, body=b""):
    return struct.pack(">HHHHi", x, y, w, h, enc) + body


def _serve(script, tls=None):
    """A VNC server that sends `script` after the handshake; returns (client socket, bytes the client sent).
    tls: an ssl context; the server then offers VeNCrypt with certificates only, as QEMU does."""
    client, server = socket.socketpair()
    received = bytearray()

    def run():
        conn = server
        try:
            conn.sendall(b"RFB 003.008\n")
            received.extend(conn.recv(12))
            conn.sendall(b"\x01\x13" if tls else b"\x01\x01")
            received.extend(conn.recv(1))
            if tls:
                conn.sendall(b"\0\2")
                assert conn.recv(2) == b"\0\2"
                conn.sendall(b"\0\1" + struct.pack(">I", rfb.X509_NONE))
                assert conn.recv(4) == struct.pack(">I", rfb.X509_NONE)
                conn.sendall(b"\1")
                conn = tls.wrap_socket(conn, server_side=True)
            conn.sendall(struct.pack(">I", 0))
            received.extend(conn.recv(1))
            conn.sendall(_server_init())
            conn.sendall(script)
            conn.settimeout(1)
            while chunk := conn.recv(4096):
                received.extend(chunk)
        except OSError:
            pass
        finally:
            conn.close()

    threading.Thread(target=run, daemon=True).start()
    client.settimeout(5)
    return client, received


def _server_context(folder):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(folder / "server-cert.pem"), str(folder / "server-key.pem"))
    ctx.load_verify_locations(cafile=str(folder / "ca-cert.pem"))
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def test_handshake_draws_raw_and_copy_rects():
    pixels = bytes([1, 2, 3, 0]) * 4
    script = _update(_rect(2, 3, 2, 2, rfb.RAW, pixels), _rect(10, 10, 2, 2, rfb.COPY_RECT, struct.pack(">HH", 2, 3)))
    sock, _ = _serve(script)
    c = rfb.Client(sock)
    c.handshake()
    assert (c.width, c.height, c.name) == (64, 48, "guest")
    assert c.read_update() == [("raw", 2, 3, 2, 2, pixels), ("copy", 10, 10, 2, 2, 2, 3)]
    sock.close()


@pytest.mark.parametrize(
    "rect",
    [
        _rect(60, 0, 8, 1, rfb.RAW, b"\0" * 32),  # past the right edge
        _rect(0, 47, 1, 2, rfb.RAW, b"\0" * 8),  # past the bottom
        _rect(0, 0, 4, 4, rfb.COPY_RECT, struct.pack(">HH", 62, 0)),  # copy from outside
        _rect(0, 0, 0, 0, rfb.DESKTOP_SIZE),  # empty screen
        _rect(0, 0, 9000, 10, rfb.DESKTOP_SIZE),  # too big
        _rect(0, 0, 1, 1, 7),  # an encoding we never asked for (Tight)
    ],
)
def test_hostile_rectangles_end_the_connection(rect):
    sock, _ = _serve(_update(rect))
    c = rfb.Client(sock)
    c.handshake()
    with pytest.raises(rfb.RFBError):
        c.read_update()
    sock.close()


def test_resize_then_clipboard_is_dropped():
    cut = b"\x03\0\0\0" + struct.pack(">I", 5) + b"hello"
    sock, _ = _serve(_update(_rect(0, 0, 800, 600, rfb.DESKTOP_SIZE)) + cut + b"\x02")
    c = rfb.Client(sock)
    c.handshake()
    assert c.read_update() == [("resize", 800, 600)] and (c.width, c.height) == (800, 600)
    assert c.read_update() == [] and c.read_update() == []
    sock.close()


def test_huge_clipboard_and_server_name_are_refused():
    sock, _ = _serve(b"\x03\0\0\0" + struct.pack(">I", 1 << 30))
    c = rfb.Client(sock)
    c.handshake()
    with pytest.raises(rfb.RFBError, match="clipboard"):
        c.read_update()
    sock.close()


def test_pointer_is_clamped_and_keys_sent():
    sock, received = _serve(b"")
    c = rfb.Client(sock)
    c.handshake()
    c.pointer(500, -3, 1)
    c.key(0xFF0D, True)
    sock.close()
    pointer, key = struct.pack(">BBHH", 5, 1, 63, 0), struct.pack(">BBxxI", 4, 1, 0xFF0D)
    for _ in range(100):  # the handshake's last bytes may still be arriving: wait for the key event itself
        if bytes(received).endswith(key):
            break
        threading.Event().wait(0.05)
    assert bytes(received).endswith(pointer + key)


def test_only_raw_copyrect_and_resize_are_asked_for():
    sock, received = _serve(b"")
    rfb.Client(sock).handshake()
    sock.close()
    threading.Event().wait(0.2)
    data = bytes(received)
    assert data[:12] == b"RFB 003.008\n"
    at = data.index(b"\x02\x00\x00\x03")
    assert struct.unpack(">3i", data[at + 4 : at + 16]) == (rfb.RAW, rfb.COPY_RECT, rfb.DESKTOP_SIZE)


def test_tls_screen_is_drawn_while_input_is_sent(tmp_path):
    folder = vnc_tls.make(tmp_path / "tls")
    pixels = bytes(range(256)) * 12  # 32 x 24
    sock, received = _serve(_update(_rect(0, 0, 32, 24, rfb.RAW, pixels)) * 200, tls=_server_context(folder))
    c = rfb.Client(sock)
    c.handshake(vnc_tls.client_context(folder))
    sender = threading.Thread(target=lambda: [c.pointer(i % 64, 5, 0) for i in range(500)])
    sender.start()  # the app writes on the UI thread while another one reads
    for _ in range(200):
        assert c.read_update() == [("raw", 0, 0, 32, 24, pixels)]
    sender.join()
    c.key(0xFF0D, True)
    end = struct.pack(">BBxxI", 4, 1, 0xFF0D)
    for _ in range(100):
        if bytes(received).endswith(end):
            break
        time.sleep(0.05)
    assert bytes(received).endswith(end)
    sock.close()


def test_a_write_that_waits_does_not_stop_the_tls_reader(tmp_path):
    folder = vnc_tls.make(tmp_path / "tls")
    ours, theirs = socket.socketpair()
    peer = []

    def serve():
        conn = _server_context(folder).wrap_socket(theirs, server_side=True)
        peer.append(conn)
        conn.sendall(b"drawn")  # and it never reads

    threading.Thread(target=serve, daemon=True).start()
    ours.settimeout(10)
    tls = vnc_tls.TLSSocket(ours, vnc_tls.client_context(folder))
    waiting, real = threading.Event(), ours.sendall

    class Full:  # a socket whose send buffer is full
        recv = staticmethod(ours.recv)

        @staticmethod
        def sendall(data):
            waiting.set()
            release.wait(10)
            real(data)

    release = threading.Event()
    tls.sock = Full
    writer = threading.Thread(target=tls.sendall, args=(b"key",))
    writer.start()
    assert waiting.wait(5)
    got = []
    reader = threading.Thread(target=lambda: got.append(tls.recv(5)), daemon=True)
    reader.start()
    reader.join(5)
    release.set()
    writer.join(5)
    assert got == [b"drawn"] and peer[0].recv(10) == b"key"
    ours.close()
    peer[0].close()


def test_tls_refuses_another_starts_certificates(tmp_path):
    mine, other = vnc_tls.make(tmp_path / "a"), vnc_tls.make(tmp_path / "b")
    sock, _ = _serve(b"", tls=_server_context(other))  # a server that isn't this VM
    with pytest.raises(rfb.RFBError, match="TLS"):
        rfb.Client(sock).handshake(vnc_tls.client_context(mine))
    sock.close()
    sock, _ = _serve(b"")  # one that offers no TLS at all
    with pytest.raises(rfb.RFBError, match="no usable security type"):
        rfb.Client(sock).handshake(vnc_tls.client_context(mine))
    sock.close()
    vnc_tls.remove(mine)
    assert not mine.exists()


def test_tls_folder_keeps_no_ca_key(tmp_path):
    folder = vnc_tls.make(tmp_path / "tls")
    names = {"ca-cert.pem", "server-cert.pem", "server-key.pem", "client-cert.pem", "client-key.pem"}
    assert {p.name for p in folder.iterdir()} == names
    before = (folder / "client-key.pem").read_bytes()
    assert (vnc_tls.make(folder) / "client-key.pem").read_bytes() != before  # new ones for every start


def test_real_qemu_only_lets_our_certificate_in(tmp_path):
    qemu = find_binary("qemu-system-x86_64")
    if not qemu:
        pytest.skip("QEMU isn't installed")
    folder, display = vnc_tls.make(tmp_path / "tls"), _free_vnc_display()
    creds = f"tls-creds-x509,id=vnctls,dir={folder},endpoint=server,verify-peer=on"
    proc = subprocess.Popen(
        [qemu, "-machine", "q35", "-accel", "tcg", "-m", "64", "-display", "none", "-nic", "none", "-S",
         "-object", creds, "-vnc", f"127.0.0.1:{display},tls-creds=vnctls"],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )  # fmt: skip
    endpoint = {"host": "127.0.0.1", "port": 5900 + display}

    def connect():
        for _ in range(100):
            try:
                return rfb.Client(rfb.connect(endpoint))
            except OSError:
                time.sleep(0.1)
        raise AssertionError("QEMU's VNC server never opened")

    try:
        c = connect()
        c.handshake(vnc_tls.client_context(folder))
        assert c.width >= 64 and c.read_update()
        c.sock.close()
        with pytest.raises(rfb.RFBError):  # without TLS
            connect().handshake()
        stranger = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # trusts the server, has no certificate of its own
        stranger.load_verify_locations(cafile=str(folder / "ca-cert.pem"))
        with pytest.raises((rfb.RFBError, OSError)):
            connect().handshake(stranger)
    finally:
        proc.kill()
        proc.wait()


def test_qemu_vnc_is_a_unix_socket_or_needs_our_certificate():
    b = QemuBackend(config={"qemu": {"bin_dir": "", "accel": "tcg", "extra_args": []}})
    b.qemu_system = "qemu-system-x86_64"
    vm = {"name": "t", "ram_mb": 512, "cpus": 1, "disk_path": "d.qcow2", "network_mode": "restricted"}
    tcp = b.build_command(vm, {"qmp_port": 1, "qga_port": 2, "vnc_display": 7, "vnc_tls": "C:\\a,b\\vnc-tls"})
    assert tcp[tcp.index("-vnc") + 1] == "127.0.0.1:7,tls-creds=vnctls"
    creds = next(a for a in tcp if a.startswith("tls-creds-x509"))
    assert "dir=C:\\a,,b\\vnc-tls," in creds and creds.endswith("endpoint=server,verify-peer=on")
    unix = b.build_command(vm, {"qmp_path": "/r/qmp", "qga_path": "/r/qga", "vnc_path": "/r/vnc", "vnc_display": 7})
    assert unix[unix.index("-vnc") + 1] == "unix:/r/vnc" and not any("tls-creds" in a for a in unix)


def test_the_endpoint_follows_how_the_vm_was_started(monkeypatch):
    b = QemuBackend(config={"qemu": {"bin_dir": "", "accel": "tcg", "extra_args": []}})

    def endpoint(state):
        monkeypatch.setattr(b, "_run_state", lambda name: state)
        return asyncio.run(b.vnc_endpoint("t"))

    assert endpoint(None) is None and endpoint({"display": True, "vnc_path": "/r/vnc"}) is None
    assert endpoint({"vnc_path": "/r/vnc"}) == {"path": "/r/vnc"}
    assert endpoint({"vnc_display": 7, "vnc_tls": "d"}) == {"host": "127.0.0.1", "port": 5907, "tls": "d"}
    assert endpoint({"vnc_display": 7}) is None  # started by an older YEMU, without certificates


def test_libvirt_vnc_has_no_listener():
    def xml(graphics):
        return f"<domain><devices>{graphics}</devices></domain>"

    assert vnc_index(xml("<graphics type='spice' port='5900'/>")) is None
    assert vnc_index(xml("<graphics type='spice'/><graphics type='vnc'/>")) == 1
    ours = VMProvisioner.get_libvirt_xml("t", disk_path="/d.qcow2")
    assert vnc_index(ours) == 1 and "<graphics type='vnc'><listen type='none'/></graphics>" in ours


def test_a_connected_descriptor_is_used_as_it_is():
    a, b = socket.socketpair()
    s = rfb.connect({"fd": a.detach()})
    s.sendall(b"hi")
    assert b.recv(2) == b"hi"
    s.close()
    b.close()


@pytest.fixture
def qapp():
    from PySide6.QtWidgets import QApplication

    return QApplication.instance() or QApplication([])


def test_screen_widget_draws_and_sends_input(qapp):
    from PySide6.QtCore import QEvent, QPointF, Qt
    from PySide6.QtGui import QFocusEvent, QKeyEvent, QMouseEvent

    from yemu.gui.vm_screen import VmScreen, keysym

    pixels = bytes([0, 0, 255, 0]) * 4  # B G R X: red
    client, received = _serve(_update(_rect(0, 0, 2, 2, rfb.RAW, pixels)))
    w = VmScreen()
    w.resize(640, 480)
    c = rfb.Client(client)
    c.handshake()
    w.client = c
    w._apply([("resize", c.width, c.height)])
    w._apply(c.read_update())
    assert w.image.size().width() == 64 and w.image.pixelColor(1, 1).red() == 255
    assert w.image.pixelColor(5, 5).red() == 0
    # a click in the middle of the widget lands in the middle of the 64x48 screen
    t = w._target()
    centre = QPointF(t.center().x(), t.center().y())
    press = QMouseEvent(
        QEvent.Type.MouseButtonPress, centre, centre, Qt.MouseButton.LeftButton, Qt.MouseButton.LeftButton,
        Qt.KeyboardModifier.NoModifier,
    )  # fmt: skip
    x, y = w._point(press.position())
    assert abs(x - 32) <= 1 and abs(y - 24) <= 1
    w.mousePressEvent(press)
    enter = QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_Return, Qt.KeyboardModifier.NoModifier, "\r")
    assert keysym(enter) == 0xFF0D
    assert keysym(QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_A, Qt.KeyboardModifier.NoModifier, "a")) == ord("a")
    ctrl_c = QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_C, Qt.KeyboardModifier.ControlModifier, "\x03")
    assert keysym(ctrl_c) == ord("c")
    w.keyPressEvent(enter)
    w.focusOutEvent(QFocusEvent(QEvent.Type.FocusOut))  # releases the held key
    w.close_screen()
    threading.Event().wait(0.3)
    data = bytes(received)
    assert struct.pack(">BBxxI", 4, 1, 0xFF0D) in data and struct.pack(">BBxxI", 4, 0, 0xFF0D) in data
    assert data.count(b"\x05\x01") >= 1  # the left button went down
