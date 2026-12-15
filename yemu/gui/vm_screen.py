"""The VM's screen inside the app: yemu/core/rfb.py's client on a thread of its own, drawn scaled to fit, with the
mouse and keyboard sent back. No clipboard and no file transfer."""

import socket
import threading

from PySide6.QtCore import QPoint, QRect, Qt, Signal
from PySide6.QtGui import QColor, QImage, QKeyEvent, QMouseEvent, QPainter, QWheelEvent
from PySide6.QtWidgets import QSizePolicy, QWidget

from yemu.core import rfb, vnc_tls

_K = Qt.Key
SPECIAL = {
    _K.Key_Backspace: 0xFF08, _K.Key_Tab: 0xFF09, _K.Key_Backtab: 0xFF09, _K.Key_Return: 0xFF0D,
    _K.Key_Enter: 0xFF8D, _K.Key_Escape: 0xFF1B, _K.Key_Delete: 0xFFFF, _K.Key_Home: 0xFF50, _K.Key_Left: 0xFF51,
    _K.Key_Up: 0xFF52, _K.Key_Right: 0xFF53, _K.Key_Down: 0xFF54, _K.Key_PageUp: 0xFF55, _K.Key_PageDown: 0xFF56,
    _K.Key_End: 0xFF57, _K.Key_Insert: 0xFF63, _K.Key_Shift: 0xFFE1, _K.Key_Control: 0xFFE3, _K.Key_Meta: 0xFFEB,
    _K.Key_Alt: 0xFFE9, _K.Key_AltGr: 0xFE03, _K.Key_CapsLock: 0xFFE5, _K.Key_Menu: 0xFF67, _K.Key_Print: 0xFF61,
    _K.Key_Super_L: 0xFFEB, _K.Key_Super_R: 0xFFEC, _K.Key_Space: 0x20,
    **{getattr(_K, f"Key_F{n}"): 0xFFBE + n - 1 for n in range(1, 13)},
}  # fmt: skip
CTRL_ALT_DEL = (0xFFE3, 0xFFE9, 0xFFFF)


def keysym(event):
    """X11 keysym for a Qt key event; 0 when there's none."""
    key = event.key()
    if key in SPECIAL:
        return SPECIAL[key]
    if _K.Key_A <= key <= _K.Key_Z and event.modifiers() & Qt.KeyboardModifier.ControlModifier:
        return ord(chr(key).lower())  # with Ctrl held, the text is a control character
    text = event.text()
    if text and ord(text[0]) >= 0x20:
        code = ord(text[0])
        return code if code < 0x100 else 0x01000000 + code
    return 0


class VmScreen(QWidget):
    changed = Signal(list)
    failed = Signal(str)
    connected = Signal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setMouseTracking(True)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.setMinimumSize(320, 200)
        self.image = QImage()
        self.client = None
        self._lock = threading.Lock()
        self._buttons = 0
        self._down: dict[int, int] = {}
        self.message = "The VM's screen appears here during an interactive session."
        self.changed.connect(self._apply)
        self.failed.connect(self._failed)

    # --- connection ---
    def open(self, endpoint):
        self.close_screen()
        self.message = "Connecting to the VM's screen..."
        self.update()
        threading.Thread(target=self._run, args=(endpoint,), daemon=True, name="vm-screen").start()

    def _run(self, endpoint):
        client, opened = None, False
        try:
            client = rfb.Client(rfb.connect(endpoint))
            tls = endpoint.get("tls")
            client.handshake(vnc_tls.client_context(tls) if tls else None)
            client.sock.settimeout(None)
            with self._lock:
                self.client = client
            opened = True
            self.changed.emit([("resize", client.width, client.height)])
            self.connected.emit(client.name)
            while True:
                changes = client.read_update()
                if changes:
                    self.changed.emit(changes)
                with self._lock:
                    if self.client is not client:
                        return
                    client.request()
        except (OSError, rfb.RFBError) as e:
            with self._lock:
                ours = self.client is client or not opened  # after close_screen, the error is our own doing
            if ours:
                self.failed.emit(str(e) or type(e).__name__)

    def close_screen(self):
        with self._lock:
            client, self.client = self.client, None
        if client:
            for end in (lambda: client.sock.shutdown(socket.SHUT_RDWR), client.sock.close):  # shutdown wakes the reader
                try:
                    end()
                except OSError:
                    pass
        self._down.clear()

    def _failed(self, why):
        self.message = f"The VM's screen closed: {why}"
        self.image = QImage()
        self.update()

    def _apply(self, changes):
        painter = None
        for change in changes:
            if change[0] == "resize":
                self.image = QImage(change[1], change[2], QImage.Format.Format_RGB32)
                self.image.fill(QColor(0, 0, 0))
                continue
            if self.image.isNull():
                continue
            painter = painter or QPainter(self.image)
            if change[0] == "raw":
                _, x, y, w, h, data = change
                painter.drawImage(x, y, QImage(data, w, h, w * 4, QImage.Format.Format_RGB32))
            elif change[0] == "copy":
                _, x, y, w, h, sx, sy = change
                painter.drawImage(x, y, self.image.copy(sx, sy, w, h))
        if painter:
            painter.end()
        self.update()

    # --- drawing ---
    def _target(self):
        if self.image.isNull():
            return QRect()
        size = self.image.size().scaled(self.size(), Qt.AspectRatioMode.KeepAspectRatio)
        return QRect(QPoint((self.width() - size.width()) // 2, (self.height() - size.height()) // 2), size)

    def paintEvent(self, event):
        p = QPainter(self)
        p.fillRect(self.rect(), QColor(0, 0, 0))
        if self.image.isNull():
            p.setPen(QColor(200, 200, 200))
            p.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter | Qt.TextFlag.TextWordWrap, self.message)
        else:
            p.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
            p.drawImage(self._target(), self.image)
        p.end()

    # --- input ---
    def _send(self, fn, *args):
        with self._lock:
            client = self.client
        if client:
            try:
                fn(client, *args)
            except OSError:
                pass

    def _point(self, pos):
        t = self._target()
        if t.isEmpty():
            return None
        x = (pos.x() - t.x()) * self.image.width() / max(1, t.width())
        y = (pos.y() - t.y()) * self.image.height() / max(1, t.height())
        return x, y

    def _mouse(self, event: QMouseEvent):
        point = self._point(event.position())
        if point is None:
            return
        b = event.buttons()
        self._buttons = (
            (1 if b & Qt.MouseButton.LeftButton else 0)
            | (2 if b & Qt.MouseButton.MiddleButton else 0)
            | (4 if b & Qt.MouseButton.RightButton else 0)
        )
        self._send(rfb.Client.pointer, *point, self._buttons)

    def mousePressEvent(self, event):
        self.setFocus()
        self._mouse(event)

    mouseReleaseEvent = mouseMoveEvent = _mouse

    def wheelEvent(self, event: QWheelEvent):
        point = self._point(event.position())
        if point is None:
            return
        wheel = 8 if event.angleDelta().y() > 0 else 16
        self._send(rfb.Client.pointer, *point, self._buttons | wheel)
        self._send(rfb.Client.pointer, *point, self._buttons)

    def keyPressEvent(self, event: QKeyEvent):
        sym = keysym(event)
        if sym:
            self._down[event.key()] = sym
            self._send(rfb.Client.key, sym, True)

    def keyReleaseEvent(self, event: QKeyEvent):
        if event.isAutoRepeat():
            return
        sym = self._down.pop(event.key(), 0) or keysym(event)
        if sym:
            self._send(rfb.Client.key, sym, False)

    def focusNextPrevChild(self, next_):
        return False  # Tab goes to the guest

    def focusOutEvent(self, event):
        for sym in self._down.values():  # nothing stays held in the guest
            self._send(rfb.Client.key, sym, False)
        self._down.clear()
        super().focusOutEvent(event)

    def ctrl_alt_del(self):
        for sym in CTRL_ALT_DEL:
            self._send(rfb.Client.key, sym, True)
        for sym in reversed(CTRL_ALT_DEL):
            self._send(rfb.Client.key, sym, False)
