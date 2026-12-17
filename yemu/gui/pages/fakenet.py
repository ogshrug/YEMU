import copy

from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QFormLayout,
    QGridLayout,
    QHBoxLayout,
    QLineEdit,
    QPlainTextEdit,
    QRadioButton,
    QScrollArea,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from yemu import config as yemu_config
from yemu.core import vpn
from yemu.gui.widgets import MessageBox, button, card, label, page_header, show_status

BANNER_PRESETS = {
    "SMTP (25)": (25, "220 mail.example.com ESMTP Postfix\r\n"),
    "FTP (21)": (21, "220 (vsFTPd 3.0.5)\r\n"),
    "POP3 (110)": (110, "+OK POP3 server ready\r\n"),
    "IMAP (143)": (143, "* OK IMAP4rev1 Service Ready\r\n"),
    "SSH (22)": (22, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n"),
    "IRC (6667)": (6667, ":irc.example.net NOTICE * :*** Looking up your hostname...\r\n"),
}


def _spin(lo, hi, suffix=""):
    s = QSpinBox()
    s.setButtonSymbols(QSpinBox.ButtonSymbols.NoButtons)
    s.setRange(lo, hi)
    s.setSuffix(suffix)
    return s


def _table(headers, height=150):
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.horizontalHeader().setStretchLastSection(True)
    t.verticalHeader().setVisible(False)
    t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    t.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    t.setMinimumHeight(height)
    return t


def _cell(t, row, col):
    item = t.item(row, col)
    return item.text().strip() if item else ""


def _set_row(t, row, values):
    for col, value in enumerate(values):
        t.setItem(row, col, QTableWidgetItem(str(value)))


def _escape(text):
    """Control characters as \\r, \\n, \\t, so a banner fits one table cell."""
    return text.replace("\\", "\\\\").replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")


def _unescape(text):
    out, i = [], 0
    while i < len(text):
        if text[i] == "\\" and i + 1 < len(text):
            out.append({"r": "\r", "n": "\n", "t": "\t", "\\": "\\"}.get(text[i + 1], "\\" + text[i + 1]))
            i += 2
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def _row_buttons(add_text, on_add, on_remove, *extra):
    row = QHBoxLayout()
    add = button(add_text, "plus")
    add.clicked.connect(on_add)
    remove = button("Remove", "trash")
    remove.clicked.connect(on_remove)
    row.addWidget(add)
    for widget in extra:
        row.addWidget(widget)
    row.addWidget(remove)
    row.addStretch(1)
    return row


class FakenetPage(QWidget):
    """Everything the in-guest fake internet answers: DNS, HTTP, TLS, banners and logging ([fakenet])."""

    def __init__(self, ctx, parent=None):
        super().__init__(parent)
        self.setObjectName("Page")
        self.ctx = ctx
        self.rule_bodies: list[str] = []
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        outer.addWidget(scroll)
        body = QWidget()
        body.setObjectName("Page")
        scroll.setWidget(body)
        root = QVBoxLayout(body)
        root.setContentsMargins(28, 24, 28, 24)
        root.setSpacing(16)
        root.addLayout(
            page_header(
                "Fake internet",
                "What a sample reaches when it goes online. Nothing leaves the VM: every answer comes from a "
                "small server inside the guest, and every request is logged. Windows guests answer the TCP ports "
                "listed below, or the common malware ports when every port is chosen.",
            )
        )
        grid = QGridLayout()
        grid.setHorizontalSpacing(16)
        grid.setVerticalSpacing(16)
        root.addLayout(grid)

        # Service
        s_card, sl = card()
        sl.addWidget(label("Service", "SectionTitle"))
        self.enabled = QCheckBox("Answer the sample's DNS and TCP with the fake internet")
        sl.addWidget(self.enabled)
        f = QFormLayout()
        self.answer_ip = QLineEdit()
        self.answer_ip.setPlaceholderText("203.0.113.1")
        self.unknown = QComboBox()
        self.unknown.addItem("Resolve to the answer address", "fake")
        self.unknown.addItem("NXDOMAIN (only names in the DNS list resolve)", "nxdomain")
        self.ttl = _spin(0, 86400, " s")
        self.read_timeout = _spin(1, 300, " s")
        self.capture = _spin(0, 4096, " bytes")
        self.max_log = _spin(1, 100, " MB")
        f.addRow("Answer address", self.answer_ip)
        f.addRow("Other names", self.unknown)
        f.addRow("DNS TTL", self.ttl)
        f.addRow("Wait for client data", self.read_timeout)
        f.addRow("Payload kept per request", self.capture)
        f.addRow("Largest request log", self.max_log)
        sl.addLayout(f)
        sl.addWidget(
            label(
                "Connections to the answer address (or any override address) count as the sample reaching "
                "out when it is scored. Use an address outside 127.0.0.0/8.",
                "Muted",
                wrap=True,
            )
        )
        sl.addStretch(1)
        grid.addWidget(s_card, 0, 0)

        # DNS overrides
        d_card, dl = card()
        dl.addWidget(label("DNS answers", "SectionTitle"))
        dl.addWidget(
            label(
                "First match wins. Names may use wildcards (*.evil.example, c2-??.net). "
                "Leave the address empty to answer NXDOMAIN, e.g. to test a sample's fallback domains.",
                "Muted",
                wrap=True,
            )
        )
        self.dns = _table(["Name", "Address"])  # the note above says what an empty one does
        self.dns.setColumnWidth(0, 240)
        dl.addWidget(self.dns, 1)
        dl.addLayout(
            _row_buttons(
                "Add name", lambda: self._add_row(self.dns, ["*.example.com", ""]), lambda: self._remove(self.dns)
            )
        )
        grid.addWidget(d_card, 0, 1)

        # HTTP
        h_card, hl = card()
        hl.addWidget(label("HTTP", "SectionTitle"))
        cols = QHBoxLayout()
        left = QVBoxLayout()
        left.addWidget(label("Default response", "Muted"))
        f = QFormLayout()
        self.status = _spin(100, 599)
        self.ctype = QLineEdit()
        self.headers = QPlainTextEdit()
        self.headers.setObjectName("Code")
        self.headers.setPlaceholderText("Server: nginx/1.24.0\nX-Powered-By: PHP/8.2")
        self.headers.setMaximumHeight(80)
        self.body = QPlainTextEdit()
        self.body.setObjectName("Code")
        self.body.setPlaceholderText("Response body (empty by default)")
        f.addRow("Status", self.status)
        f.addRow("Content type", self.ctype)
        f.addRow("Extra headers", self.headers)
        f.addRow("Body", self.body)
        left.addLayout(f)
        cols.addLayout(left, 1)
        cols.addSpacing(16)
        right = QVBoxLayout()
        right.addWidget(label("Rules (first match wins; host and path take wildcards)", "Muted", wrap=True))
        self.rules = _table(["Host", "Path", "Status", "Content type"], 130)
        self.rules.currentCellChanged.connect(self._rule_selected)
        for col, width in ((0, 150), (1, 140), (2, 70)):
            self.rules.setColumnWidth(col, width)
        right.addWidget(self.rules, 1)
        self.rule_body = QPlainTextEdit()
        self.rule_body.setObjectName("Code")
        self.rule_body.setPlaceholderText("Body of the selected rule")
        self.rule_body.setMaximumHeight(110)
        self.rule_body.textChanged.connect(self._rule_body_edited)
        right.addWidget(self.rule_body)
        up, down = button("Up"), button("Down")
        up.clicked.connect(lambda: self._move_rule(-1))
        down.clicked.connect(lambda: self._move_rule(1))
        right.addLayout(_row_buttons("Add rule", self._add_rule, self._remove_rule, up, down))
        cols.addLayout(right, 1)
        hl.addLayout(cols)
        grid.addWidget(h_card, 1, 0, 1, 2)

        # TCP + TLS
        t_card, tl = card()
        tl.addWidget(label("TCP and TLS", "SectionTitle"))
        self.all_ports = QRadioButton("Answer every TCP port")
        self.some_ports = QRadioButton("Only these ports (others fail to connect)")
        self.ports = QLineEdit()
        self.ports.setPlaceholderText("80, 443, 8080, 4444")
        self.some_ports.toggled.connect(self.ports.setEnabled)
        tl.addWidget(self.all_ports)
        tl.addWidget(self.some_ports)
        tl.addWidget(self.ports)
        f = QFormLayout()
        self.tls = QComboBox()
        self.tls.addItem("Decrypt: a certificate the guest trusts, then log the request", "decrypt")
        self.tls.addItem("Log the server name, then close", "close")
        self.tls.addItem("Log the server name, then hold the connection open", "hold")
        f.addRow("TLS", self.tls)
        self.unknown_ips = QComboBox()
        self.unknown_ips.addItem("Ask me during the run", "ask")
        self.unknown_ips.addItem("Answer them too", "answer")
        self.unknown_ips.addItem("Let them fail (still reported)", "fail")
        self.unknown_ips.setToolTip(
            "Windows guests: a sample that connects to an address it didn't look up (a hard-coded C2 IP). "
            "Linux guests always answer these."
        )
        f.addRow("Hard-coded IPs", self.unknown_ips)
        self.relay_proxy = QLineEdit()
        self.relay_proxy.setPlaceholderText("socks5://127.0.0.1:9050, http://host:port or direct")
        self.relay_proxy.setToolTip(
            "When you're asked about a hard-coded address, also offer to send that one connection to the real "
            "internet through this proxy (a VPN's SOCKS proxy, Tor...). Empty: never. Windows guests on QEMU."
        )
        f.addRow("Real internet via", self.relay_proxy)
        self.tor_proxy = QLineEdit()
        self.tor_proxy.setPlaceholderText("socks5://127.0.0.1:9050 (Tor Browser: 9150)")
        self.exit_proxy = QLineEdit()
        self.exit_proxy.setPlaceholderText("socks5://host:port or http://host:port")
        for field in (self.tor_proxy, self.exit_proxy):
            field.setToolTip("For a run you start with the real internet, on the Analyze page. Tor must be running.")
        f.addRow("Internet runs: Tor", self.tor_proxy)
        f.addRow("Internet runs: proxy", self.exit_proxy)
        self.exit_vpn = QComboBox()
        self.exit_vpn.setEditable(True)
        self.exit_vpn.setToolTip(
            "For a run you start with the real internet: your VPN's network adapter. The list shows the ones that are "
            "connected now. Every connection is tied to it, so nothing leaves the normal way if the VPN drops."
        )
        f.addRow("Internet runs: VPN", self.exit_vpn)
        tl.addLayout(f)
        tl.addStretch(1)
        grid.addWidget(t_card, 2, 0)

        b_card, bl = card()
        bl.addWidget(label("Banners", "SectionTitle"))
        bl.addWidget(
            label(
                "Sent as soon as a client connects to the port, for protocols where the server speaks "
                "first. Write line breaks as \\r\\n.",
                "Muted",
                wrap=True,
            )
        )
        self.banners = _table(["Port", "Banner"], 120)
        bl.addWidget(self.banners, 1)
        self.preset = QComboBox()
        self.preset.addItem("Add preset...")
        self.preset.addItems(list(BANNER_PRESETS))
        self.preset.activated.connect(self._add_preset)
        bl.addLayout(
            _row_buttons(
                "Add banner",
                lambda: self._add_row(self.banners, ["", ""]),
                lambda: self._remove(self.banners),
                self.preset,
            )
        )
        grid.addWidget(b_card, 2, 1)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)

        actions = QHBoxLayout()
        actions.addStretch(1)
        defaults = button("Restore defaults")
        defaults.clicked.connect(lambda: self.load(copy.deepcopy(yemu_config.DEFAULTS["fakenet"]), True))
        revert = button("Revert")
        revert.clicked.connect(lambda: self.load())
        save = button("Save", "save", "Primary")
        save.clicked.connect(self.save)
        actions.addWidget(defaults)
        actions.addWidget(revert)
        actions.addWidget(save)
        root.addLayout(actions)
        root.addStretch(1)
        ctx.config_changed.connect(lambda *_: self.load())
        self.load()

    # ------------------------------------------------------------------ load / collect
    def load(self, fcfg=None, enabled=None):
        f = fcfg or self.ctx.config["fakenet"]
        self.enabled.setChecked(self.ctx.config["network"]["fake_internet"] if enabled is None else enabled)
        self.answer_ip.setText(f["answer_ip"])
        self.tor_proxy.setText(self.ctx.config["internet"]["tor_proxy"])
        self.exit_proxy.setText(self.ctx.config["internet"]["proxy"])
        self.exit_vpn.clear()
        try:
            self.exit_vpn.addItems([a.name for a in vpn.candidates()])
        except OSError:
            pass  # the name can still be typed
        self.exit_vpn.setCurrentText(self.ctx.config["internet"]["vpn"])
        self.unknown.setCurrentIndex(max(0, self.unknown.findData(f["unknown_names"])))
        self.ttl.setValue(f["dns_ttl"])
        self.read_timeout.setValue(f["read_timeout"])
        self.capture.setValue(f["capture_bytes"])
        self.max_log.setValue(f["max_log_mb"])
        self._fill(self.dns, [[o["name"], o.get("ip", "")] for o in f["dns_overrides"]])
        self.status.setValue(f["http_status"])
        self.ctype.setText(f["http_content_type"])
        self.headers.setPlainText("\n".join(f["http_headers"]))
        self.body.setPlainText(f["http_body"])
        self.rule_bodies = [r.get("body", "") for r in f["http_rules"]]
        rows = [[r.get("host", "*"), r.get("path", "*"), r.get("status", 200), r.get("content_type", "")]
                for r in f["http_rules"]]  # fmt: skip
        self._fill(self.rules, rows)
        if rows:
            self.rules.setCurrentCell(0, 0)
        self._rule_selected(self.rules.currentRow())
        (self.some_ports if f["tcp_ports"] else self.all_ports).setChecked(True)
        self.ports.setText(", ".join(map(str, f["tcp_ports"])))
        self.ports.setEnabled(bool(f["tcp_ports"]))
        self.tls.setCurrentIndex(max(0, self.tls.findData(f["tls"])))
        self.unknown_ips.setCurrentIndex(max(0, self.unknown_ips.findData(f["unknown_ips"])))
        self.relay_proxy.setText(f["relay_proxy"])
        self._fill(self.banners, [[b["port"], _escape(b.get("text", ""))] for b in f["banners"]])

    def collect(self):
        """The [fakenet] table the form describes; ValueError names the field that can't be read."""

        def number(text, what):
            try:
                return int(text)
            except ValueError:
                raise ValueError(f"{what}: {text!r} is not a number") from None

        rules = []
        for row in range(self.rules.rowCount()):
            rules.append(
                {
                    "host": _cell(self.rules, row, 0) or "*",
                    "path": _cell(self.rules, row, 1) or "*",
                    "status": number(_cell(self.rules, row, 2) or "200", f"HTTP rule {row + 1} status"),
                    "content_type": _cell(self.rules, row, 3),
                    "body": self.rule_bodies[row],
                }
            )
        ports = []
        if self.some_ports.isChecked():
            ports = [number(p, "TCP ports") for p in self.ports.text().replace(",", " ").split()]
            if not ports:
                raise ValueError("TCP ports: list at least one port, or answer every port")
        return {
            "answer_ip": self.answer_ip.text().strip(),
            "unknown_names": self.unknown.currentData(),
            "dns_ttl": self.ttl.value(),
            "dns_overrides": [
                {"name": _cell(self.dns, r, 0).lower(), "ip": _cell(self.dns, r, 1)} for r in range(self.dns.rowCount())
            ],
            "tcp_ports": ports,
            "http_status": self.status.value(),
            "http_content_type": self.ctype.text().strip() or "text/html",
            "http_headers": [h.strip() for h in self.headers.toPlainText().splitlines() if h.strip()],
            "http_body": self.body.toPlainText(),
            "http_rules": rules,
            "tls": self.tls.currentData(),
            "unknown_ips": self.unknown_ips.currentData(),
            "relay_proxy": self.relay_proxy.text().strip(),
            "banners": [
                {
                    "port": number(_cell(self.banners, r, 0), f"banner {r + 1} port"),
                    "text": _unescape(_cell(self.banners, r, 1)),
                }
                for r in range(self.banners.rowCount())
            ],  # fmt: skip
            "read_timeout": self.read_timeout.value(),
            "capture_bytes": self.capture.value(),
            "max_log_mb": self.max_log.value(),
        }

    def save(self):
        if self.ctx.analysis_running:
            MessageBox.information(self, "YEMU", "Wait for the running analysis to finish before changing settings.")
            return
        try:
            fcfg = self.collect()
        except ValueError as e:
            MessageBox.warning(self, "YEMU", str(e))
            return
        exits = {
            **self.ctx.config["internet"],
            "tor_proxy": self.tor_proxy.text().strip(),
            "proxy": self.exit_proxy.text().strip(),
            "vpn": self.exit_vpn.currentText().strip(),
        }
        problem = yemu_config.fakenet_problem(fcfg) or yemu_config.internet_problem(exits)
        if problem:
            MessageBox.warning(self, "YEMU", f"Not saved: {problem}.")
            return
        c = copy.deepcopy(self.ctx.config)
        c["fakenet"] = fcfg
        c["internet"] = exits
        c["network"]["fake_internet"] = self.enabled.isChecked()
        path = yemu_config.save(c)
        self.ctx.reload_config()
        show_status(self, f"Fake internet settings saved to {path}", 6000)

    # ------------------------------------------------------------------ tables
    @staticmethod
    def _fill(table, rows):
        table.setRowCount(0)
        for values in rows:
            table.insertRow(table.rowCount())
            _set_row(table, table.rowCount() - 1, values)

    @staticmethod
    def _add_row(table, values):
        table.insertRow(table.rowCount())
        _set_row(table, table.rowCount() - 1, values)
        table.setCurrentCell(table.rowCount() - 1, 0)
        table.editItem(table.item(table.rowCount() - 1, 0))

    @staticmethod
    def _remove(table):
        if table.currentRow() >= 0:
            table.removeRow(table.currentRow())

    def _add_preset(self, index):
        if index > 0:
            port, text = BANNER_PRESETS[self.preset.itemText(index)]
            rows = [r for r in range(self.banners.rowCount()) if _cell(self.banners, r, 0) == str(port)]
            if rows:
                _set_row(self.banners, rows[0], [port, _escape(text)])
            else:
                self._add_row(self.banners, [port, _escape(text)])
        self.preset.setCurrentIndex(0)

    def _add_rule(self):
        self.rule_bodies.append("")
        self._add_row(self.rules, ["*", "/*", 200, "text/plain"])

    def _remove_rule(self):
        row = self.rules.currentRow()
        if row >= 0:
            del self.rule_bodies[row]
            self.rules.removeRow(row)
            self._rule_selected(self.rules.currentRow())

    def _move_rule(self, step):
        row, other = self.rules.currentRow(), self.rules.currentRow() + step
        if row < 0 or not 0 <= other < self.rules.rowCount():
            return
        a = [_cell(self.rules, row, c) for c in range(4)]
        b = [_cell(self.rules, other, c) for c in range(4)]
        _set_row(self.rules, row, b)
        _set_row(self.rules, other, a)
        self.rule_bodies[row], self.rule_bodies[other] = self.rule_bodies[other], self.rule_bodies[row]
        self.rules.setCurrentCell(other, 0)

    def _rule_selected(self, row, *_):
        self.rule_body.blockSignals(True)
        self.rule_body.setPlainText(self.rule_bodies[row] if 0 <= row < len(self.rule_bodies) else "")
        self.rule_body.setEnabled(0 <= row < len(self.rule_bodies))
        self.rule_body.blockSignals(False)

    def _rule_body_edited(self):
        row = self.rules.currentRow()
        if 0 <= row < len(self.rule_bodies):
            self.rule_bodies[row] = self.rule_body.toPlainText()
