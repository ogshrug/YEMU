import contextlib
import copy
import io
from argparse import Namespace

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QAbstractItemView,
    QBoxLayout,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QGridLayout,
    QHBoxLayout,
    QLineEdit,
    QListWidget,
    QMessageBox,
    QPlainTextEdit,
    QScrollArea,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from yemu import __version__, paths
from yemu import config as yemu_config
from yemu.core import openers
from yemu.core.updates import REPO_URL
from yemu.core.vm_backend import BACKENDS
from yemu.core.yara_sync import RuleSyncError, describe_source, syncs_from_config
from yemu.gui import theme
from yemu.gui.widgets import BrandLogo, MessageBox, PathLabel, button, card, label, page_header, show_status

RULE_SOURCES = [
    ("YARA Forge core (recommended)", "forge:core"),
    ("YARA Forge extended", "forge:extended"),
    ("YARA Forge full (most false positives)", "forge:full"),
    ("Custom GitHub repository", "repo"),
]


def _size(n):
    return f"{n / 2**30:.1f} GB" if n >= 2**30 else f"{max(1, round(n / 2**20))} MB"


def _spin(lo, hi, suffix=""):
    s = QSpinBox()
    s.setButtonSymbols(
        QSpinBox.ButtonSymbols.NoButtons
    )  # arrows render poorly under the stylesheet; wheel/keys still work
    s.setRange(lo, hi)
    if suffix:
        s.setSuffix(suffix)
    return s


class SettingsPage(QWidget):
    def __init__(self, ctx, parent=None):
        super().__init__(parent)
        self.setObjectName("Page")
        self.ctx = ctx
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
        root.addLayout(page_header("Settings", f"Saved to {paths.config_file()}"))

        self._cards: list = []  # (card, spans both columns) in reading order; placed by _place_cards
        self._columns = 0
        grid = self.grid = QGridLayout()
        grid.setHorizontalSpacing(16)
        grid.setVerticalSpacing(16)
        root.addLayout(grid)

        # VM
        vm_card, vl = card()
        vl.addWidget(label("Virtual machines", "SectionTitle"))
        f = QFormLayout()
        self.backend = QComboBox()
        self.backend.addItems(BACKENDS)
        self.default_vm = QLineEdit()
        self.default_snap = QLineEdit()
        self.agent_timeout = _spin(30, 3600, " s")
        self.exec_wait = _spin(0, 3600, " s")
        self.timeout = _spin(60, 86400, " s")
        self.max_sample = _spin(0, 1 << 20, " MB")
        self.max_sample.setSpecialValueText("No limit")
        f.addRow("Backend", self.backend)
        f.addRow("Default VM", self.default_vm)
        f.addRow("Default snapshot", self.default_snap)
        f.addRow("Guest agent timeout", self.agent_timeout)
        f.addRow("Run sample for up to", self.exec_wait)
        f.addRow("Analysis time limit", self.timeout)
        f.addRow("Largest sample", self.max_sample)
        vl.addLayout(f)
        self.defender = QCheckBox("Windows guests: Defender real-time protection on")
        self.defender_scan = QCheckBox("Windows guests: Defender scans the sample (it may quarantine it)")
        for box in (self.defender, self.defender_scan):
            box.setToolTip(
                "Off by default, so Defender can't remove the sample before it runs. Turn them on to see how the "
                "sample behaves against an active Defender; its detections are added to the report. Real-time "
                "protection only turns off if Tamper Protection is off in the VM (Windows Security)."
            )
            vl.addWidget(box)
        self.reboot = QCheckBox("Windows guests: restart Windows once after the sample's wait")
        self.reboot.setToolTip(
            "Shows what the sample left to start at logon (Run keys, the startup folder, scheduled tasks): YEMU "
            "restarts the VM, picks monitoring up again after the logon and watches for two more minutes. Runs take "
            "a few minutes longer."
        )
        vl.addWidget(self.reboot)
        vl.addStretch(1)
        self._cards.append((vm_card, False))

        # what opens a file type in the guest ([[analysis.openers]])
        o_card, ol = card()
        ol.addWidget(label("Open files with", "SectionTitle"))
        ol.addWidget(
            label(
                "A program that opens a file type in the guest, in place of running the sample (Linux) or its usual "
                "program (Windows). {file} in the arguments is the sample; it goes at the end if left out.",
                "Muted",
                wrap=True,
            )
        )
        self.openers = QTableWidget(0, 4)
        self.openers.setHorizontalHeaderLabels(["Type", "Guest", "Program", "Arguments"])
        self.openers.horizontalHeader().setStretchLastSection(True)
        self.openers.verticalHeader().setVisible(False)
        self.openers.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.openers.setMinimumHeight(140)
        for col, width in ((0, 90), (1, 110), (2, 320)):
            self.openers.setColumnWidth(col, width)
        ol.addWidget(self.openers, 1)
        row = QHBoxLayout()
        add = button("Add type", "plus")
        add.clicked.connect(lambda: self._add_opener({"ext": ".pdf", "os": "linux", "program": "", "args": "{file}"}))
        remove = button("Remove", "trash")
        remove.clicked.connect(lambda: self.openers.removeRow(self.openers.currentRow()))
        row.addWidget(add)
        row.addWidget(remove)
        row.addStretch(1)
        ol.addLayout(row)

        # QEMU
        q_card, ql = card()
        ql.addWidget(label("QEMU backend", "SectionTitle"))
        f = QFormLayout()
        self.bin_dir = QLineEdit()
        self.bin_dir.setPlaceholderText("auto-detect (PATH, Program Files, scoop)")
        browse = button("", "folder")
        browse.clicked.connect(self._browse_qemu)
        row = QHBoxLayout()
        row.addWidget(self.bin_dir, 1)
        row.addWidget(browse)
        self.accel = QComboBox()
        self.accel.addItems(["auto", "whpx", "kvm", "hvf", "tcg"])
        self.extra_args = QLineEdit()
        self.extra_args.setPlaceholderText("extra QEMU arguments, space separated")
        f.addRow("QEMU folder", row)
        f.addRow("Acceleration", self.accel)
        f.addRow("Extra arguments", self.extra_args)
        ql.addLayout(f)
        ql.addWidget(
            label("WHPX is used on Windows, KVM on Linux; tcg is slow software emulation.", "Muted", wrap=True)
        )
        ql.addStretch(1)
        self._cards.append((q_card, False))

        # Network + UI
        n_card, nl = card()
        nl.addWidget(label("Network isolation", "SectionTitle"))
        f = QFormLayout()
        self.net_name = QLineEdit()
        f.addRow("Analysis network (libvirt)", self.net_name)
        nl.addLayout(f)
        self.allow_internet = QCheckBox("Allow VMs whose network reaches the internet (libvirt NAT)")
        self.allow_internet.toggled.connect(self._warn_internet)
        nl.addWidget(self.allow_internet)
        nl.addWidget(
            label(
                "Leave this off unless you deliberately run a NAT/bridged VM. Live malware can attack "
                "other hosts and tip off its operators.",
                "Muted",
                wrap=True,
            )
        )
        nl.addStretch(1)
        self._cards.append((n_card, False))

        u_card, ul = card()
        ul.addWidget(label("Appearance", "SectionTitle"))
        f = QFormLayout()
        self.theme = QComboBox()
        self.theme.addItems(["system", "light", "dark"])
        f.addRow("Theme", self.theme)
        self.accent = QComboBox()
        for key, (name, fill, _) in theme.ACCENTS.items():
            self.accent.addItem(theme.swatch(fill), name, key)
        f.addRow("Accent", self.accent)
        ul.addLayout(f)
        ul.addStretch(1)
        self._cards.append((u_card, False))
        self._cards.append((o_card, True))  # after the two-column rows, so it leaves no gap

        # Updates
        up_card, upl = card()
        upl.addWidget(label("Updates", "SectionTitle"))
        cols = self._update_cols = QHBoxLayout()
        left = QFormLayout()
        self.sources: list[dict] = []
        self.source_list = QListWidget()
        self.source_list.setObjectName("Plain")
        self.source_list.setMaximumHeight(110)
        self.source_list.currentRowChanged.connect(self._update_remove)
        self.rule_source = QComboBox()
        for text, value in RULE_SOURCES:
            self.rule_source.addItem(text, value)
        self.rule_source.currentIndexChanged.connect(self._source_changed)
        self.repo = QLineEdit()
        self.repo.setPlaceholderText("https://github.com/<owner>/<repo>")
        self.branch = QLineEdit()
        self.branch.setPlaceholderText("master")
        add_source = button("Add source", "plus")
        add_source.clicked.connect(self._add_source)
        self.remove_source = button("Remove", "trash")
        self.remove_source.clicked.connect(self._remove_source)
        source_buttons = QHBoxLayout()
        source_buttons.addWidget(add_source)
        source_buttons.addWidget(self.remove_source)
        source_buttons.addStretch(1)
        self.rules_auto = QCheckBox("Keep YARA rules up to date automatically")
        self.rules_interval = _spin(1, 90, " days")
        left.addRow("YARA rule sources", self.source_list)
        left.addRow("New source", self.rule_source)
        left.addRow("Repository", self.repo)
        left.addRow("Branch", self.branch)
        left.addRow("", source_buttons)
        left.addRow("", self.rules_auto)
        left.addRow("Update rules every", self.rules_interval)
        right = QVBoxLayout()
        self.app_check = QCheckBox("Check for new YEMU versions when the app starts")
        self.prerelease = QCheckBox("Include pre-releases")
        check_now = button("Check for updates now", "refresh")
        check_now.clicked.connect(self._check_now)
        right.addWidget(self.app_check)
        right.addWidget(self.prerelease)
        right.addWidget(
            label(
                "Updates are only downloaded when you confirm, and every download is verified against "
                "the release's SHA-256 checksums. Checks contact api.github.com only.",
                "Muted",
                wrap=True,
            )
        )
        right.addWidget(check_now)
        right.addStretch(1)
        cols.addLayout(left, 1)
        cols.addSpacing(24)
        cols.addLayout(right, 1)
        upl.addLayout(cols)
        self._cards.append((up_card, True))

        # Threat intelligence
        ti_card, til = card()
        til.addWidget(label("Threat intelligence (abuse.ch)", "SectionTitle"))
        til.addWidget(
            label(
                "Known-bad IPs, domains, URLs and malware hashes from abuse.ch are downloaded and checked on this "
                "computer: nothing from an analysis is sent anywhere. Feodo Tracker needs no key; ThreatFox and "
                "URLhaus need a free Auth-Key from auth.abuse.ch.",
                "Muted",
                wrap=True,
            )
        )
        tcols = self._intel_cols = QHBoxLayout()
        tform = QFormLayout()
        self.intel_enabled = QCheckBox("Check every analysis against the lists")
        self.intel_key = QLineEdit()
        self.intel_key.setEchoMode(QLineEdit.EchoMode.Password)
        self.intel_key.setPlaceholderText("abuse.ch Auth-Key (for ThreatFox and URLhaus)")
        self.intel_auto = QCheckBox("Update the lists automatically")
        self.intel_interval = _spin(1, 168, " hours")
        tform.addRow("", self.intel_enabled)
        tform.addRow("Auth-Key", self.intel_key)
        tform.addRow("", self.intel_auto)
        tform.addRow("Update every", self.intel_interval)
        tright = QVBoxLayout()
        self.intel_status = label("", wrap=True)
        self.intel_update = button("Update lists now", "refresh")
        self.intel_update.clicked.connect(self._update_intel)
        tright.addWidget(self.intel_status)
        tright.addWidget(self.intel_update)
        tright.addStretch(1)
        tcols.addLayout(tform, 1)
        tcols.addSpacing(24)
        tcols.addLayout(tright, 1)
        til.addLayout(tcols)
        self._cards.append((ti_card, True))

        # Online hash lookups
        lk_card, lkl = card()
        lkl.addWidget(label("Online hash lookups", "SectionTitle"))
        lkl.addWidget(
            label(
                "Off by default. When on, the sample's SHA-256 (never the file) is sent to these services while it "
                "runs. A sample they know as malware counts like a hash on an abuse.ch list.",
                "Muted",
                wrap=True,
            )
        )
        lform = QFormLayout()
        self.mb_lookup = QCheckBox("Look the sample up on MalwareBazaar (uses the abuse.ch Auth-Key above)")
        self.vt_lookup = QCheckBox("Look the sample up on VirusTotal")
        self.vt_key = QLineEdit()
        self.vt_key.setEchoMode(QLineEdit.EchoMode.Password)
        self.vt_key.setPlaceholderText("VirusTotal API key")
        self.vt_min = _spin(1, 100, " engines")
        lform.addRow("", self.mb_lookup)
        lform.addRow("", self.vt_lookup)
        lform.addRow("API key", self.vt_key)
        lform.addRow("Known malware from", self.vt_min)
        lkl.addLayout(lform)
        self._cards.append((lk_card, True))

        # Memory dumps: Volatility's copies of the guest's RAM, as big as the guest's memory each
        md_card, mdl = card()
        mdl.addWidget(label("Memory dumps", "SectionTitle"))
        mdl.addWidget(
            label(
                "Each dump is as big as the guest's RAM and is deleted once Volatility has read it. Dumps you keep, "
                "and any an interrupted run left, are cleaned up here.",
                "Muted",
                wrap=True,
            )
        )
        mform = QFormLayout()
        self.keep_dump = QCheckBox("Keep each dump after it's read")
        self.dump_mode = button("")
        self.dump_mode.setCheckable(True)
        self.dump_mode.setToolTip("One click switches between automatic and manual cleanup, right away")
        self.dump_mode.clicked.connect(self._toggle_dump_cleanup)
        self.dump_days = _spin(1, 365, " days")
        mform.addRow("", self.keep_dump)
        mform.addRow("Cleanup", self.dump_mode)
        mform.addRow("Delete dumps older than", self.dump_days)
        mdl.addLayout(mform)
        usage = QHBoxLayout()
        self.dump_usage = label("", "Muted", wrap=True)
        self.dump_delete = button("Delete all dumps now", "trash")
        self.dump_delete.clicked.connect(self._delete_dumps)
        usage.addWidget(self.dump_usage, 1)
        usage.addWidget(self.dump_delete)
        mdl.addLayout(usage)
        self._cards.append((md_card, False))

        actions = QHBoxLayout()
        actions.addStretch(1)
        reset = button("Revert")
        reset.clicked.connect(self.load)
        save = button("Save settings", "save", "Primary")
        save.clicked.connect(self.save)
        actions.addWidget(reset)
        actions.addWidget(save)
        root.addLayout(actions)

        # Paths + diagnostics
        p_card, pl = card()
        pl.addWidget(label("Data locations", "SectionTitle"))
        pg = QGridLayout()
        pg.setHorizontalSpacing(12)
        for i, (name, value) in enumerate(paths.summary().items()):
            text = name.replace("_", " ").capitalize().replace("Vm ", "VM ").replace("Builtin", "Built-in")
            pg.addWidget(label(text, "Muted"), i, 0)
            pg.addWidget(PathLabel(value), i, 1)
            target = value if value.is_dir() else value.parent
            open_btn = button("Open", "folder", "Flat")
            open_btn.clicked.connect(lambda _=False, t=target: QDesktopServices.openUrl(QUrl.fromLocalFile(str(t))))
            pg.addWidget(open_btn, i, 2)
        pg.setColumnStretch(1, 1)
        pl.addLayout(pg)
        root.addWidget(p_card)

        d_card, dl = card()
        head = QHBoxLayout()
        head.addWidget(label("Diagnostics", "SectionTitle"))
        head.addStretch(1)
        run = button("Run checks", "check")
        run.clicked.connect(self._doctor)
        head.addWidget(run)
        dl.addLayout(head)
        self.doctor_out = QPlainTextEdit()
        self.doctor_out.setObjectName("Code")
        self.doctor_out.setReadOnly(True)
        self.doctor_out.setMinimumHeight(220)
        self.doctor_out.setPlaceholderText(
            "Checks Python packages, QEMU and acceleration, libvirt, and the GUI toolkit."
        )
        dl.addWidget(self.doctor_out)
        root.addWidget(d_card)

        a_card, al = card(horizontal=True, spacing=24)
        al.addWidget(BrandLogo("stacked", 120), 0, Qt.AlignmentFlag.AlignTop)
        about = QVBoxLayout()
        about.setSpacing(4)
        about.addWidget(label(f"YEMU {__version__}", "SectionTitle"))
        about.addWidget(label("YARA + QEMU malware identifier", "Muted"))
        about.addSpacing(8)
        about.addWidget(label("Apache License 2.0. Inter and JetBrains Mono are under the SIL Open Font License."))
        repo = button("Open on GitHub", "external", "Flat")
        repo.setToolTip(REPO_URL)
        repo.clicked.connect(lambda: QDesktopServices.openUrl(QUrl(REPO_URL)))
        about.addWidget(repo, 0, Qt.AlignmentFlag.AlignLeft)
        about.addStretch(1)
        al.addLayout(about, 1)
        root.addWidget(a_card)
        root.addStretch(1)
        self._place_cards(2)
        self.load()

    def _place_cards(self, columns):
        """Two columns of cards where they fit, else one, so the page never scrolls sideways."""
        if columns == self._columns:
            return
        self._columns = columns
        for frame, _ in self._cards:
            self.grid.removeWidget(frame)
        row = col = 0
        for frame, wide in self._cards:
            if columns == 1 or wide:
                if col:
                    row, col = row + 1, 0
                self.grid.addWidget(frame, row, 0, 1, columns)
                row += 1
            else:
                self.grid.addWidget(frame, row, col)
                row, col = (row, 1) if col == 0 else (row + 1, 0)
        for c in range(2):
            self.grid.setColumnStretch(c, 1 if c < columns else 0)
        # the wide cards hold two columns of their own: stack those too on a narrow page
        direction = QBoxLayout.Direction.LeftToRight if columns == 2 else QBoxLayout.Direction.TopToBottom
        for box in (self._update_cols, self._intel_cols):
            box.setDirection(direction)

    def resizeEvent(self, event):
        halves = [frame.minimumSizeHint().width() for frame, wide in self._cards if not wide]
        two = 2 * max(halves) + self.grid.horizontalSpacing() + 2 * 28 + 20  # page margins and a scroll bar
        self._place_cards(2 if self.width() >= two else 1)
        super().resizeEvent(event)

    def load(self):
        c = self.ctx.config
        self.backend.setCurrentText(c["vm"]["backend"])
        self.default_vm.setText(c["vm"]["default_vm"])
        self.default_snap.setText(c["vm"]["default_snapshot"])
        self.agent_timeout.setValue(int(c["vm"]["agent_timeout"]))
        self.exec_wait.setValue(int(c["analysis"]["execution_wait"]))
        self.timeout.setValue(int(c["analysis"]["timeout"]))
        self.max_sample.setValue(int(c["analysis"]["max_sample_mb"]))
        self.defender.setChecked(bool(c["analysis"]["windows_defender"]))
        self.defender_scan.setChecked(bool(c["analysis"]["windows_defender_scan"]))
        self.reboot.setChecked(bool(c["analysis"]["reboot"]))
        self.openers.setRowCount(0)
        for entry in c["analysis"]["openers"]:
            self._add_opener(entry)
        self.bin_dir.setText(c["qemu"]["bin_dir"])
        self.accel.setCurrentText(c["qemu"]["accel"])
        self.extra_args.setText(" ".join(c["qemu"]["extra_args"]))
        self.net_name.setText(c["network"]["name"])
        self.allow_internet.blockSignals(True)
        self.allow_internet.setChecked(bool(c["network"]["allow_internet"]))
        self.allow_internet.blockSignals(False)
        self.theme.setCurrentText(c["ui"]["theme"])
        self.accent.setCurrentIndex(max(0, self.accent.findData(c["ui"]["accent"])))
        r = c["rules"]
        self.sources = copy.deepcopy(r["sources"])
        self._show_sources()
        self.rules_auto.setChecked(bool(r["auto_update"]))
        self.rules_interval.setValue(int(r["update_interval_days"]))
        self.app_check.setChecked(bool(c["updates"]["check_on_startup"]))
        self.prerelease.setChecked(bool(c["updates"]["include_prereleases"]))
        i = c["intel"]
        self.intel_enabled.setChecked(bool(i["enabled"]))
        self.intel_key.setText(i["auth_key"])
        self.intel_auto.setChecked(bool(i["auto_update"]))
        self.intel_interval.setValue(int(i["update_interval_hours"]))
        self._show_intel_status()
        e = c["enrichment"]
        self.mb_lookup.setChecked(bool(e["malwarebazaar"]))
        self.vt_lookup.setChecked(bool(e["virustotal"]))
        self.vt_key.setText(e["virustotal_key"])
        self.vt_min.setValue(int(e["virustotal_min_detections"]))
        m = c["memory"]
        self.keep_dump.setChecked(bool(m["keep_dump"]))
        self.dump_days.setValue(int(m["cleanup_days"]))
        self._show_dump_mode(m["cleanup"] == "auto")
        self._show_dump_usage()
        self._source_changed()

    # --- openers ---
    def _add_opener(self, entry):
        row = self.openers.rowCount()
        self.openers.insertRow(row)
        guest = QComboBox()
        guest.addItems(openers.OSES)
        guest.setCurrentText(entry.get("os", "linux"))
        self.openers.setCellWidget(row, 1, guest)
        for col, key in ((0, "ext"), (2, "program"), (3, "args")):
            self.openers.setItem(row, col, QTableWidgetItem(entry.get(key, "")))
        self.openers.setCurrentCell(row, 0)

    def _opener_rows(self):
        out = []
        for row in range(self.openers.rowCount()):
            text = [item.text().strip() if (item := self.openers.item(row, c)) else "" for c in (0, 2, 3)]
            if not any(text):
                continue
            ext = text[0] if text[0].startswith(".") else f".{text[0]}"
            guest = self.openers.cellWidget(row, 1)
            os_name = guest.currentText() if isinstance(guest, QComboBox) else "linux"
            out.append({"ext": ext.lower(), "os": os_name, "program": text[1], "args": text[2]})
        return out

    # --- memory dumps ---
    def _show_dump_mode(self, automatic):
        self.dump_mode.setChecked(automatic)
        self.dump_mode.setText("Automatic cleanup: on" if automatic else "Automatic cleanup: off (manual)")
        self.dump_days.setEnabled(automatic)

    def _toggle_dump_cleanup(self):
        """The one button: automatic <-> manual, saved at once (the rest of the form waits for Save)."""
        automatic = self.dump_mode.isChecked()
        c = copy.deepcopy(self.ctx.config)
        c["memory"]["cleanup"] = "auto" if automatic else "manual"
        yemu_config.save(c)
        self.ctx.reload_config()
        self._show_dump_mode(automatic)
        if automatic:
            show_status(self, f"Memory dumps older than {c['memory']['cleanup_days']} days are deleted automatically")
            self.ctx.clean_up_dumps()
        else:
            show_status(self, "Memory dumps are kept until you delete them")

    def _show_dump_usage(self):
        from yemu.core import memory_forensics

        def done(result):
            count, size = result
            self.dump_usage.setText(
                f"{count} dump{'s' * (count != 1)} on disk, {_size(size)}" if count else "No memory dumps on disk"
            )
            self.dump_delete.setEnabled(bool(count))

        self.ctx.bridge.call_sync(memory_forensics.dump_usage, on_result=done)

    def _delete_dumps(self):
        from yemu.core import memory_forensics

        answer = MessageBox.question(
            self, "YEMU", "Delete every memory dump? Reports keep what Volatility found; only the raw dumps go."
        )
        if answer != QMessageBox.StandardButton.Yes:
            return

        def done(result):
            show_status(self, f"Deleted {result[0]} memory dump(s), {_size(result[1])}")
            self._show_dump_usage()

        self.ctx.bridge.call_sync(memory_forensics.cleanup, None, on_result=done)

    def _intel_form(self):
        return {
            **self.ctx.config["intel"],
            "enabled": self.intel_enabled.isChecked(),
            "auth_key": self.intel_key.text().strip(),
            "auto_update": self.intel_auto.isChecked(),
            "update_interval_hours": self.intel_interval.value(),
        }

    def _show_intel_status(self):
        from yemu.core import threat_intel

        lines = []
        for f in threat_intel.feed_status(self._intel_form()):
            state = f["blocked"] or f"{f['count']:,} indicators, updated {threat_intel.age_text(f['updated'])}"
            lines.append(f"{f['name']}: {state}")
        self.intel_status.setText("\n".join(lines))

    def _update_intel(self):
        from yemu.core import threat_intel

        self.intel_update.setEnabled(False)
        self.intel_status.setText("Downloading the lists...")

        def done(result):
            self.intel_update.setEnabled(True)
            self._show_intel_status()
            failed = "; ".join(f"{name}: {why}" for name, why in result["failed"])
            show_status(self, f"Threat intelligence updated. {failed}".strip(), 8000)

        def failed(error):
            self.intel_update.setEnabled(True)
            self._show_intel_status()
            show_status(self, f"Threat intelligence update failed: {error}", 8000)

        self.ctx.bridge.call_sync(threat_intel.update, self._intel_form(), on_result=done, on_error=failed)

    def _source_changed(self):
        custom = self.rule_source.currentData() == "repo"
        self.repo.setEnabled(custom)
        self.branch.setEnabled(custom)

    def _show_sources(self):
        self.source_list.clear()
        self.source_list.addItems([describe_source(entry) for entry in self.sources])
        self.source_list.setCurrentRow(len(self.sources) - 1)
        self._update_remove()

    def _update_remove(self):
        self.remove_source.setEnabled(len(self.sources) > 1 and self.source_list.currentRow() >= 0)

    def _add_source(self):
        value = self.rule_source.currentData()
        if value == "repo":
            entry = {
                "source": "github-repo",
                "repo_url": self.repo.text().strip(),
                "branch": self.branch.text().strip() or "master",
                "ref": "",
            }
        else:
            entry = {"source": "yara-forge", "package": value.split(":", 1)[1], "ref": ""}
        try:
            syncs_from_config({**self.ctx.config["rules"], "sources": [*self.sources, entry]})
        except RuleSyncError as e:
            MessageBox.warning(self, "YEMU", f"Cannot add this rule source. {e}")
            return
        self.sources.append(entry)
        self._show_sources()

    def _remove_source(self):
        row = self.source_list.currentRow()
        if len(self.sources) > 1 and row >= 0:
            del self.sources[row]
            self._show_sources()

    def _check_now(self):
        def done(release, error):
            if error:
                MessageBox.warning(self, "YEMU", f"Could not check for updates: {error}")
            elif not release:
                MessageBox.information(self, "YEMU", f"YEMU {__version__} is the latest version.")

        self.ctx.check_app_update(silent=False, on_done=done)
        if self.ctx.config["rules"]["auto_update"]:
            from yemu.core import updates

            if updates.rules_update_due(self.ctx.config):
                self.ctx.sync_rules()

    def _browse_qemu(self):
        d = QFileDialog.getExistingDirectory(self, "Folder containing qemu-system-x86_64")
        if d:
            self.bin_dir.setText(d)

    def _warn_internet(self, checked):
        if (
            checked
            and MessageBox.warning(
                self,
                "Allow internet access?",
                "Samples will be able to reach real infrastructure. Only do this on a dedicated, monitored network.",
                QMessageBox.StandardButton.Ok | QMessageBox.StandardButton.Cancel,
            )
            != QMessageBox.StandardButton.Ok
        ):
            self.allow_internet.setChecked(False)

    def save(self):
        if self.ctx.analysis_running:
            MessageBox.information(self, "YEMU", "Wait for the running analysis to finish before changing settings.")
            return
        c = copy.deepcopy(self.ctx.config)
        c["vm"].update(
            backend=self.backend.currentText(),
            default_vm=self.default_vm.text().strip(),
            default_snapshot=self.default_snap.text().strip() or "clean-baseline",
            agent_timeout=self.agent_timeout.value(),
        )
        c["analysis"].update(
            execution_wait=self.exec_wait.value(),
            timeout=self.timeout.value(),
            max_sample_mb=self.max_sample.value(),
            windows_defender=self.defender.isChecked(),
            windows_defender_scan=self.defender_scan.isChecked(),
            reboot=self.reboot.isChecked(),
            openers=self._opener_rows(),
        )
        if problem := openers.problem(c["analysis"]["openers"]):
            MessageBox.warning(self, "YEMU", f"Open files with: {problem[0].upper()}{problem[1:]}.")
            return
        c["qemu"].update(
            bin_dir=self.bin_dir.text().strip(),
            accel=self.accel.currentText(),
            extra_args=self.extra_args.text().split(),
        )
        c["network"].update(
            name=self.net_name.text().strip() or "malware-analysis", allow_internet=self.allow_internet.isChecked()
        )
        c["ui"]["theme"] = self.theme.currentText()
        c["ui"]["accent"] = self.accent.currentData()
        c["rules"].update(
            sources=copy.deepcopy(self.sources),
            auto_update=self.rules_auto.isChecked(),
            update_interval_days=self.rules_interval.value(),
        )
        c["updates"].update(
            check_on_startup=self.app_check.isChecked(), include_prereleases=self.prerelease.isChecked()
        )
        c["intel"] = self._intel_form()
        c["memory"].update(
            keep_dump=self.keep_dump.isChecked(),
            cleanup="auto" if self.dump_mode.isChecked() else "manual",
            cleanup_days=self.dump_days.value(),
        )
        c["enrichment"] = {
            **c["enrichment"],
            "malwarebazaar": self.mb_lookup.isChecked(),
            "virustotal": self.vt_lookup.isChecked(),
            "virustotal_key": self.vt_key.text().strip(),
            "virustotal_min_detections": self.vt_min.value(),
        }
        path = yemu_config.save(c)
        self.ctx.reload_config()
        show_status(self, f"Settings saved to {path}. Backend: {self.ctx.backend_label()}", 6000)

    def _doctor(self):
        from yemu.cli import cmd_doctor

        def run():
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                cmd_doctor(Namespace(), self.ctx.config)
            return buf.getvalue()

        self.doctor_out.setPlainText("Running checks...")
        self.ctx.bridge.call_sync(
            run,
            on_result=self.doctor_out.setPlainText,
            on_error=lambda e: self.doctor_out.setPlainText(f"Diagnostics failed: {e}"),
        )
