import html
import os

from PySide6.QtGui import QColor, QStandardItem, QStandardItemModel
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLineEdit,
    QMessageBox,
    QProgressBar,
    QSpinBox,
    QStackedWidget,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from yemu.core import vm_records
from yemu.core.provisioning import provision_vm, recommended
from yemu.core.vm_backend import VM_NAME_RULE, valid_vm_name
from yemu.core.vm_catalog import CATALOG
from yemu.core.vm_provisioner import VMProvisioner
from yemu.gui import theme
from yemu.gui.vm_screen import VmScreen
from yemu.gui.widgets import EmptyState, LogView, MessageBox, button, card, label, page_header

# palette token per VM state
STATE_COLORS = {"running": "ok", "stopped": "muted", "unknown": "muted"}


class ScreenDialog(QDialog):
    """A running VM's screen, for one that was started without a window."""

    def __init__(self, name, endpoint, parent=None):
        super().__init__(parent)
        self.setWindowTitle(f"{name}: screen")
        self.resize(1040, 720)
        lay = QVBoxLayout(self)
        self.screen_view = VmScreen()
        lay.addWidget(self.screen_view, 1)
        keys = button("Ctrl+Alt+Del", "keyboard")
        keys.setAutoDefault(False)
        keys.clicked.connect(self.screen_view.ctrl_alt_del)
        row = QHBoxLayout()
        row.addWidget(label("Click into the screen to use the VM. Closing this window leaves it running.", "Muted"))
        row.addStretch(1)
        row.addWidget(keys)
        lay.addLayout(row)
        self.finished.connect(lambda _: self.screen_view.close_screen())
        self.screen_view.open(endpoint)
        self.screen_view.setFocus()


class SizePicker(QWidget):
    """A dropdown of usual sizes; its last entry, Custom, shows a box for any other value."""

    def __init__(self, values, text, low, high, suffix="", parent=None):
        super().__init__(parent)
        self.text = text
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        self.combo = QComboBox()
        for v in values:
            self.combo.addItem(text(v), v)
        self.combo.addItem("Custom", None)
        self.box = QSpinBox()
        self.box.setButtonSymbols(QSpinBox.ButtonSymbols.NoButtons)
        self.box.setRange(low, high)
        self.box.setSuffix(suffix)
        self.box.hide()
        row.addWidget(self.combo, 1)
        row.addWidget(self.box, 1)
        self.combo.currentIndexChanged.connect(self._changed)
        self.last = values[0]

    def _changed(self):
        custom = self.combo.currentData() is None
        if custom:
            self.box.setValue(self.last)  # start from what was picked before
        else:
            self.last = self.combo.currentData()
        self.box.setVisible(custom)
        self.setMinimumHeight(self.box.sizeHint().height() if custom else 0)

    def recommend(self, value):
        """Marks one entry as recommended and picks it."""
        for i in range(self.combo.count() - 1):
            v = self.combo.itemData(i)
            self.combo.setItemText(i, self.text(v) + (" (recommended)" if v == value else ""))
        self.combo.setCurrentIndex(self.combo.findData(value))

    def value(self):
        v = self.combo.currentData()
        return self.box.value() if v is None else v


class CreateVMDialog(QDialog):
    def __init__(self, ctx, parent=None):
        super().__init__(parent)
        self.ctx = ctx
        self.running = False
        self.setWindowTitle("Create analysis VM")
        self.setMinimumWidth(660)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(20, 20, 20, 20)
        lay.setSpacing(14)
        lay.addLayout(
            page_header(
                "New analysis VM",
                f"Backend: {ctx.backend_label()}. Downloads a cloud image "
                "(cached), installs guest tools over NAT, then locks the VM onto the isolated network.",
            )
        )
        form = self.form = QFormLayout()
        form.setHorizontalSpacing(16)
        self.name = QLineEdit(
            ctx.config["vm"]["default_vm"] if ctx.config["vm"]["default_vm"] not in ctx.backend.list_vms() else ""
        )
        self.name.setPlaceholderText("e.g. ubuntu-clean")
        self.distro = QComboBox()
        for key, d in CATALOG.items():
            self.distro.addItem(f"{d.label} ({d.base} family)", key)
        self.distro.addItem("Windows 11 (90-day evaluation, about an hour to install)", "windows")
        self.winver = QComboBox()
        for version, iso in VMProvisioner.WINDOWS_ISOS.items():
            newest = ", the newest" if version == VMProvisioner.WINDOWS_LATEST else ""
            self.winver.addItem(f"{version} ({iso.size / 1e9:.1f} GB download{newest})", version)
        self.winver.hide()
        self.desktop = QCheckBox("XFCE desktop that logs in by itself (slower to build and boot)")
        self.desktop.setChecked(True)
        self.debloat = QCheckBox("Remove consumer apps, telemetry and background tasks (boots and runs faster)")
        self.debloat.setChecked(True)
        self.debloat.hide()
        self.distro.currentIndexChanged.connect(self._distro_changed)
        # software people have, and an owner with documents and history: samples that look for a used machine
        wanted = ctx.config["vm"]["presets"]
        self.presets = {}
        software = QHBoxLayout()
        software.setSpacing(20)
        for key, text in (
            ("browser", "Firefox"),
            ("pdf", "PDF reader"),
            ("archive", "7-Zip"),
            ("office", "LibreOffice"),
        ):
            box = QCheckBox(text)
            box.setChecked(key in wanted)
            self.presets[key] = box
            software.addWidget(box)
        software.addStretch(1)
        self.lived_in = QCheckBox("Make it look used: an owner, documents, recent files and browser history")
        self.lived_in.setChecked(bool(ctx.config["vm"]["furnish"]))
        self.ram = SizePicker(
            [gb * 1024 for gb in (2, 3, 4, 6, 8, 12, 16)], lambda mb: f"{mb // 1024} GB", 1024, 1 << 20, " MB"
        )
        have = os.cpu_count() or 2
        self.cpus = SizePicker([n for n in (1, 2, 4, 6, 8, 12, 16) if n <= max(have, 2)], str, 1, 64)
        self.disk = QSpinBox()
        self.disk.setButtonSymbols(QSpinBox.ButtonSymbols.NoButtons)
        self.disk.setRange(10, 2000)
        self.disk.setSuffix(" GB")
        self.disk_note = label("", "Muted", wrap=True)
        for text, w in (
            ("Name", self.name),
            ("Distribution", self.distro),
            ("", self.desktop),
            ("Version", self.winver),
            ("", self.debloat),
            ("Software", software),
            ("", self.lived_in),
            ("Memory", self.ram),
            ("CPUs", self.cpus),
            ("Disk", self.disk),
            ("", self.disk_note),
        ):
            form.addRow(text, w)
        lay.addLayout(form)
        self.bar = QProgressBar()
        self.bar.setRange(0, 1000)
        self.bar.setFixedHeight(8)
        self.bar.hide()
        lay.addWidget(self.bar)
        self.step = label("", "Muted")
        lay.addWidget(self.step)
        self.log = LogView()
        self.log.setMinimumHeight(180)
        self.log.hide()
        lay.addWidget(self.log, 1)
        row = QHBoxLayout()
        row.addStretch(1)
        self.close_btn = button("Cancel")
        self.close_btn.clicked.connect(self.reject)
        self.create_btn = button("Create VM", "plus", "Primary")
        self.create_btn.clicked.connect(self._create)
        row.addWidget(self.close_btn)
        row.addWidget(self.create_btn)
        lay.addLayout(row)
        self._distro_changed()  # the sizes, and which rows show

    def _distro_changed(self):
        ram, cpus, disk = recommended(self.distro.currentData())
        self.ram.recommend(ram)
        self.cpus.recommend(cpus)
        self.disk.setMinimum(disk if self.distro.currentData() == "windows" else 10)
        self.disk.setValue(disk)
        self.disk_note.setText(f"Recommended: {disk} GB. It only takes up the space the VM really uses.")
        self.adjustSize()  # Windows has more rows
        windows = self.distro.currentData() == "windows"
        self.desktop.setVisible(not windows)
        self.debloat.setVisible(windows)
        self.winver.setVisible(windows)
        self.form.labelForField(self.winver).setVisible(windows)

    def _create(self):
        name = self.name.text().strip()
        if not valid_vm_name(name):
            MessageBox.warning(self, "YEMU", VM_NAME_RULE)
            return
        self.running = True
        controls = (
            self.name,
            self.distro,
            self.desktop,
            self.debloat,
            self.winver,
            self.ram,
            self.cpus,
            self.disk,
            self.lived_in,
            *self.presets.values(),
        )
        for w in (*controls, self.create_btn):
            w.setEnabled(False)
        self.close_btn.setEnabled(False)
        self.bar.show()
        self.log.show()
        self.bar.setValue(0)
        cfg = self.ctx.config
        coro = provision_vm(
            self.ctx.backend,
            name,
            distro=self.distro.currentData(),
            desktop=self.desktop.isChecked(),
            debloat=self.debloat.isChecked(),
            windows_version=self.winver.currentData(),
            presets=[k for k, box in self.presets.items() if box.isChecked()],
            furnish=self.lived_in.isChecked(),
            ram_mb=self.ram.value(),
            cpus=self.cpus.value(),
            disk_gb=self.disk.value(),
            analysis_network=cfg["network"]["name"],
            snapshot_name=cfg["vm"]["default_snapshot"],
            progress=self._progress_threadsafe,
        )
        self.ctx.bridge.call(coro, self._done, self._failed)

    def _progress_threadsafe(self, msg, fraction):
        # called on the runner thread
        self.ctx.bridge.post(lambda: self._progress(msg, fraction))

    def _progress(self, msg, fraction):
        if msg:
            self.log.append_line(msg)
            self.step.setText(msg)
        if fraction is not None:
            self.bar.setValue(int(fraction * 1000))

    def _done(self, password):
        self.running = False
        self.bar.setValue(1000)
        self.log.append_line(f"Guest login: analyst / {password} (interactive sessions set a fresh one)")
        self.step.setText("VM is ready and isolated.")
        self.close_btn.setText("Close")
        self.close_btn.setEnabled(True)
        self.ctx.backend_changed.emit()

    def _failed(self, error):
        self.running = False
        self.log.append_line(f"VM preparation failed: {error}", "CRITICAL")
        self.step.setText("Failed. See the log above; the VM console log has more detail.")
        self.close_btn.setText("Close")
        self.close_btn.setEnabled(True)
        self.ctx.backend_changed.emit()

    def reject(self):
        if self.running:
            return  # provisioning can't be cancelled midway safely
        super().reject()


class VMsPage(QWidget):
    COLUMNS = ["Name", "State", "Snapshots", "Backend"]

    def __init__(self, ctx, parent=None):
        super().__init__(parent)
        self.setObjectName("Page")
        self.ctx = ctx
        root = QVBoxLayout(self)
        root.setContentsMargins(28, 24, 28, 24)
        root.setSpacing(16)
        root.addLayout(
            page_header(
                "Virtual machines",
                "Analysis VMs revert to their clean snapshot before every run and stay on an isolated network.",
            )
        )

        self.banner, bl = card(horizontal=True)
        self.banner_text = label("", wrap=True, rich=True)
        bl.addWidget(self.banner_text, 1)
        root.addWidget(self.banner)

        # Windows evaluations about to run out (vm_records)
        self.expiry = QFrame()
        self.expiry.setObjectName("WarnBanner")
        el = QVBoxLayout(self.expiry)
        el.setContentsMargins(16, 12, 16, 12)
        self.expiry_text = label("", wrap=True)
        el.addWidget(self.expiry_text)
        self.expiry.hide()
        root.addWidget(self.expiry)

        bar = QHBoxLayout()
        self.create_btn = button("Create VM", "plus", "Primary")
        self.start_btn = button("Start", "play")
        self.stop_btn = button("Stop", "stop")
        self.console_btn = button("Console", "monitor")
        self.delete_btn = button("Delete", "trash", "Danger", color=theme.colors(ctx.config["ui"]["theme"])["danger"])
        refresh = button("Refresh", "refresh")
        for b in (self.create_btn, self.start_btn, self.stop_btn, self.console_btn, self.delete_btn):
            bar.addWidget(b)
        bar.addStretch(1)
        bar.addWidget(refresh)
        root.addLayout(bar)

        self.model = QStandardItemModel(0, len(self.COLUMNS))
        self.model.setHorizontalHeaderLabels(self.COLUMNS)
        self.table = QTableView()
        self.table.setModel(self.model)
        self.table.setShowGrid(False)
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().hide()
        self.table.verticalHeader().setDefaultSectionSize(34)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.table.selectionModel().selectionChanged.connect(self._update_buttons)
        self.stack = QStackedWidget()
        self.stack.addWidget(self.table)
        self.stack.addWidget(
            EmptyState(
                "vms",
                "No analysis VMs yet",
                "Click Create VM to build an isolated Ubuntu guest. It takes a few minutes the first time.",
            )
        )
        root.addWidget(self.stack, 1)

        self.create_btn.clicked.connect(self._create)
        self.start_btn.clicked.connect(lambda: self._act("start"))
        self.stop_btn.clicked.connect(lambda: self._act("stop"))
        self.console_btn.clicked.connect(lambda: self._act("console"))
        self.delete_btn.clicked.connect(self._delete)
        refresh.clicked.connect(self.refresh)
        ctx.backend_changed.connect(self.refresh)
        # an analysis starts and stops VMs (an interactive one leaves its VM running), so states go stale
        ctx.analyses_changed.connect(lambda: self.isVisible() and self.refresh())

    def showEvent(self, event):
        super().showEvent(event)
        self.refresh()

    def _selected(self):
        rows = self.table.selectionModel().selectedRows()
        return self.model.item(rows[0].row(), 0).text() if rows else None

    def _update_buttons(self):
        name = self._selected()
        real = self.ctx.backend.name != "mock"
        state = self.model.item(self.table.selectionModel().selectedRows()[0].row(), 1).text() if name else ""
        self.create_btn.setEnabled(real)
        self.start_btn.setEnabled(bool(name) and real and state != "running")
        self.stop_btn.setEnabled(bool(name) and real and state != "stopped")
        self.console_btn.setEnabled(bool(name) and real)
        self.delete_btn.setEnabled(
            bool(name) and hasattr(self.ctx.backend, "delete_vm") and not self.ctx.analysis_running
        )

    def refresh(self):
        b = self.ctx.backend
        if b.name == "mock":
            self.banner_text.setText(
                "<b>Mock mode.</b> No hypervisor was found, so VMs below are simulated. "
                "Install QEMU (Windows/Linux) or libvirt (Linux), then pick a backend in Settings."
            )
        elif b.name == "qemu":
            accel = b.accel
            speed = (
                "hardware accelerated"
                if accel != "tcg"
                else "<b>software emulation (slow)</b>: enable WHPX/KVM for speed"
            )
            self.banner_text.setText(
                f"<b>QEMU backend</b> · {accel}, {speed}. Analysis network: user-mode with "
                "restrict=on (no outside access)."
            )
        else:
            self.banner_text.setText(
                f"<b>libvirt backend</b> · isolated network {html.escape(self.ctx.config['network']['name'])}."
            )

        async def collect():
            import asyncio

            vms = await asyncio.to_thread(b.list_vms)
            rows = []
            for vm in sorted(vms):
                snaps = await asyncio.to_thread(b.list_snapshots, vm)
                warning = await asyncio.to_thread(vm_records.evaluation_warning, b, vm)
                rows.append((vm, await b.vm_state(vm), snaps, warning))
            return rows

        self.ctx.bridge.call(collect(), self._populate, lambda e: self.ctx.log(f"Could not list VMs: {e}", "WARN"))

    def _populate(self, rows):
        selected = self._selected()
        colors = theme.colors(self.ctx.config["ui"]["theme"])
        self.model.removeRows(0, self.model.rowCount())
        warnings = [w for *_, w in rows if w]
        self.expiry_text.setText("\n".join(warnings))
        self.expiry.setVisible(bool(warnings))
        for name, state, snaps, _ in rows:
            st = QStandardItem(state)
            st.setForeground(QColor(colors[STATE_COLORS.get(state, "muted")]))
            self.model.appendRow(
                [
                    QStandardItem(name),
                    st,
                    QStandardItem(", ".join(snaps) or "none (not ready)"),
                    QStandardItem(self.ctx.backend.name),
                ]
            )
        self.stack.setCurrentIndex(0 if rows else 1)
        self.table.resizeColumnsToContents()
        # resizing fixes every section's width; hand the free space back to the snapshots column
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        for r in range(self.model.rowCount()):
            if self.model.item(r, 0).text() == selected:
                self.table.selectRow(r)
        self._update_buttons()

    def _create(self):
        CreateVMDialog(self.ctx, self).exec()
        self.refresh()

    def _act(self, action):
        name = self._selected()
        if not name:
            return
        b = self.ctx.backend

        async def console():
            if await b.vm_state(name) != "running":
                await b.start_vm(name, display=True)
            endpoint = await b.vnc_endpoint(name)
            if not endpoint:  # it has a window of its own, or only an outside viewer can show it
                await b.open_gui(name)
            return endpoint

        def done(result):
            self.refresh()
            if action == "console" and result:
                self.screen_dialog = ScreenDialog(name, result, self)
                self.screen_dialog.show()

        actions = {"start": lambda: b.start_vm(name), "stop": lambda: b.stop_vm(name), "console": console}
        self.ctx.bridge.call(
            actions[action](),
            done,
            lambda e: MessageBox.warning(self, "YEMU", f"{action.capitalize()} failed: {e}"),
        )

    def _delete(self):
        name = self._selected()
        if not name:
            return
        if (
            MessageBox.question(self, "Delete VM", f"Delete '{name}' and its disk? This cannot be undone.")
            != QMessageBox.StandardButton.Yes
        ):
            return

        def done(deleted):
            if not deleted:
                MessageBox.warning(self, "YEMU", f"'{name}' no longer exists.")
            self.refresh()

        def failed(e):
            MessageBox.warning(self, "YEMU", f"Delete failed: {e}")
            self.refresh()

        self.ctx.bridge.call(self.ctx.backend.delete_vm(name), done, failed)
