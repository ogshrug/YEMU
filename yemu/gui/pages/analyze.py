import asyncio
import copy
import os

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtWidgets import (
    QAbstractSpinBox,
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QGridLayout,
    QHBoxLayout,
    QLineEdit,
    QMessageBox,
    QProgressBar,
    QSpinBox,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from yemu.core import archives, online, url_fetch
from yemu.core.orchestrator import Orchestrator
from yemu.core.stages.common import ASK_CHOICES, ASK_TIMEOUT
from yemu.gui import theme
from yemu.gui.live_panel import LivePanel
from yemu.gui.vm_screen import VmScreen
from yemu.gui.widgets import (
    DropZone,
    LogView,
    MessageBox,
    ScoreGauge,
    StageTracker,
    VerdictBadge,
    VScrollArea,
    button,
    card,
    human_size,
    label,
    page_header,
)


class AskDialog(QDialog):
    """What should a connection to a hard-coded address reach? Shown over every page; closing it lets it fail."""

    answered = Signal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("YEMU: connection from the sample")
        self.setMinimumWidth(480)
        self.setModal(False)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(20, 20, 20, 20)
        lay.setSpacing(12)
        lay.addWidget(label("The sample is reaching for the internet", "SectionTitle"))
        self.text = label("", wrap=True, selectable=True)
        lay.addWidget(self.text)
        self.countdown = label("", "Muted")
        lay.addWidget(self.countdown)
        row = QHBoxLayout()
        self.buttons = {}
        for key, text in ASK_CHOICES.items():
            b = button(text, "fakenet" if key == "fake" else None, "Primary" if key == "fake" else None)
            b.clicked.connect(lambda _=False, k=key: self.answered.emit(k))
            row.addWidget(b)
            self.buttons[key] = b
        row.addStretch(1)
        lay.addLayout(row)
        self.timer = QTimer(self)
        self.timer.setInterval(1000)
        self.timer.timeout.connect(self._tick)
        self.left = 0

    def ask(self, question):
        self.text.setText(question["text"] + " What should it reach?")
        for key, b in self.buttons.items():
            b.setVisible(key in question["choices"])
        self.left = ASK_TIMEOUT
        self._tick(step=0)
        self.timer.start()
        self.show()
        self.raise_()
        self.activateWindow()

    def _tick(self, step=1):
        self.left = max(0, self.left - step)
        self.countdown.setText(f"Left to fail in {self.left} s if you don't answer.")

    def close_quietly(self):
        self.timer.stop()
        self.hide()

    def reject(self):  # Esc or the window's close button
        self.answered.emit("fail")


# (key, title, message prefixes that start the stage)
STAGES = [
    ("static", "Static YARA scan", ("Running YARA static analysis",)),
    (
        "prepare",
        "Revert and boot VM",
        ("Verifying VM environment", "Reverting VM", "Starting VM", "Waiting for guest agent"),
    ),
    ("inject", "Inject sample", ("Injecting sample",)),
    (
        "execute",
        "Run and monitor",
        ("Executing sample", "Starting packet capture", "Opening the VM's console", "Starting Procmon"),
    ),
    ("memory", "Memory dump and scan", ("Dumping guest memory", "Running in-guest YARA memory scan")),
    ("collect", "Collect behaviour and network", ("Collecting behavioral logs", "Stopping packet capture")),
    ("score", "Score and verdict", ("Computing threat score",)),
    ("report", "Save report", ("Saving report",)),
    ("cleanup", "Power off VM", ("Cleaning up VM",)),
]


class AnalyzePage(QWidget):
    open_report = Signal(int)

    def __init__(self, ctx, parent=None):
        super().__init__(parent)
        self.setObjectName("Page")
        self.ctx = ctx
        self.sample_path = None
        self.archive = None  # the listing of a zip or 7z sample, once it's open (password found or none needed)
        self.current_stage = None
        self.stage_had_warning = False
        self.last_analysis_id = None

        root = QVBoxLayout(self)
        root.setContentsMargins(28, 24, 28, 24)
        root.setSpacing(16)
        root.addLayout(
            page_header(
                "Analyze a sample",
                "Detonate a file inside an isolated VM, then review its behaviour, YARA hits and verdict.",
            )
        )

        grid = QGridLayout()
        grid.setHorizontalSpacing(16)
        grid.setVerticalSpacing(16)
        root.addLayout(grid, 1)

        # --- left: sample + options ---
        left = QVBoxLayout()
        left.setSpacing(16)
        self.drop = DropZone()
        self.drop.browse_requested.connect(self.browse)
        self.drop.file_selected.connect(self.set_sample)
        left.addWidget(self.drop)
        self.freesize = button("Freesize", object_name="Toggle")
        self.freesize.setCheckable(True)
        self.freesize.toggled.connect(self._freesize_changed)
        self.chosen = ""  # the file last picked, also when it was refused
        self._show_limit()
        self.fetching = False
        # or a URL: fetched from this computer, then analyzed like a dropped file
        url_row = QHBoxLayout()
        self.url_edit = QLineEdit()
        self.url_edit.setPlaceholderText("Or a URL to fetch and analyze: https://...")
        self.url_edit.setClearButtonEnabled(True)
        self.fetch_btn = button("Fetch", "download")
        self.url_edit.returnPressed.connect(self.fetch_url)
        self.url_edit.textChanged.connect(
            lambda t: self.fetch_btn.setEnabled(bool(t.strip()) and not self.fetching and not self.ctx.analysis_running)
        )
        self.fetch_btn.setEnabled(False)
        self.fetch_btn.setToolTip(
            "Downloads the URL from this computer (through [url].proxy if set), following its redirects and the "
            "download its page points to. Private and local addresses are never fetched."
        )
        self.fetch_btn.clicked.connect(self.fetch_url)
        url_row.addWidget(self.url_edit, 1)
        url_row.addWidget(self.fetch_btn)
        url_row.addWidget(self.freesize)
        left.addLayout(url_row)
        self.fetched: dict | None = None  # url_fetch.fetch of the chosen sample, when it came from a URL
        ctx.bridge.call_sync(url_fetch.sweep, on_result=lambda _n: None, on_error=lambda _e: None)

        self.file_card, fl = card()
        self.file_name = label("", "SectionTitle")
        self.file_meta = label("", "Muted", selectable=True)
        self.file_meta.setWordWrap(True)
        fl.addWidget(self.file_name)
        fl.addWidget(self.file_meta)
        self.url_note = label("", "Muted", wrap=True, selectable=True)
        self.url_note.hide()
        fl.addWidget(self.url_note)
        # a zip or 7z sample: which file inside it runs, and its password when none of the usual ones fit
        self.archive_box = QWidget()
        ab = QFormLayout(self.archive_box)
        ab.setContentsMargins(0, 4, 0, 0)
        ab.setLabelAlignment(Qt.AlignmentFlag.AlignLeft)
        ab.setHorizontalSpacing(16)
        self.password = QLineEdit()
        self.password.setPlaceholderText("the archive's password")
        self.password.setEchoMode(QLineEdit.EchoMode.Password)
        self.password.returnPressed.connect(self._retry_password)
        self.password_btn = button("Open", "check")
        self.password_btn.clicked.connect(self._retry_password)
        self.password_row = QWidget()
        pr = QHBoxLayout(self.password_row)
        pr.setContentsMargins(0, 0, 0, 0)
        pr.addWidget(self.password, 1)
        pr.addWidget(self.password_btn)
        ab.addRow("Password", self.password_row)
        self.archive_form = ab
        self.member_combo = QComboBox()
        self.member_combo.currentIndexChanged.connect(lambda _i: self._update_start())
        ab.addRow("File to run", self.member_combo)
        self.archive_note = label("", "Muted", wrap=True)
        ab.addRow(self.archive_note)
        self.archive_box.hide()
        fl.addWidget(self.archive_box)
        self.file_card.hide()
        left.addWidget(self.file_card)

        opts, ol = card()
        ol.addWidget(label("Environment", "SectionTitle"))
        form = QFormLayout()
        form.setLabelAlignment(Qt.AlignmentFlag.AlignLeft)
        form.setHorizontalSpacing(16)
        self.vm_combo = QComboBox()
        self.vm_combo.currentTextChanged.connect(self._load_snapshots)
        self.snap_combo = QComboBox()
        vm_row = QHBoxLayout()
        vm_row.addWidget(self.vm_combo, 1)
        refresh = button("", "refresh")
        refresh.setToolTip("Reload VMs")
        refresh.setAccessibleName("Reload VMs")
        refresh.clicked.connect(self.refresh_vms)
        vm_row.addWidget(refresh)
        form.addRow("VM", vm_row)
        form.addRow("Snapshot", self.snap_combo)
        self.run_for = QSpinBox()
        self.run_for.setRange(5, 86400)
        self.run_for.setSuffix(" s")
        self.run_for.setButtonSymbols(QAbstractSpinBox.ButtonSymbols.NoButtons)
        self.run_for.setValue(int(self.ctx.config["analysis"]["execution_wait"]))
        self.run_for.setToolTip(
            "The most this sample runs. Logs are collected as soon as everything it started has exited. "
            "Some samples sleep for minutes before doing anything."
        )
        form.addRow("Run for", self.run_for)
        ol.addLayout(form)
        self.pcap = QCheckBox("Capture network traffic (PCAP)")
        self.pcap.setChecked(True)
        self.interactive = QCheckBox("Interactive session (you use the VM; it's traced and scored)")
        # a session lasts until Close and report: Run for is for automatic runs
        self.interactive.toggled.connect(lambda on: self.run_for.setEnabled(not on))
        self.interactive.setToolTip(
            "Opens the VM's console for you to work in and records the run as usual. Start the sample yourself; "
            "what it does, and what you start that opens it or a file it dropped, is scored. It lasts until you "
            "press Close and report (or Stop and kill to discard it)."
        )
        self.internet = QComboBox()
        self.internet.addItem("Fake internet (nothing leaves the VM)", "")
        self.internet.addItem("Real internet through Tor", "tor")
        self.internet.addItem("Real internet through my proxy", "proxy")
        self.internet.addItem("Real internet through my VPN", "vpn")
        self.internet.setToolTip(
            "For one run only: it goes back to the fake internet afterwards. The sample can then talk to its real "
            "servers, through a second VM that can't reach this PC or your network. Web ports are allowed; you're "
            "asked about most others. Set the Tor address, the proxy and the VPN on the Fake internet page."
        )
        form.addRow("Internet", self.internet)
        ol.addWidget(self.pcap)
        ol.addWidget(self.interactive)
        self.backend_note = label("", "Muted", wrap=True)
        ol.addWidget(self.backend_note)
        left.addWidget(opts)

        self.start_btn = button("Start analysis", "play", "Primary")
        self.start_btn.setMinimumHeight(40)
        self.start_btn.clicked.connect(self.start)
        left.addWidget(self.start_btn)
        left.addStretch(1)
        lw = QWidget()
        lw.setObjectName("Page")
        lw.setLayout(left)
        left.setContentsMargins(0, 0, 6, 0)  # room for the scroll bar
        # a short window scrolls the sample and options instead of squeezing them
        self.left_column = VScrollArea(lw)
        grid.addWidget(self.left_column, 0, 0)

        # --- right: progress + result + log ---
        right = QVBoxLayout()
        right.setSpacing(16)
        prog, pl = card()
        head = QHBoxLayout()
        head.addWidget(label("Progress", "SectionTitle"))
        head.addStretch(1)
        self.status = label("Idle", "Muted")
        head.addWidget(self.status)
        pl.addLayout(head)
        self.bar = QProgressBar()
        self.bar.setRange(0, len(STAGES))
        self.bar.setValue(0)
        self.bar.setFixedHeight(8)
        pl.addWidget(self.bar)
        self.tracker = StageTracker([(k, t) for k, t, _ in STAGES])
        pl.addWidget(self.tracker)
        # a run's controls, shown while it runs; the session's clock and Ctrl+Alt+Del only in interactive sessions
        self.session_row = QWidget()
        sr = QHBoxLayout(self.session_row)
        sr.setContentsMargins(0, 4, 0, 0)
        self.session_left = label("", "Muted")
        on_fill = theme.active()["on_fill"]
        self.finish_btn = button("Close and report", "check", "Finish", color=on_fill)
        self.finish_btn.setToolTip("End the sample's time, or the session, now: collect what was recorded and score it")
        self.finish_btn.clicked.connect(self._finish_run)
        self.kill_btn = button("Stop and kill", "stop", "Kill", color=on_fill)
        self.kill_btn.setToolTip("Power the VM off now and discard the run: no report")
        self.kill_btn.clicked.connect(self._kill_run)
        self.cad_btn = button("Ctrl+Alt+Del", "keyboard")
        self.cad_btn.setToolTip("Send Ctrl+Alt+Del to the VM (the Windows sign-in screen asks for it)")
        self.cad_btn.clicked.connect(self._ctrl_alt_del)
        self.cad_btn.hide()
        sr.addWidget(self.session_left)
        sr.addStretch(1)
        sr.addWidget(self.cad_btn)
        sr.addWidget(self.finish_btn)
        sr.addWidget(self.kill_btn)
        self.session_row.hide()
        self.in_session = False
        self.cut_btn = button("Stop internet", "stop", "Danger")
        self.cut_btn.setToolTip("Close the sample's real connections now and refuse new ones. The run goes on.")
        self.cut_btn.clicked.connect(self._cut_internet)
        self.cut_btn.hide()
        head.insertWidget(head.count() - 1, self.cut_btn)
        self.session_timer = QTimer(self)
        self.session_timer.setInterval(1000)
        self.session_timer.timeout.connect(self._tick_session)
        pl.addWidget(self.session_row)
        self.orch = None
        right.addWidget(prog)

        # a question from the running analysis (a hard-coded address the sample is connecting to): a window of its
        # own, so it shows whichever page is open
        self.ask_dialog = AskDialog(self)
        self.ask_dialog.answered.connect(self._answer)
        self._reply = None

        self.result_card, rl = card(horizontal=True)
        self.gauge = ScoreGauge(96)
        rl.addWidget(self.gauge)
        info = QVBoxLayout()
        self.result_title = label("", "SectionTitle")
        self.result_badge = VerdictBadge()
        self.result_meta = label("", "Muted", wrap=True)
        badge_row = QHBoxLayout()
        badge_row.addWidget(self.result_badge)
        badge_row.addStretch(1)
        info.addWidget(self.result_title)
        info.addLayout(badge_row)
        info.addWidget(self.result_meta)
        rl.addLayout(info, 1)
        self.open_btn = button("Open report", "file", "Primary")
        self.open_btn.clicked.connect(lambda: self.last_analysis_id and self.open_report.emit(self.last_analysis_id))
        rl.addWidget(self.open_btn, 0, Qt.AlignmentFlag.AlignVCenter)
        self.result_card.hide()
        right.addWidget(self.result_card)

        live_card, livel = card()
        self.live_card = live_card
        self.live = LivePanel(ctx)
        self.live.setMinimumHeight(220)
        # an interactive session's VM screen, beside the live panels: click into it to use the VM
        self.vm_screen = VmScreen()
        self.vm_screen.hide()
        self.live_split = QSplitter(Qt.Orientation.Horizontal)
        self.live_split.setChildrenCollapsible(False)
        self.live_split.addWidget(self.vm_screen)
        self.live_split.addWidget(self.live)
        self.live_split.setStretchFactor(0, 3)
        self.live_split.setStretchFactor(1, 2)
        livel.addWidget(self.live_split, 1)
        right.addWidget(live_card, 3)

        log_card, logl = card()
        logl.addWidget(label("Live log", "SectionTitle"))
        self.log = LogView()
        self.log.setMinimumHeight(110)
        logl.addWidget(self.log, 1)
        right.addWidget(log_card, 2)
        rw = QWidget()
        rw.setLayout(right)
        rw.setObjectName("Page")
        right.setContentsMargins(0, 0, 6, 0)
        grid.addWidget(VScrollArea(rw), 0, 1)
        grid.setColumnStretch(0, 5)
        grid.setColumnStretch(1, 6)
        self.grid, self.right = grid, right

        ctx.log.message.connect(self._on_message)
        ctx.backend_changed.connect(self.refresh_vms)
        ctx.config_changed.connect(self._config_changed)
        self.refresh_vms()
        self._update_start()

    # --- sample ---
    def browse(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select a sample to analyze")
        if path:
            self.set_sample(path)

    def fetch_url(self):
        url = self.url_edit.text().strip()
        if not url or self.fetching or self.ctx.analysis_running:
            return
        if problem := url_fetch.url_problem(url):
            MessageBox.warning(self, "YEMU", f"Can't analyze {url}: {problem}")
            return
        self.fetching = True
        self.fetch_btn.setEnabled(False)
        self.fetch_btn.setText("Fetching...")

        def done(got):
            self.fetching = False
            self.fetch_btn.setText("Fetch")
            if self.ctx.analysis_running:  # started on another file meanwhile: leave that one alone
                url_fetch.discard(got["path"])
                return
            self.fetch_btn.setEnabled(True)
            self._drop_fetched()
            self.fetched = got
            self.set_sample(got["path"])

        def failed(e):
            self.fetching = False
            self.fetch_btn.setText("Fetch")
            self.fetch_btn.setEnabled(not self.ctx.analysis_running)
            MessageBox.warning(self, "YEMU", f"Could not fetch {url}:\n{e}")

        self.ctx.bridge.call_sync(url_fetch.fetch, url, dict(self.ctx.config["url"]), on_result=done, on_error=failed)

    def _drop_fetched(self):
        if self.fetched:
            url_fetch.discard(self.fetched["path"])
            self.fetched = None

    def _limit_mb(self):
        return 0 if self.freesize.isChecked() else self.ctx.config["analysis"]["max_sample_mb"]

    def _show_limit(self):
        limit = self._limit_mb()
        self.freesize.setToolTip(
            f"Samples can be up to {limit} MB. Press to take one of any size."
            if limit
            else "Samples of any size are taken."
        )

    def _freesize_changed(self, _on):
        self._show_limit()
        limit = self.ctx.config["analysis"]["max_sample_mb"]
        try:
            if self.chosen and limit and os.path.getsize(self.chosen) > limit << 20:
                self.set_sample(self.chosen)  # takes the file it refused, or the other way round
        except OSError:
            pass

    def set_sample(self, path):
        self.chosen = path
        # a rejected sample clears sample_path, which keeps Start disabled; the card says why
        if self.fetched and path != self.fetched["path"]:
            self._drop_fetched()
        self.url_note.setVisible(bool(self.fetched))
        if self.fetched:
            steps = len(self.fetched["chain"])
            self.url_note.setText(
                f"Fetched from {self.fetched['url']}"
                + (f" in {steps} steps, ending at {self.fetched['final_url']}" if steps > 1 else "")
                + (f" (through {self.fetched['proxy']})" if self.fetched["proxy"] != "direct" else "")
                + (". The page itself: it led to no download." if self.fetched.get("page") else ".")
            )
        self.sample_path = None
        self.archive = None
        self.archive_box.hide()
        self.file_card.show()
        self.file_name.setText(os.path.basename(path) or path)
        try:
            if os.path.exists(path) and not os.path.isfile(path):
                raise OSError("not a regular file (choose a file, not a folder)")
            size = os.path.getsize(path)
        except OSError as e:
            self.file_meta.setText(f"Cannot use {path}: {e.strerror or e}")
            self._update_start()
            return
        limit = self._limit_mb()
        if limit and size > limit * 1024 * 1024:  # 0: no limit
            self.file_meta.setText(
                f"{human_size(size)} is over the {limit} MB sample limit. "
                "Press Freesize to skip it, or change it in Settings."
            )
            self._update_start()
            return
        self.sample_path = path
        if archives.wants_unpack(path):
            self._open_archive(path)
        self.file_meta.setText(f"{human_size(size)}  ·  sha256: computing...")
        self.ctx.bridge.call_sync(
            archives.sha256_file,
            path,
            on_result=lambda h: self._set_hash(path, size, h),
            on_error=lambda e: self._hash_failed(path, size, e),
        )
        self._update_start()

    def _set_hash(self, path, size, digest):
        if path == self.sample_path:
            self.file_meta.setText(f"{human_size(size)}  ·  sha256: {digest}")

    # --- archives ---
    def _open_archive(self, path, password=None):
        self.archive_box.show()
        self.archive_form.setRowVisible(self.password_row, False)
        self.member_combo.clear()
        self.member_combo.setEnabled(False)
        self.archive_note.setText("Opening the archive...")
        self.ctx.bridge.call_sync(
            archives.list_members,
            path,
            self.ctx.config,
            password,
            on_result=lambda listing: self._set_archive(path, listing, password),
            on_error=lambda e: self._archive_failed(path, e),
        )

    def _set_archive(self, path, listing, typed):
        if path != self.sample_path:
            return
        files = listing["members"]
        if listing["encrypted"] and not listing["password"]:
            self.archive_form.setRowVisible(self.password_row, True)
            self.password.setFocus()
            self.archive_note.setText(
                ("That password didn't open it. " if typed else "None of the usual passwords opened it. ")
                + "Enter its password; the archive is only unpacked when the analysis starts."
            )
        else:
            self.archive = listing
            self.password.clear()
            how = f"Password: {listing['password']}. " if listing["password"] else ""
            self.archive_note.setText(
                f"{how}{len(files)} file{'s' if len(files) != 1 else ''} inside. The chosen file is unpacked in the "
                "locked-down parser process when the analysis starts, and deleted when it ends."
            )
        for m in files:
            self.member_combo.addItem(f"{m['name']}  ({human_size(m['size'])})", m["name"])
        if files:  # the largest first: usually the payload, not a readme
            self.member_combo.setCurrentIndex(max(range(len(files)), key=lambda i: files[i]["size"]))
        self.member_combo.setEnabled(self.archive is not None and len(files) > 1)
        self._update_start()

    def _archive_failed(self, path, error):
        if path == self.sample_path:
            self.sample_path = None
            self.archive_note.setText(f"Cannot open the archive: {error}")
            self._update_start()

    def _retry_password(self):
        if self.sample_path and self.password.text():
            self._open_archive(self.sample_path, self.password.text())

    def _hash_failed(self, path, size, error):
        if path == self.sample_path:
            self.sample_path = None
            self.file_meta.setText(f"{human_size(size)}  ·  sha256: unreadable ({error})")
            self._update_start()

    # --- VMs ---
    def _config_changed(self, *_):
        self._show_limit()
        if not self.ctx.analysis_running:  # Settings changed the default run length
            self.run_for.setValue(int(self.ctx.config["analysis"]["execution_wait"]))

    def refresh_vms(self):
        backend = self.ctx.backend
        self.backend_note.setText(
            f"Backend: {self.ctx.backend_label()}"
            + (
                "  ·  Mock mode returns canned results. Configure a real backend in Settings."
                if backend.name == "mock"
                else ""
            )
        )
        self.ctx.bridge.call_sync(
            backend.list_vms,
            on_result=self._set_vms,
            on_error=lambda e: self.ctx.log(f"Could not list VMs: {e}", "WARN"),
        )

    def _set_vms(self, vms):
        current = self.vm_combo.currentText() or self.ctx.config["vm"]["default_vm"]
        self.vm_combo.blockSignals(True)
        self.vm_combo.clear()
        self.vm_combo.addItems(sorted(vms))
        idx = self.vm_combo.findText(current)
        self.vm_combo.setCurrentIndex(idx if idx >= 0 else 0)
        self.vm_combo.blockSignals(False)
        if not vms:
            self.vm_combo.setPlaceholderText("No VMs yet: create one on the VMs page")
        self._load_snapshots(self.vm_combo.currentText())
        self._update_start()

    def _load_snapshots(self, vm):
        self.snap_combo.clear()
        if not vm:
            self._update_start()
            return
        self.ctx.bridge.call_sync(self.ctx.backend.list_snapshots, vm, on_result=self._set_snapshots)

    def _set_snapshots(self, snaps):
        self.snap_combo.clear()
        self.snap_combo.addItems(snaps)
        idx = self.snap_combo.findText(self.ctx.config["vm"]["default_snapshot"])
        if idx >= 0:
            self.snap_combo.setCurrentIndex(idx)
        self._update_start()

    def _update_start(self):
        waiting = not self.archive_box.isHidden() and (self.archive is None or self.member_combo.currentData() is None)
        ok = bool(
            self.sample_path
            and not waiting
            and self.vm_combo.currentText()
            and self.snap_combo.currentText()
            and not self.ctx.analysis_running
        )
        self.start_btn.setEnabled(ok)
        # the run has its own copy of these; the drop zone too, as a new sample would delete a fetched one in use
        idle = not self.ctx.analysis_running
        for w in (self.drop, self.freesize, self.url_edit, self.vm_combo, self.snap_combo, self.pcap, self.interactive):
            w.setEnabled(idle)
        self.fetch_btn.setEnabled(idle and not self.fetching and bool(self.url_edit.text().strip()))
        self.run_for.setEnabled(idle and not self.interactive.isChecked())
        if self.ctx.analysis_running:
            self.start_btn.setText("Analysis running...")
        elif not self.sample_path:
            self.start_btn.setText("Choose a sample to start")
        elif waiting:
            self.start_btn.setText("Open the archive first")
        elif not self.vm_combo.currentText():
            self.start_btn.setText("Create a VM first")
        else:
            self.start_btn.setText("Start analysis")

    # --- run ---
    def start(self):
        if self.ctx.analysis_running or not self.sample_path:
            return
        exit_name = self.internet.currentData()
        if exit_name and not self._confirm_internet(exit_name):
            return
        self.ctx.analysis_running = True
        self.tracker.reset()
        self.bar.setValue(0)
        self.current_stage = None
        self.result_card.hide()
        self.log.clear()
        self.live.start()
        self.status.setText("Running")
        self._update_start()
        self._show_controls(True)
        config = copy.deepcopy(self.ctx.config)
        config["analysis"]["max_sample_mb"] = self._limit_mb()
        orch = self.orch = Orchestrator(
            self.ctx.db,
            vm_manager=self.ctx.backend,
            ui_callback=self.ctx.log,
            config=config,
            ask=self._ask,
            subscribers=[self.live.subscriber()],
        )
        orch.show_screen = self._show_screen
        options = {
            "guest_os": self.vm_combo.currentText(),
            "snapshot_name": self.snap_combo.currentText(),
            "run_gui": self.interactive.isChecked(),
            "run_pcap": self.pcap.isChecked(),
            "execution_wait": self.run_for.value(),
            "internet": exit_name or None,
        }
        self.internet.setEnabled(False)  # shows what this run has; back to the fake internet when it ends
        self.cut_btn.setVisible(bool(exit_name))
        self.cut_btn.setEnabled(True)
        archive, member = self.archive, self.member_combo.currentData()
        sample = self.sample_path
        if self.fetched and self.fetched["path"] == sample:
            options["source_url"] = url_fetch.summary(self.fetched)

        async def run():
            if archive is None:
                return await orch.run_analysis(sample, **options)
            self.ctx.log(f"Unpacking {member}...")
            try:
                path = await asyncio.to_thread(archives.extract, sample, member, archive["password"], config)
                origin = await asyncio.to_thread(archives.origin, sample, member, archive)
            except (archives.ArchiveError, OSError) as e:
                self.ctx.log(f"Cannot unpack {member}: {e}", "CRITICAL")
                return None
            try:
                return await orch.run_analysis(str(path), origin=origin, **options)
            finally:
                archives.discard(path)

        self.ctx.bridge.call(run(), self._finished, self._crashed)

    async def _ask(self, question):
        """Runs on the analysis loop: show the question on the Qt thread and wait for the click."""
        loop = asyncio.get_running_loop()
        answer = loop.create_future()

        def settle(choice):
            if not answer.done():
                answer.set_result(choice)

        def reply(choice):
            loop.call_soon_threadsafe(settle, choice)

        self.ctx.bridge.post(lambda: self._show_question(question, reply))
        try:
            return await answer
        finally:  # answered, timed out or cancelled with the run
            self.ctx.bridge.post(self._clear_question)

    def _show_question(self, question, reply):
        self._reply = reply
        self.ask_dialog.ask(question)
        QApplication.alert(self.window())

    def _clear_question(self):
        self._reply = None
        self.ask_dialog.close_quietly()

    def _answer(self, choice):
        if self._reply:
            self._reply(choice)
        self._clear_question()

    def _confirm_internet(self, exit_name):
        if problem := online.problem(self.ctx.config, self.ctx.backend, exit_name):
            MessageBox.warning(self, "YEMU", f"This run can't have the real internet: {problem}.")
            return False
        exits = {"tor": "Tor", "proxy": "your proxy", "vpn": "your VPN"}
        return (
            MessageBox.question(
                self,
                "Give the sample the real internet?",
                "The sample will reach its real servers. It can download more malware, send out anything that is in "
                "the VM, and its operators can see that it ran. YEMU limits what it can do and hides your address "
                f"behind {exits[exit_name]}, but it can't make this harmless.\n\n"
                "Run it with the real internet?",
            )
            == QMessageBox.StandardButton.Yes
        )

    def _cut_internet(self):
        async def cut():
            if self.orch and self.orch.internet:
                self.orch.internet.cut("you stopped it")

        self.cut_btn.setEnabled(False)
        self.ctx.bridge.call(cut())

    def _session(self):
        return self.orch.session if self.orch else None

    async def _show_screen(self, vm_name):
        """On the analysis loop: the VM's screen in the app, if its backend offers one."""
        endpoint = await self.ctx.backend.vnc_endpoint(vm_name)
        if endpoint:
            self.ctx.bridge.post(lambda: self._open_screen(endpoint))
        return bool(endpoint)

    def _open_screen(self, endpoint):
        # the sample and options can't change during the run: the VM's screen takes their room
        self._screen_layout(True)
        self.vm_screen.show()
        self.vm_screen.open(endpoint)
        self.vm_screen.setFocus()
        self.cad_btn.setVisible(self.in_session)

    def _ctrl_alt_del(self):
        self.vm_screen.ctrl_alt_del()

    def _close_screen(self):
        self.vm_screen.close_screen()
        self.vm_screen.hide()
        self._screen_layout(False)

    def _screen_layout(self, shown):
        self.left_column.setVisible(not shown)
        self.tracker.setVisible(not shown)  # the bar still shows where the run is
        self.grid.setColumnStretch(0, 0 if shown else 5)
        # Progress, the live card with the screen, the log
        live = self.right.indexOf(self.live_card)
        self.right.setStretch(live, 6 if shown else 3)
        self.right.setStretch(live + 1, 1 if shown else 2)

    def _show_controls(self, shown):
        """Close and report and Stop and kill, for the whole run."""
        self.session_row.setVisible(shown)
        self.finish_btn.setEnabled(shown)
        self.kill_btn.setEnabled(shown)
        if not shown:
            self._show_session(False)

    def _show_session(self, shown):
        self.in_session = shown
        self.session_left.setVisible(shown)
        self.cad_btn.setVisible(shown and not self.vm_screen.isHidden())
        if not shown:
            self._close_screen()
        if shown:
            self._tick_session()
            self.session_timer.start()
        else:
            self.session_timer.stop()

    def _tick_session(self):
        session = self._session()
        if session is None:
            return
        n = int(session.elapsed())
        h, m = divmod(n // 60, 60)
        self.session_left.setText(f"Session {f'{h}:{m:02d}' if h else m}:{n % 60:02d}")
        self.session_left.setMinimumWidth(self.session_left.sizeHint().width())  # in the styled font: never cut

    def _finish_run(self):
        if self.orch:
            self.orch.finish()  # thread-safe: it hops to the analysis loop
        self.finish_btn.setEnabled(False)
        self._show_session(False)

    def _kill_run(self):
        if not self.orch:
            return
        if (
            MessageBox.question(
                self,
                "Stop and kill?",
                "The VM is powered off now and this run is discarded: nothing is collected or scored.",
            )
            != QMessageBox.StandardButton.Yes
        ):
            return
        self.orch.kill()
        self.finish_btn.setEnabled(False)
        self.kill_btn.setEnabled(False)
        self._show_session(False)

    def _advance(self, key):
        if self.current_stage == key:
            return
        order = [k for k, _, _ in STAGES]
        if self.current_stage:
            self.tracker.set_state(self.current_stage, "warn" if self.stage_had_warning else "done")
            # stages the pipeline jumped over were skipped
            for k in order[order.index(self.current_stage) + 1 : order.index(key)]:
                if self.tracker.state(k) == "pending":
                    self.tracker.set_state(k, "skipped")
        self.current_stage = key
        self.stage_had_warning = False
        self.tracker.set_state(key, "active")
        self.bar.setValue(order.index(key))

    def _on_message(self, msg, severity):
        if not self.ctx.analysis_running:
            return
        self.log.append_line(msg, severity)
        if msg.startswith("Interactive session: "):
            self._show_session(True)
        elif msg.startswith(("Collecting behavioral logs", "Closed by you")):
            self.finish_btn.setEnabled(False)  # the sample's time is over
        elif msg.startswith("Real internet: "):
            self.cut_btn.hide()  # the sample has ended and is cut off
        for key, _, prefixes in STAGES:
            if msg.startswith(prefixes):
                self._advance(key)
                break
        else:
            # findings (YARA hits, behaviour) are WARN too; only problems mark the stage
            problem = any(w in msg.lower() for w in ("fail", "error", "timed out", "timeout", "not found"))
            if severity in ("WARN", "CRITICAL") and problem and self.current_stage:
                self.stage_had_warning = True
        if severity == "CRITICAL" and self.current_stage and ("failed" in msg.lower() or "error" in msg.lower()):
            self.tracker.set_state(self.current_stage, "failed")

    def _reset_internet(self):
        """The real internet is chosen for one run, never kept."""
        self.cut_btn.hide()
        self.internet.setCurrentIndex(0)
        self.internet.setEnabled(True)

    def _finished(self, analysis_id):
        self.ctx.analysis_running = False
        self.live.stop()
        self._show_controls(False)
        self._reset_internet()
        if self.current_stage and self.tracker.state(self.current_stage) == "active":
            self.tracker.set_state(self.current_stage, "warn" if self.stage_had_warning else "done")
        self.bar.setValue(len(STAGES))
        self._update_start()
        self.ctx.analyses_changed.emit()
        if not analysis_id:
            self.status.setText("Failed")
            return
        self.last_analysis_id = analysis_id
        self.ctx.bridge.call(self.ctx.db.get_analysis_details(analysis_id), self._show_result)

    def _crashed(self, error):
        self.ctx.analysis_running = False
        self.live.stop()
        self._show_controls(False)
        self._reset_internet()
        self.status.setText("Crashed")
        self.log.append_line(f"Analysis crashed: {error}", "CRITICAL")
        self._update_start()

    def _show_result(self, details):
        if not details:
            return
        verdict = details.get("verdict") or "unknown"
        run_status = details.get("status") or "completed"
        self.status.setText(
            f"Done · {verdict}" if run_status == "completed" else f"{run_status.capitalize()} · {verdict}"
        )
        self.gauge.set_score(details.get("threat_score") or 0, verdict)
        self.result_badge.set_verdict(verdict)
        self.result_title.setText(f"#{details['id']}  {details.get('filename')}")
        if run_status in ("failed", "timeout"):
            self.result_meta.setText(
                f"Analysis {run_status}: {details.get('error') or 'see the log'}. "
                "The verdict is based on partial results."
            )
        else:
            self.result_meta.setText(
                "A simulated run (mock backend): nothing was executed, and the verdict means nothing."
                if self.ctx.backend.name == "mock"
                else "Open the report to see why it got this verdict."
            )
        self.result_card.show()
