"""
Monitored interactive sessions: the analyst uses the VM while the run records and scores it, as an automatic run
does (fake internet, tracer, screenshots, memory, collection, score), with the console open beside it.

The sample isn't started for them: they start it, or open it, themselves. On Linux the eBPF tracer then follows
every process started during the session (the analyst's shell and what it runs; not the guest agent's commands),
and attribute() splits the events on the host: the processes that run or open the sample, or a file the sample
dropped, and everything they start, are scored as the sample's; the rest stays in the report as manual activity,
unscored. On Windows Procmon records every process and the parser keeps those whose command line names the sample
(a double-click, "Open with", `cmd /c`), as in an automatic run.

The session lasts until the analyst presses Close and report (collect and score) or Stop and kill (power off, no
report); it has no time limit of its own.
"""

import asyncio
import posixpath
import secrets
import shlex

q = shlex.quote


class Session:
    """The session's clock: how long it has run. stop() may be called from any thread (the desktop app's)."""

    def __init__(self, loop):
        self.loop = loop
        self.started = loop.time()
        self.stopped = asyncio.Event()

    def stop(self):
        self.loop.call_soon_threadsafe(self.stopped.set)

    def elapsed(self):
        return self.loop.time() - self.started

    async def wait(self):
        await self.stopped.wait()


def start(orch, run):
    orch.session = Session(asyncio.get_running_loop())
    return orch.session


async def open_console(orch, run):
    """A fresh password for the analyst account, the sample where they can run it, and the console. Returns the
    message telling the analyst how to log in."""
    if run.windows:
        user, password = await run.windows.manual()
    else:
        password = secrets.token_urlsafe(9)
        # VMs from the catalog have an analyst account; older ones only the image's default user
        user = "analyst" if (await orch._cmd(run, "id -u analyst 2>/dev/null")).strip() else "ubuntu"
        await orch.vm_manager.set_user_password(run.guest_os, user, password)
        await orch._cmd(run, f"chmod 755 {q(run.workdir)} {q(run.guest_sample)}")
    if not (orch.show_screen and await orch.show_screen(run.guest_os)):
        await orch.vm_manager.open_gui(run.guest_os)  # a window of QEMU's own, or an outside viewer
    return user, password


async def session(orch, run, login):
    """The analyst's turn: until Close and report or Stop and kill (the pipeline takes the screenshots)."""
    clock = start(orch, run)
    run.launched = asyncio.get_running_loop().time()
    user, password = login
    text = (
        "Interactive session: Log in as {user} / {password}; the sample is at {sample}. Start the sample yourself; "
        "it's traced and scored. Close and report when you're done (Stop and kill discards the run)."
    )
    # the password is shown, never written to the log file
    orch._notify_ui(
        text.format(user=user, password="(shown in the app)", sample=run.guest_sample),
        shown=text.format(user=user, password=password, sample=run.guest_sample),
    )
    await clock.wait()


def _names_sample(path, sample):
    if not path:
        return False
    return path == sample or (not path.startswith("/") and posixpath.basename(path) == posixpath.basename(sample))


def _dropped(event):
    """A file the sample's processes wrote that marks whoever opens it later: not devices, /proc or sockets."""
    path = event.get("path") or ""
    return path.startswith("/") and not path.startswith(("/dev/", "/proc/", "/sys/", "/run/"))


def attribute(events, sample):
    """Mark what the sample did and what the analyst did, for a Linux session that traced every new process.
    Roots: processes that run or open the sample (also by a relative path), then those that run or open a file
    the sample's processes wrote; each root's descendants are the sample's too. Every other traced event gets
    "manual": True and isn't scored. Events without a process (disk diff, fake internet) stay as they are.
    Returns the sample's pids."""
    parent: dict[str, str] = {}
    for e in events:
        pid, ppid = e.get("pid"), e.get("ppid")
        if pid and ppid and ppid != "unknown":
            parent.setdefault(pid, ppid)

    def under(pid, roots):
        seen = set()
        while pid and pid not in seen:
            if pid in roots:
                return True
            seen.add(pid)
            pid = parent.get(pid)
        return False

    def touches(e, paths):
        return e.get("action") in ("execute", "open", "read") and any(
            _names_sample(e.get("path"), p) or (p == sample and sample in (e.get("cmdline") or "").split())
            for p in paths
        )

    roots: set = set()
    targets = {sample}
    while True:
        found = {e["pid"] for e in events if e.get("pid") and touches(e, targets)}
        tree = {e["pid"] for e in events if e.get("pid") and under(e["pid"], roots | found)}
        written = {e["path"] for e in events if e.get("pid") in tree and e.get("action") == "write" and _dropped(e)}
        if found <= roots and written <= targets:
            break
        roots |= found
        targets |= written
    for e in events:
        if e.get("pid") and e["pid"] not in tree:
            e["manual"] = True
    return tree


def scored(events):
    """The events that count for the score: not the analyst's own activity."""
    return [e for e in events if not e.get("manual")]
