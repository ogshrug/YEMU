"""Linux runs: strace or eBPF over the sample's process tree, and reading their logs back."""

import asyncio

from yemu.core import (
    ebpf_trace,
)
from yemu.core.stages.common import EBPF_CHECK, EBPF_ENV, MAX_STRACE_MB, STRACE, STRACE_LOG, Stage, q


def _parse_strace_logs(logs):
    from yemu.core.behaviour_monitor import BehaviourMonitor

    # one monitor for all logs: it carries parent/child process info from one log to the next
    monitor = BehaviourMonitor()
    events = []
    for content, pid in logs:
        events.extend(monitor.parse_strace(content.splitlines(), pid=pid))
    events.sort(key=lambda e: e.get("timestamp", 0))
    return events


def _read_strace_archive(path):
    """(content, pid) for each strace.<pid> log in a guest-made tar.gz (a path or an open binary file). Member
    names come from the guest, so only regular files named strace.<pid> are read, and the total is capped."""
    import tarfile

    logs, total = [], 0
    opened = tarfile.open(path, "r:gz") if isinstance(path, str) else tarfile.open(fileobj=path, mode="r:gz")
    with opened as tar:
        for member in tar:
            m = STRACE_LOG.match(member.name)
            if not m or not member.isfile():
                continue
            total += member.size
            if total > MAX_STRACE_MB * 1024 * 1024:
                break
            f = tar.extractfile(member)
            if f:
                logs.append((f.read().decode("utf-8", "replace"), m.group(1)))
    return sorted(logs, key=lambda log: int(log[1]))


def _read_trace_archive(path):
    """Yields the lines of trace.json in the guest-made tar.gz of the eBPF tracer (a path or an open binary file):
    one at a time, as a busy sample's trace is over 1 GB. Only that member is read, up to MAX_STRACE_MB."""
    import tarfile

    opened = tarfile.open(path, "r:gz") if isinstance(path, str) else tarfile.open(fileobj=path, mode="r:gz")
    with opened as tar:
        for member in tar:
            if member.name != "trace.json" or not member.isfile():
                continue
            f = tar.extractfile(member)
            if f:
                left = MAX_STRACE_MB << 20
                while left > 0 and (line := f.readline(left)):
                    left -= len(line)
                    yield line.decode("utf-8", "surrogateescape").rstrip("\r\n")
                return


class Tracing(Stage):
    @staticmethod
    def _tracer_name(run):
        return "eBPF" if run.tracer == "ebpf" else "strace"

    @staticmethod
    def _traced(run, command, as_user=True):
        """command, run under the tracer (as the analyst unless as_user is False). Uses $as_user, $run_as and
        $session from AS_ANALYST or AS_ROOT."""
        session = ("$session " if as_user else "") + run.guest_env  # guest_env: this run's locale (lived_in)
        if run.tracer == "ebpf":
            # the tracer adopts the shell when it calls kill(token, 0), and exec keeps the same process. The shell
            # runs after setpriv has dropped to the analyst, so setpriv itself isn't in the trace.
            run_as = "$run_as " if as_user else ""
            return f"{run_as}sh -c 'kill -0 \"$0\" 2>/dev/null; exec \"$@\"' {run.trace_token} {session}{command}"
        strace_as = "$as_user " if as_user else ""
        return f"{STRACE} {strace_as}-o {q(run.guest_strace)} {session}{command}"

    async def _start_tracer(self, run):
        """Starts the eBPF tracer when [analysis].tracer wants it and the guest can run it; otherwise strace
        is used, which needs nothing started beforehand."""
        want = self.config["analysis"]["tracer"]
        if want == "strace":
            return
        ready = (await self._cmd(run, EBPF_CHECK)).strip()
        why = ready if ready != "ok" else ""
        if not why:
            w, token = q(run.workdir), run.trace_token
            script = f"{run.workdir}/trace.bt"
            if not await self.vm_manager.inject_file_via_agent(run.guest_os, str(ebpf_trace.SCRIPT), script):
                why = "could not copy the tracer into the guest"
            else:
                await self._cmd(
                    run,
                    f"cd {w} && ({EBPF_ENV} nohup bpftrace -f json -o {q(run.guest_trace)} {q(script)} {token} "
                    f"{1 if run.run_gui else 0} "
                    f">{w}/bpftrace.log 2>&1 &)",
                )
                # compiling and attaching the probes takes a few seconds; BEGIN's record comes once they're on
                loop = asyncio.get_running_loop()
                deadline = loop.time() + 120
                trace, running = q(run.guest_trace), q(f"[t]race.bt {token}")
                while True:
                    state = (
                        await self._cmd(
                            run,
                            f"if grep -q '\"data\": \"T ' {trace} 2>/dev/null; then echo ready; "
                            f"elif pgrep -f -- {running} >/dev/null; then echo starting; else echo stopped; fi",
                        )
                    ).strip()
                    if state == "ready":
                        run.tracer = "ebpf"
                        return
                    if state == "stopped" or loop.time() > deadline:
                        log = (await self._cmd(run, f"tail -c 300 {w}/bpftrace.log")).strip()
                        await self._cmd(run, f"pkill -f -- {running}")
                        why = "bpftrace did not start" + (f": {log}" if log else "")
                        break
                    await asyncio.sleep(1)
        self._notify_ui(
            f"eBPF tracing is not available in this guest ({why or 'no answer'}); using strace.",
            "WARN" if want == "ebpf" else "INFO",
        )

    async def _stop_ebpf(self, run):
        """SIGINT makes bpftrace write out what it still holds and exit; wait for that, up to 15 seconds."""
        running = q(f"[t]race.bt {run.trace_token}")
        await self._cmd(run, f"pkill -INT -f -- {running}")
        for _ in range(30):
            if not (await self._cmd(run, f"pgrep -f -- {running} >/dev/null && echo running")).strip():
                return
            await asyncio.sleep(0.5)
        await self._cmd(run, f"pkill -KILL -f -- {running}")
