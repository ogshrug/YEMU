"""
Parsers of untrusted data (the sample itself, guest logs, packet captures) run in a separate, locked-down process.

The worker opens its input and output files first, then locks itself down before it reads a byte of untrusted
data: memory and CPU limits, no child processes, and no new files or sockets on Linux (Low integrity on Windows,
so it can't write to the user's files). Results come back as JSON, never pickle, so a worker that a parser bug
has taken over can lie about its results but can't run code in YEMU. The caller kills it on timeout.

Run inline (in-process) with the same task code when [analysis].isolate_parsers is off.

Stream keeps one worker running for data that arrives in pieces (the live eBPF trace): it locks down the same way,
then answers one JSON line per request line, and the caller starts a new one if it dies.

run_program() confines a program that isn't YEMU's own code (Volatility) the same way, except that it may read files
and write in its own folder: the worker limits and lowers itself, then starts the program, which inherits all of it.
"""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from yemu.core import programs

WORKER_FLAG = "--yemu-isolated-worker"
STREAM_FLAG = "-stream"  # after WORKER_FLAG: a Stream's worker
MAX_RESULT_MB = 256
NO_WINDOW: dict = {"creationflags": 0x08000000} if os.name == "nt" else {}
_HELD: list = []


class ParserError(RuntimeError):
    pass


# --- tasks: prepare(args) opens and imports everything, and returns run() which parses ---------------------------


def _yara_scan(args):
    import mmap

    import yara

    from yemu.core.yara_engine import YaraEngine

    rules = yara.load(args["rules"])
    # mapped, not read: any size scans without loading it into memory. Opened now, before the lockdown, which
    # stops the worker from opening files
    with open(args["target"], "rb") as f:
        data = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) if os.fstat(f.fileno()).st_size else b""
    return lambda: [YaraEngine._format_match(m) for m in rules.match(data=data)]


def _static_info(args):
    import mmap

    from yemu.core import static_info

    with open(args["target"], "rb") as f:  # mapped, like the YARA scan
        data = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) if os.fstat(f.fileno()).st_size else b""
    return lambda: static_info.analyse(data)


def _pcap(args):
    from yemu.core.network_capture import HAVE_SCAPY, PcapReader, iocs_from_packets

    if not HAVE_SCAPY:
        raise ParserError("scapy is not installed")
    reader = PcapReader(args["path"])

    def run():
        with reader:
            return iocs_from_packets(reader)

    return run


def _strace(args):
    # imported here: after the lockdown no file can be opened, module files included
    import gzip  # noqa: F401
    import tarfile  # noqa: F401
    import zlib  # noqa: F401

    from yemu.core.behaviour_monitor import BehaviourMonitor  # noqa: F401
    from yemu.core.stages.tracing import _parse_strace_logs, _read_strace_archive

    f = open(args["archive"], "rb")  # noqa: SIM115  (closed by run)

    def run():
        with f:
            logs = _read_strace_archive(f)
        return {"logs": len(logs), "events": _parse_strace_logs(logs)}

    return run


def _ebpf(args):
    import gzip  # noqa: F401
    import ipaddress  # noqa: F401
    import json  # noqa: F401
    import tarfile  # noqa: F401
    import zlib  # noqa: F401

    from yemu.core.behaviour_monitor import BehaviourMonitor  # noqa: F401
    from yemu.core.ebpf_trace import to_strace
    from yemu.core.stages.tracing import _parse_strace_logs, _read_trace_archive

    f = open(args["archive"], "rb")  # noqa: SIM115  (closed by run)

    def run():
        with f:
            lines = _read_trace_archive(f)
        logs, summary = to_strace(lines)
        return {"logs": len(logs), "events": _parse_strace_logs(logs), "lost": summary["lost"]}

    return run


def _procmon(args):
    import io
    import zipfile
    from datetime import datetime

    from yemu.core.procmon import parse_procmon_csv

    zf = zipfile.ZipFile(args["zip"])
    text = io.TextIOWrapper(zf.open(zf.namelist()[0]), encoding="utf-8-sig", errors="replace")
    day = datetime.fromisoformat(args["day"])

    def run():
        with zf, text:
            return parse_procmon_csv(
                text,
                args["sample"],
                day,
                float(args.get("skew", 0)),
                roots=[str(r) for r in args.get("roots", ())],
                after_reboot=bool(args.get("after_reboot")),
            )

    return run


def _sysmon(args):
    from yemu.core.sysmon import Parser, warm

    warm()
    f = open(args["path"], "rb")  # noqa: SIM115  (closed by run)

    def run():
        with f:
            text = f.read(MAX_RESULT_MB << 20).decode("utf-8", "replace")
        parser = Parser(args["sample"], args.get("skew", 0))
        return {"events": parser.feed(text), "last": parser.last}

    return run


def _archive_list(args):
    from yemu.core import archives

    return archives.prepare_list(args)


def _archive_extract(args):
    from yemu.core import archives

    return archives.prepare_extract(args)


def _lures(args):
    from yemu.core import lures

    return lures.prepare(args)


def _capa(args):
    from yemu.core import capa_scan

    return capa_scan.prepare(args)


def _suricata_eve(args):
    from yemu.core.suricata import parse_eve

    f = open(args["path"], encoding="utf-8", errors="replace")  # noqa: SIM115  (closed by run)

    def run():
        with f:
            return parse_eve(f)

    return run


def _sigma(args):
    import sqlite3  # noqa: F401  (loaded before the lockdown)

    from yemu.core import sigma

    queries = sigma.load_queries(args["path"])

    def run():
        return sigma.evaluate(queries, sigma.tables(args["events"], args["windows"], args.get("fakenet", ())))

    return run


def _configs(args):
    from yemu.core import configs

    return configs.prepare(args)


TASKS = {
    "yara_scan": _yara_scan, "static_info": _static_info, "pcap": _pcap, "strace": _strace, "procmon": _procmon,
    "capa": _capa, "ebpf": _ebpf, "archive_list": _archive_list, "archive_extract": _archive_extract,
    "sysmon": _sysmon, "suricata_eve": _suricata_eve, "sigma": _sigma, "configs": _configs, "lures": _lures,
}  # fmt: skip


def _ebpf_live():
    from yemu.core.ebpf_trace import LiveParser

    parser = LiveParser()
    return lambda request: parser.feed(request["lines"])


def _sysmon_live():
    from yemu.core.sysmon import Parser, warm

    warm()
    state: dict = {}

    def handle(request):
        if "parser" not in state:  # the first request names the sample
            state["parser"] = Parser(request["sample"], request.get("skew", 0))
        parser = state["parser"]
        return {"events": parser.feed(request["xml"]), "last": parser.last}

    return handle


STREAMS = {"ebpf_live": _ebpf_live, "sysmon_live": _sysmon_live}


def run_inline(task, args):
    return TASKS[task](args)()


# --- the caller's side ---------------------------------------------------------------------------------------------


def _worker_command():
    if getattr(sys, "frozen", False):
        # the console executable, also from the desktop app: windowed builds have no usable stdio
        return [str(Path(sys.executable).with_name("yemu.exe" if os.name == "nt" else "yemu")), WORKER_FLAG]
    return [sys.executable, "-m", "yemu.core.isolate"]


def run(task, args, *, timeout=300, memory_mb=2048):
    """Run a parser task in a locked-down worker; returns (result, lockdown applied). Raises ParserError."""
    if task not in TASKS:
        raise ValueError(task)
    # the request goes over stdin, never to disk: it can hold an archive password the analyst typed
    request = json.dumps({"task": task, "args": args, "memory_mb": memory_mb, "cpu_seconds": timeout}).encode()
    d = tempfile.mkdtemp(prefix="yemu-parse-")
    try:
        result = Path(d) / "result.json"
        result.touch()
        worker = subprocess.Popen(
            [*_worker_command(), "-", str(result)],
            cwd=d,  # `python -m` puts the working folder on sys.path: an empty one
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=sys.platform != "win32",
            **NO_WINDOW,
        )
        try:
            worker.communicate(request, timeout=timeout)
        except subprocess.TimeoutExpired:
            _kill_tree(worker)
            raise ParserError(f"{task}: the parser took longer than {timeout} s and was stopped") from None
        if result.stat().st_size > MAX_RESULT_MB << 20:
            raise ParserError(f"{task}: the parser's result is larger than {MAX_RESULT_MB} MB")
        try:
            reply = json.loads(result.read_text(encoding="utf-8"))
        except ValueError:
            raise ParserError(f"{task}: the parser stopped (exit code {worker.returncode}) without a result") from None
    finally:
        _remove(d)
    if not isinstance(reply, dict) or not reply.get("ok"):
        error = reply.get("error") if isinstance(reply, dict) else None
        raise ParserError(f"{task}: {error or 'the parser failed'}")
    return reply.get("result"), reply.get("lockdown", [])


def _kill_tree(worker):
    """Stop a timed-out worker and everything it started, and wait for it. On Windows a venv's python.exe is a
    launcher that runs the real interpreter as its child: killing only the launcher left the worker running (and
    holding its files open). On POSIX the worker leads its own session."""
    if sys.platform == "win32":
        subprocess.run(
            [programs.system("taskkill"), "/T", "/F", "/PID", str(worker.pid)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False, **NO_WINDOW,
        )  # fmt: skip
    else:
        import signal

        try:
            os.killpg(worker.pid, signal.SIGKILL)
        except OSError:
            pass
    worker.kill()
    worker.wait()


def _remove(folder):
    """Delete a worker's folder. Windows can hold a just-killed process's files for a moment; a folder that still
    won't go is left in the temp folder rather than replacing the real error."""
    import shutil
    import time

    for _ in range(20):
        shutil.rmtree(folder, ignore_errors=True)
        if not os.path.exists(folder):
            return
        time.sleep(0.25)


class Stream:
    """A long-lived worker for one kind of stream: await feed(request) returns its reply. If the worker dies or
    takes longer than `timeout` seconds on a request, it's killed and a new one takes the next request (at most
    `restarts` times); that request's reply is lost (ParserError)."""

    def __init__(self, kind, *, memory_mb=1024, cpu_seconds=3600, timeout=30, restarts=3, confine=True):
        if kind not in STREAMS:
            raise ValueError(kind)
        self.kind, self.memory_mb, self.cpu_seconds = kind, memory_mb, cpu_seconds
        self.timeout, self.restarts, self.confine = timeout, restarts, confine
        self.worker: Any = None
        self.inline = None if confine else STREAMS[kind]()
        self.started = 0
        self.folder = ""

    def _clean(self):
        if self.folder:
            _remove(self.folder)
            self.folder = ""

    async def _start(self):
        import asyncio

        if self.started > self.restarts:
            raise ParserError(f"{self.kind}: the worker failed {self.started} times; giving up")
        self.started += 1
        self._clean()
        # `python -m` puts the working folder on sys.path: an empty one of its own, never the shared temp folder
        self.folder = tempfile.mkdtemp(prefix="yemu-stream-")
        self.worker = await asyncio.create_subprocess_exec(
            *_worker_command(), STREAM_FLAG, self.kind, str(self.memory_mb), str(self.cpu_seconds),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, limit=MAX_RESULT_MB << 20,
            cwd=self.folder, start_new_session=sys.platform != "win32", **NO_WINDOW,
        )  # fmt: skip

    async def feed(self, request):
        import asyncio

        if self.inline:
            return self.inline(request)
        if self.worker is None or self.worker.returncode is not None:
            await self._start()
        try:
            self.worker.stdin.write(json.dumps(request).encode() + b"\n")
            await self.worker.stdin.drain()
            line = await asyncio.wait_for(self.worker.stdout.readline(), self.timeout)
            reply = json.loads(line)
        except (OSError, ValueError, asyncio.TimeoutError, ConnectionError) as e:
            await self.close()
            raise ParserError(f"{self.kind}: the worker stopped ({type(e).__name__})") from None
        if not isinstance(reply, dict) or not reply.get("ok"):
            raise ParserError(f"{self.kind}: {reply.get('error') if isinstance(reply, dict) else 'bad reply'}")
        return reply.get("result")

    async def close(self):
        worker, self.worker = self.worker, None
        if worker is None or worker.returncode is not None:
            self._clean()
            return
        try:
            worker.stdin.close()
        except OSError:
            pass
        if sys.platform == "win32":
            subprocess.run(
                [programs.system("taskkill"), "/T", "/F", "/PID", str(worker.pid)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False, **NO_WINDOW,
            )  # fmt: skip
        else:
            import signal

            try:
                os.killpg(worker.pid, signal.SIGKILL)
            except OSError:
                pass
        await worker.wait()
        self._clean()


def label_low(path):
    """Windows: let a Low integrity process (a confined program) write in this folder and what's created in it."""
    if sys.platform == "win32":
        subprocess.run(
            [programs.system("icacls"), str(path), "/setintegritylevel", "(OI)(CI)L", "/T", "/Q"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False, **NO_WINDOW,
        )  # fmt: skip


def run_program(argv, *, workdir, timeout, memory_mb=4096, env=None, network=True, confine=True):
    """Run another program under the worker's limits: its stdout (bytes, at most MAX_RESULT_MB), the tail of its
    stderr and the lockdown applied. On Windows it may write only in workdir (labelled Low); on Linux it keeps
    YEMU's user, since it reads the files YEMU wrote (so don't run YEMU as root). confine=False
    ([analysis].isolate_parsers off) runs it directly. Raises ParserError on timeout or when it can't start."""
    workdir = Path(workdir)
    stdout, stderr = workdir / "stdout", workdir / "stderr"
    env = {**os.environ, **(env or {})}
    if not confine:
        try:
            with open(stdout, "wb") as out, open(stderr, "wb") as err:
                proc = subprocess.run(
                    argv, cwd=workdir, stdin=subprocess.DEVNULL, stdout=out, stderr=err, env=env, timeout=timeout,
                    **NO_WINDOW,
                )  # fmt: skip
        except subprocess.TimeoutExpired:
            raise ParserError(f"{Path(argv[0]).name} took longer than {timeout} s and was stopped") from None
        except OSError as e:
            raise ParserError(f"{Path(argv[0]).name} could not start: {e}") from None
        return _program_output(stdout, stderr, proc.returncode, [])
    label_low(workdir)
    request = json.dumps({
        "program": [str(a) for a in argv], "cwd": str(workdir), "env": env, "network": network,
        "stdout": str(stdout), "stderr": str(stderr), "memory_mb": memory_mb, "cpu_seconds": timeout,
    }).encode()  # fmt: skip
    result = workdir / "result.json"
    result.touch()
    empty = tempfile.mkdtemp(prefix="yemu-parse-")  # not workdir: `python -m` would import what a program left there
    try:
        worker = subprocess.Popen(
            [*_worker_command(), "-", str(result)], cwd=empty, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, start_new_session=sys.platform != "win32", **NO_WINDOW,
        )  # fmt: skip
        try:
            worker.communicate(request, timeout=timeout + 30)
        except subprocess.TimeoutExpired:
            _kill_tree(worker)  # the program too
            raise ParserError(f"{Path(argv[0]).name} took longer than {timeout} s and was stopped") from None
    finally:
        _remove(empty)
    try:
        reply = json.loads(result.read_text(encoding="utf-8"))
    except ValueError:
        raise ParserError(f"the worker stopped (exit code {worker.returncode}) without a result") from None
    if not isinstance(reply, dict) or not reply.get("ok"):
        raise ParserError(str(reply.get("error") if isinstance(reply, dict) else "the worker failed"))
    return _program_output(stdout, stderr, reply.get("code"), reply.get("lockdown", []))


def _program_output(stdout, stderr, code, lockdown):
    if stdout.stat().st_size > MAX_RESULT_MB << 20:
        raise ParserError(f"the program's output is larger than {MAX_RESULT_MB} MB")
    with open(stderr, "rb") as f:
        f.seek(max(0, stderr.stat().st_size - 4000))
        tail = f.read().decode("utf-8", "replace")
    return {"stdout": stdout.read_bytes(), "stderr": tail, "code": code, "lockdown": lockdown}


# --- the worker's side ---------------------------------------------------------------------------------------------


def _limit_resources(memory_mb, cpu_seconds, processes=1, file_bytes=0):
    applied = []
    if sys.platform == "win32":
        applied += _windows_job(memory_mb, cpu_seconds, processes)
    else:
        import resource

        for limit, value, name in (
            (resource.RLIMIT_DATA, memory_mb << 20, "memory"),
            (resource.RLIMIT_CPU, cpu_seconds, "cpu"),
            (resource.RLIMIT_FSIZE, max(file_bytes, MAX_RESULT_MB << 20), "file-size"),
            (resource.RLIMIT_CORE, 0, None),
        ):
            try:
                resource.setrlimit(limit, (value, value))
                if name:
                    applied.append(name)
            except (ValueError, OSError):
                pass
    return applied


def _lockdown(program=False, network=True):
    """After every file is open and every module imported: no new privileges, processes, files or sockets. For a
    program (run_program): no new privileges, and no network unless it needs one; files stay open to it."""
    applied = []
    if sys.platform == "win32":
        if _windows_low_integrity():
            applied.append("low-integrity")
        return applied
    if not network and _no_network():
        applied.append("no-network")
    import ctypes
    import resource

    try:
        if ctypes.CDLL(None, use_errno=True).prctl(38, 1, 0, 0, 0) == 0:  # PR_SET_NO_NEW_PRIVS
            applied.append("no-new-privileges")
    except (OSError, AttributeError):
        pass
    if os.geteuid() == 0 and not program:  # never parse as root (a program reads YEMU's files: see run_program)
        try:
            os.setgroups([])
            os.setgid(65534)
            os.setuid(65534)
            applied.append("nobody")
        except OSError:
            pass
    if program:
        return applied
    try:
        resource.setrlimit(resource.RLIMIT_NPROC, (0, 0))
        applied.append("no-children")
    except (ValueError, OSError):
        pass
    try:
        # the lowest free descriptor becomes the limit: every slot below it is taken, so opening a file or socket
        # fails, while the descriptors already open (above it too) keep working
        free = os.open(os.devnull, os.O_RDONLY)
        os.close(free)
        resource.setrlimit(resource.RLIMIT_NOFILE, (free, free))
        applied.append("no-new-files")
    except (ValueError, OSError):
        pass
    return applied


def _no_network():
    """Linux: a network namespace of its own, with nothing in it but a loopback that is down. Needs unprivileged user
    namespaces (or root); best effort."""
    import ctypes

    try:
        libc = ctypes.CDLL(None, use_errno=True)
        # CLONE_NEWNET, plus CLONE_NEWUSER when not root (it grants the right to make the network namespace)
        flags = 0x40000000 | (0x10000000 if sys.platform != "win32" and os.geteuid() else 0)
        return libc.unshare(flags) == 0
    except (OSError, AttributeError):
        return False


def _windows_job(memory_mb, cpu_seconds, processes=1):
    if sys.platform != "win32":
        return []
    import ctypes
    from ctypes import wintypes

    class BASIC(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class EXTENDED(ctypes.Structure):
        _fields_ = [
            ("Basic", BASIC),
            ("IoInfo", ctypes.c_uint64 * 6),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateJobObjectW.restype = wintypes.HANDLE
    k32.GetCurrentProcess.restype = wintypes.HANDLE
    k32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    job = k32.CreateJobObjectW(None, None)
    if not job:
        return []
    info = EXTENDED()
    # PROCESS_TIME | ACTIVE_PROCESS | PROCESS_MEMORY | DIE_ON_UNHANDLED_EXCEPTION, and KILL_ON_JOB_CLOSE: a program
    # the worker started dies with it (up to 3: a pip launcher such as vol.exe starts python.exe)
    info.Basic.LimitFlags = 0x2 | 0x8 | 0x100 | 0x400 | (0x2000 if processes > 1 else 0)
    info.Basic.PerProcessUserTimeLimit = cpu_seconds * 10_000_000
    info.Basic.ActiveProcessLimit = processes
    info.ProcessMemoryLimit = memory_mb << 20
    if not k32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info)):  # ExtendedLimitInformation
        return []
    if not k32.AssignProcessToJobObject(job, k32.GetCurrentProcess()):
        return []
    _HELD.append(job)  # keep the job open for the worker's lifetime
    return ["memory", "cpu", "no-children" if processes == 1 else "few-children"]


def _windows_low_integrity():
    if sys.platform != "win32":
        return False
    import ctypes
    from ctypes import wintypes

    class SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.GetCurrentProcess.restype = wintypes.HANDLE
    adv.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    adv.ConvertStringSidToSidW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
    adv.GetLengthSid.argtypes = [ctypes.c_void_p]
    adv.SetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    token, sid = wintypes.HANDLE(), ctypes.c_void_p()
    if not adv.OpenProcessToken(k32.GetCurrentProcess(), 0x80 | 0x8, ctypes.byref(token)):  # ADJUST_DEFAULT|QUERY
        return False
    if not adv.ConvertStringSidToSidW("S-1-16-4096", ctypes.byref(sid)):  # Low mandatory level
        return False
    label = SID_AND_ATTRIBUTES(sid, 0x20)  # SE_GROUP_INTEGRITY
    size = ctypes.sizeof(label) + adv.GetLengthSid(sid)
    return bool(adv.SetTokenInformation(token, 25, ctypes.byref(label), size))  # TokenIntegrityLevel


def stream_main(argv):
    """The worker's side of Stream: set up, lock down, then a JSON line in, a JSON line out, until stdin closes."""
    kind, memory_mb, cpu_seconds = argv
    out = sys.stdout
    handle = STREAMS[kind]()
    lockdown = _limit_resources(int(memory_mb), int(cpu_seconds))
    lockdown += _lockdown()
    for line in sys.stdin:
        try:
            reply = {"ok": True, "result": handle(json.loads(line)), "lockdown": lockdown}
        except Exception as e:  # noqa: BLE001  (a bad request is reported; the worker carries on)
            reply = {"ok": False, "error": f"{type(e).__name__}: {e}"[:2000]}
        out.write(json.dumps(reply) + "\n")
        out.flush()
    return 0


def worker_main(argv):
    if argv and argv[0] == STREAM_FLAG:
        return stream_main(argv[1:])
    request_path, result_path = argv
    if request_path == "-":  # the request on stdin (how run() sends it)
        request = json.loads(sys.stdin.buffer.read())
    else:
        with open(request_path, encoding="utf-8") as f:
            request = json.load(f)
    out = open(result_path, "w", encoding="utf-8")  # noqa: SIM115  (opened before the lockdown, kept to the end)
    if "program" in request:
        return _program_main(request, out)
    try:
        # open the input first (imports, file handles, headers; a sample is mapped, not read), then limit, then
        # lock down: Windows refuses to map a file bigger than the job's memory limit, though mapping costs none
        parse = TASKS[request["task"]](request["args"])
        written = int(request["args"].get("max_bytes") or 0)  # an archive's file may be bigger than a result
        lockdown = _limit_resources(int(request["memory_mb"]), int(request["cpu_seconds"]), file_bytes=written)
        lockdown += _lockdown()
        json.dump({"ok": True, "result": parse(), "lockdown": lockdown}, out)
    except BaseException as e:  # noqa: BLE001  (MemoryError included: report it rather than die silently)
        out.seek(0)
        out.truncate()
        json.dump({"ok": False, "error": f"{type(e).__name__}: {e}"[:2000]}, out)
    finally:
        out.close()
    return 0


def _program_main(request, out):
    try:
        with open(request["stdout"], "wb") as stdout, open(request["stderr"], "wb") as stderr:
            lockdown = _limit_resources(int(request["memory_mb"]), int(request["cpu_seconds"]), processes=4)
            lockdown += _lockdown(program=True, network=bool(request["network"]))
            proc = subprocess.run(
                request["program"], cwd=request["cwd"], env=request["env"], stdin=subprocess.DEVNULL, stdout=stdout,
                stderr=stderr, timeout=int(request["cpu_seconds"]), **NO_WINDOW,
            )  # fmt: skip
        json.dump({"ok": True, "code": proc.returncode, "lockdown": lockdown}, out)
    except subprocess.TimeoutExpired:  # its own text is the whole command line
        name = Path(request["program"][0]).name
        json.dump({"ok": False, "error": f"{name} took longer than {request['cpu_seconds']} s and was stopped"}, out)
    except BaseException as e:  # noqa: BLE001
        out.seek(0)
        out.truncate()
        json.dump({"ok": False, "error": f"{type(e).__name__}: {e}"[:2000]}, out)
    finally:
        out.close()
    return 0


if __name__ == "__main__":
    sys.exit(worker_main(sys.argv[1:]))
