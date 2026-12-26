"""
The eBPF tracer's records (yemu/guest/trace.bt, written by `bpftrace -f json`) as strace -ff logs, one per process,
so BehaviourMonitor parses both tracers the same way. The records come from the guest: anything in them may be
crafted by the sample, so every field is checked and nothing in them is trusted beyond its own process's log.
"""

import ipaddress
import json
import re
from collections import defaultdict

from yemu import paths

MAX_ARGS = 24
MAX_LINES = 1_000_000  # what a parser worker's memory holds; the rest is counted as lost
MAX_REPEATS = 20  # the same file asked for in vain by the same thread: more of them say nothing new
MAX_SEEN = 100_000

# x86-64 syscall numbers of the syscalls trace.bt follows
SYSCALLS = {
    1: "write", 2: "open", 3: "close", 18: "pwrite64", 20: "writev", 42: "connect", 44: "sendto", 46: "sendmsg",
    59: "execve", 80: "chdir", 82: "rename", 83: "mkdir", 84: "rmdir", 85: "creat", 86: "link", 87: "unlink",
    88: "symlink", 90: "chmod", 257: "openat", 258: "mkdirat", 263: "unlinkat", 264: "renameat", 265: "linkat",
    266: "symlinkat", 268: "fchmodat", 307: "sendmmsg", 316: "renameat2", 322: "execveat", 437: "openat2",
    452: "fchmodat2",
}  # fmt: skip
LOOKUPS = {nr for nr, name in SYSCALLS.items() if name in ("open", "openat", "openat2")}
# Linux errno names (the host may be Windows, whose errno numbers differ)
ERRNO = {
    1: "EPERM", 2: "ENOENT", 3: "ESRCH", 4: "EINTR", 5: "EIO", 7: "E2BIG", 8: "ENOEXEC", 9: "EBADF", 11: "EAGAIN",
    12: "ENOMEM", 13: "EACCES", 14: "EFAULT", 16: "EBUSY", 17: "EEXIST", 18: "EXDEV", 20: "ENOTDIR", 21: "EISDIR",
    22: "EINVAL", 24: "EMFILE", 26: "ETXTBSY", 27: "EFBIG", 28: "ENOSPC", 30: "EROFS", 31: "EMLINK", 32: "EPIPE",
    36: "ENAMETOOLONG", 39: "ENOTEMPTY", 40: "ELOOP", 88: "ENOTSOCK", 95: "EOPNOTSUPP", 97: "EAFNOSUPPORT",
    98: "EADDRINUSE", 99: "EADDRNOTAVAIL", 101: "ENETUNREACH", 104: "ECONNRESET", 110: "ETIMEDOUT",
    111: "ECONNREFUSED", 113: "EHOSTUNREACH", 114: "EALREADY", 115: "EINPROGRESS",
}  # fmt: skip
OPEN_FLAGS = (
    (0o100, "O_CREAT"), (0o200, "O_EXCL"), (0o1000, "O_TRUNC"), (0o2000, "O_APPEND"), (0o4000, "O_NONBLOCK"),
    (0o200000, "O_DIRECTORY"), (0o2000000, "O_CLOEXEC"),
)  # fmt: skip
AT_FDCWD = -100
NUMBER = re.compile(r"-?[0-9]{1,20}")  # any 64-bit one; int() refuses one of thousands of digits
HEX = re.compile(r"\\x([0-9a-fA-F]{2})")


SCRIPT = paths.PACKAGE_DIR / "guest" / "trace.bt"  # the bpftrace program pushed into the guest


def _quote(value):
    """A strace string literal of text or bytes: printable ASCII as is, everything else escaped."""
    out = []
    for b in value if isinstance(value, bytes) else value.encode("utf-8", "surrogateescape"):
        c = chr(b)
        out.append("\\" + c if c in '"\\' else c if 32 <= b < 127 else f"\\x{b:02x}")
    return '"' + "".join(out) + '"'


def _bytes_literal(hex_text, length):
    data = bytes(int(h, 16) for h in HEX.findall(hex_text))
    return _quote(data[:length] if length >= 0 else data)


def _dirfd(n):
    return "AT_FDCWD" if n == AT_FDCWD else str(n)


def _flags(n):
    names = [("O_RDONLY", "O_WRONLY", "O_RDWR", "O_ACCMODE")[n & 3]]
    names += [name for bit, name in OPEN_FLAGS if n & bit]
    return "|".join(names)


def _sockaddr(values, length):
    b = [v & 0xFF for v in values[:24]] + [0] * (24 - len(values[:24]))
    family = b[0] | b[1] << 8
    port = b[2] << 8 | b[3]
    if family == 2:
        ip = ".".join(map(str, b[4:8]))
        return f'{{sa_family=AF_INET, sin_port=htons({port}), sin_addr=inet_addr("{ip}")}}, {length}'
    if family == 10:
        ip = str(ipaddress.IPv6Address(bytes(b[8:24])))
        return (
            f"{{sa_family=AF_INET6, sin6_port=htons({port}), sin6_flowinfo=htonl(0), "
            f'inet_pton(AF_INET6, "{ip}", &sin6_addr), sin6_scope_id=0}}, {length}'
        )
    if family == 1:
        return f"{{sa_family=AF_UNIX}}, {length}"
    return f"{{sa_family={family}}}, {length}"


def _call(name, nr_args, text, second, argv):
    """The syscall with its arguments, as strace writes it (only what BehaviourMonitor reads is filled in)."""
    n1, n2, n3 = nr_args
    if name == "execve":
        return f"execve({_quote(text)}, [{', '.join(map(_quote, argv))}], 0x0 /* vars */)"
    if name == "execveat":
        return f"execveat({_dirfd(n3)}, {_quote(text)}, [{', '.join(map(_quote, argv))}], 0x0, 0)"
    if name == "open":
        return f"open({_quote(text)}, {_flags(n1)}, 0{n2 & 0o7777:o})"
    if name == "openat":
        return f"openat({_dirfd(n3)}, {_quote(text)}, {_flags(n1)}, 0{n2 & 0o7777:o})"
    if name == "openat2":
        return f"openat2({_dirfd(n3)}, {_quote(text)}, {{flags={_flags(n1)}, mode=0{n2 & 0o7777:o}}}, 24)"
    if name == "creat":
        return f"creat({_quote(text)}, 0{n1 & 0o7777:o})"
    if name in ("write", "pwrite64"):
        return f'{name}({n1}, "", 0)'
    if name == "writev":
        return f"writev({n1}, [], 0)"
    if name == "close":
        return f"close({n1})"
    if name in ("chdir", "unlink", "rmdir"):
        return f"{name}({_quote(text)})"
    if name == "unlinkat":
        return f"unlinkat({_dirfd(n3)}, {_quote(text)}, {n1})"
    if name in ("mkdir", "chmod"):
        return f"{name}({_quote(text)}, 0{n1 & 0o7777:o})"
    if name in ("mkdirat", "fchmodat", "fchmodat2"):
        return f"{name}({_dirfd(n3)}, {_quote(text)}, 0{n1 & 0o7777:o})"
    if name in ("rename", "link", "symlink"):
        return f"{name}({_quote(text)}, {_quote(second[1] if second else '')})"
    if name in ("renameat", "renameat2", "linkat"):
        new_fd, new = second or (AT_FDCWD, "")
        return f"{name}({_dirfd(n3)}, {_quote(text)}, {_dirfd(new_fd)}, {_quote(new)}, 0)"
    if name == "symlinkat":
        new_fd, new = second or (AT_FDCWD, "")
        return f"symlinkat({_quote(text)}, {_dirfd(new_fd)}, {_quote(new)})"
    if name == "connect":
        values = [int(v) for v in text.split()[:24] if NUMBER.fullmatch(v)]
        return f"connect({n1}, {_sockaddr(values, n2)})"
    if name == "sendto":
        return f"sendto({n1}, {_bytes_literal(text, n2)}, {n2}, 0, NULL, 0)"
    if name in ("sendmsg", "sendmmsg"):
        return f"{name}({n1}, {{msg_iov=[{{iov_base={_bytes_literal(text, n2)}, iov_len={n2}}}]}}, 1, 0)"
    return f"{name}()"


def _result(ret):
    if ret is None:
        return "?"
    return str(ret) if ret >= 0 else f"-1 {ERRNO.get(-ret, f'E{-ret}')}"


def records(lines):
    """(kind, pid, tid, ns, nr, n1, n2, n3, text) for each well-formed record; and how many events are missing, lost
    by bpftrace or past MAX_LINES. A sample can look for the same missing files millions of times (Mirai polls /proc
    without a pause): each thread's failed opens of one path are kept MAX_REPEATS times."""
    out: list[tuple] = []
    lost = 0
    opening: dict[int, tuple] = {}  # tid -> its open that hasn't returned yet
    failed: dict[tuple, int] = {}  # (tid, syscall, folder, path) -> times it failed
    for line in lines:
        if len(out) >= MAX_LINES:
            lost += 1
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if not isinstance(rec, dict):
            continue
        if rec.get("type") == "lost_events":
            data = rec.get("data")
            count = data.get("events") if isinstance(data, dict) else 0
            lost += count if isinstance(count, int) and 0 <= count < 1 << 63 else 0
            continue
        data = rec.get("data")
        if rec.get("type") != "printf" or not isinstance(data, str) or " :: " not in data:
            continue
        head, text = data.split(" :: ", 1)
        fields = head.split()
        if len(fields) != 8 or len(fields[0]) != 1 or not all(NUMBER.fullmatch(f) for f in fields[1:]):
            continue
        kind, *nums = fields
        pid, tid, ns, nr, n1, n2, n3 = map(int, nums)
        rec = (kind, pid, tid, ns, nr, n1, n2, n3, text[:-1] if text.endswith("\n") else text)
        if kind == "E":
            if tid in opening:
                out.append(opening.pop(tid))
            if nr in LOOKUPS:
                opening[tid] = rec
                continue
        elif kind in "RX" and tid in opening:
            call = opening.pop(tid)
            if kind == "R" and n1 < 0 and ns >= call[3]:
                key = (tid, call[4], call[7], call[8])
                if key in failed or len(failed) < MAX_SEEN:
                    failed[key] = failed.get(key, 0) + 1
                    if failed[key] > MAX_REPEATS:
                        continue
            out.append(call)
        out.append(rec)
    out.extend(opening.values())
    return out, lost


def to_strace(lines):
    """[(log, pid)] in strace -ff -ttt format, and a summary: records, processes, lost events, the roots' pids."""
    recs, lost = records(lines)
    clock = next(((r[5], r[8]) for r in recs if r[0] == "T"), None)
    try:
        offset = float(clock[1]) - clock[0] / 1e9 if clock else 0.0
    except ValueError:
        offset = 0.0
    # each CPU has its own buffer, so the records arrive slightly out of order: the kernel's clock puts them back
    recs.sort(key=lambda r: r[3])
    logs: dict[int, list[str]] = defaultdict(list)
    pending: dict[int, dict] = {}  # tid -> its syscall in progress
    roots = []

    def stamp(ns):
        return f"{offset + ns / 1e9:.6f}"

    def finish(tid, ret):
        call = pending.pop(tid, None)
        if call:
            text = _call(call["name"], call["args"], call["text"], call["second"], call["argv"])
            logs[call["pid"]].append(f"{stamp(call['ns'])} {text} = {_result(ret)}")

    for kind, pid, tid, ns, nr, n1, n2, n3, text in recs:
        if kind == "P":
            roots.append(pid)
            logs[pid]  # noqa: B018  (a root with no syscalls of its own still gets a log)
        elif kind == "C":
            logs[pid].append(f"{stamp(ns)} clone(child_stack=NULL, flags=SIGCHLD) = {n1}")
            logs[n1]  # noqa: B018
        elif kind == "E" and nr in SYSCALLS:
            finish(tid, None)  # a syscall that never returned (the process died in it)
            pending[tid] = {"pid": pid, "ns": ns, "name": SYSCALLS[nr], "args": (n1, n2, n3), "text": text,
                            "second": None, "argv": []}  # fmt: skip
        elif kind == "A" and tid in pending and len(pending[tid]["argv"]) < MAX_ARGS:
            pending[tid]["argv"].append(text)
        elif kind == "S" and tid in pending:
            pending[tid]["second"] = (n3, text)
        elif kind == "R":
            finish(tid, n1)
        elif kind == "X":
            finish(tid, None)
            logs[pid].append(f"{stamp(ns)} +++ exited with {(n1 >> 8) & 0xFF} +++")
    for tid in list(pending):
        finish(tid, None)
    summary = {"records": len(recs), "processes": len(logs), "lost": lost, "roots": roots}
    return [("\n".join(lines) + "\n", str(pid)) for pid, lines in sorted(logs.items())], summary


class LiveParser:
    """The trace as it grows, chunk by chunk, for the live view: new processes, the programs they run, exits.
    Approximate by design (an execve's arguments split across two chunks come out short); the full log, parsed at
    the end of the run, is what the report and the score use."""

    def __init__(self):
        self.offset = None  # epoch seconds at the kernel's ns 0, from the BEGIN record
        self.pending: dict[int, dict] = {}  # tid -> the execve it's in: pid, ns, path, argv
        self.parents: dict[int, int] = {}  # pid -> parent pid

    def _time(self, ns):
        return round(self.offset + ns / 1e9, 6) if self.offset is not None else 0

    def _flush(self, tid, out):
        call = self.pending.pop(tid, None)
        if call:
            argv = call["argv"] or [call["path"]]
            out.append({
                "type": "process", "action": "execute", "pid": str(call["pid"]),
                "ppid": str(self.parents.get(call["pid"], "unknown")), "path": call["path"],
                "cmdline": " ".join(argv)[:1000], "process_name": call["path"].rsplit("/", 1)[-1],
                "timestamp": self._time(call["ns"]),
            })  # fmt: skip

    def feed(self, lines):
        """Records in, events out ({type: process, action: fork | execute | exit, ...})."""
        recs, lost = records(lines)
        out: list[dict] = []
        for kind, pid, tid, ns, nr, n1, _n2, _n3, text in recs:
            if kind == "T":
                try:
                    self.offset = float(text) - n1 / 1e9
                except ValueError:
                    pass
            elif kind == "C":
                self.parents[n1] = pid
                out.append({"type": "process", "action": "fork", "pid": str(n1), "ppid": str(pid),
                            "timestamp": self._time(ns)})  # fmt: skip
            elif kind == "E" and nr in (59, 322):
                self._flush(tid, out)
                self.pending[tid] = {"pid": pid, "ns": ns, "path": text[:400], "argv": []}
            elif kind == "A" and tid in self.pending:
                if len(self.pending[tid]["argv"]) < MAX_ARGS:
                    self.pending[tid]["argv"].append(text[:400])
            elif kind == "R" and tid in self.pending:
                if n1 == 0:  # the program really started
                    self._flush(tid, out)
                else:
                    self.pending.pop(tid)
            elif kind == "X":
                self._flush(tid, out)
                out.append({"type": "process", "action": "exit", "pid": str(pid), "code": (n1 >> 8) & 0xFF,
                            "timestamp": self._time(ns)})  # fmt: skip
            elif tid in self.pending:  # another syscall: the execve returned without a record we saw
                self._flush(tid, out)
        return {"events": out, "lost": lost}
