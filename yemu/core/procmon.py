"""
Process Monitor CSV (default columns) -> YEMU behaviour events, for Windows guests.

Only the sample's process tree is kept: the processes whose command line names the sample, and everything
they start. Events use the same shapes as the strace parser (process/file/network), plus "registry".
"""

import csv
import re
from datetime import datetime

TIME = re.compile(r"(\d+):(\d+):(\d+)(?:\.(\d+))?\s*([AP]M)?", re.I)
CREATED = re.compile(r"Disposition: (?:Create|OverwriteIf|Overwrite|Supersede)\b|OpenResult: (?:Created|Overwritten)")
WRITE_ACCESS = re.compile(r"Desired Access: [^,]*(?:Write|Generic All|Append)", re.I)
CHILD = re.compile(r"PID: (\d+), Command line: (.*)$")
START = re.compile(r"Parent PID: (\d+), Command line: (.*?)(?:, Current directory: |$)")
RENAMED = re.compile(r"FileName: (.*?)(?:, |$)")
REG_DATA = re.compile(r"Type: (REG_\w+).*?Data: (.*)$")
# the operations that become events (the Set... ones have variants: SetRenameInformationEx, ...)
RECORDED = {
    "Process Create", "Process Exit", "CreateFile", "WriteFile", "SetBasicInformationFile", "RegSetValue",
    "RegCreateKey", "RegDeleteValue", "RegDeleteKey", "TCP Connect", "UDP Send",
}  # fmt: skip
RECORDED_PREFIXES = ("SetDispositionInformation", "SetRenameInformation")
EXIT = re.compile(r"Exit Status: (-?\d+)")
HIDDEN_ATTR = re.compile(r"FileAttributes: ([A-Z]*[HS][A-Z]*)\b")

# a program, script or shortcut the sample can leave for someone else to start
STARTABLE = re.compile(r"\.(?:exe|dll|scr|com|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|msi|cpl|pif)$", re.I)
INSTALLER_SERVICE = re.compile(r"msiexec\.exe\"?\s+/V\s*$", re.I)


class Followed:
    """What makes a process the sample's although something else started it: it runs a file the sample's processes
    wrote (Explorer, a task or a service starts those), or it is the Windows Installer service at work for them."""

    def __init__(self):
        self.made, self.installs = set(), False

    def wrote(self, path):
        if STARTABLE.search(path):
            self.made.add(path.lower())

    def ran(self, name):
        self.installs = self.installs or name.lower().endswith("msiexec.exe")

    def __contains__(self, cmdline):
        if self.installs and INSTALLER_SERVICE.search(cmdline):
            return True
        low = cmdline.lower()
        return any(path in low for path in self.made)


def _epoch(time_of_day, day, skew=0.0):
    m = TIME.match(time_of_day or "")
    if not m:
        return 0.0
    h, mi, s, frac, ampm = m.groups()
    h = int(h) % 12 + (12 if (ampm or "").upper() == "PM" else 0) if ampm else int(h)
    # the guest's local time (day carries its UTC offset when known), moved back by how far its clock is ahead
    stamp = datetime(day.year, day.month, day.day, h, int(mi), int(s), tzinfo=day.tzinfo).timestamp() - skew
    return stamp + float(f"0.{frac}") if frac else stamp


def parse_procmon_csv(lines, sample_path, day=None, skew=0.0, roots=(), after_reboot=False):
    """lines: the CSV text, line by line; sample_path: the sample's path in the guest; day: the run's date in the
    guest; skew: seconds the guest's clock is ahead of the host's. roots: more names that make a process the
    sample's (what it left to start after a reboot). after_reboot: the log is from after the guest restarted; its
    PIDs are renamed r<pid>, since Windows hands the same numbers out again."""
    day = day or datetime.now()
    needles = [n for n in (sample_path.lower(), *(r.lower() for r in roots)) if n]
    procs: dict[str, dict] = {}  # pid -> process_name, exe_path, cmdline, ppid (sample tree only)
    # (pid, action, path, worked) -> event: one event per file or key per process, not per call. An installer looks
    # for a file (not there) and then makes it: both are kept, or cleaning up would look like deleting someone's file
    seen: dict[tuple, dict] = {}
    events = []
    followed = Followed()

    def add(base, etype, action, target, **extra):
        key = (base["pid"], action, target, "result" in base)
        if key not in seen:
            seen[key] = {**base, "type": etype, "action": action, "path": target, **extra}
            events.append(seen[key])
        elif extra.get("created"):
            seen[key]["created"] = True

    def executed(pid, row, image):
        # like strace's execve, the event belongs to the new process, so the tree shows its own command line
        proc = procs[pid]
        name = proc.get("process_name") or image.replace("/", "\\").rsplit("\\", 1)[-1]
        base = {
            "pid": pid,
            "ppid": proc["ppid"],
            "process_name": name,
            "exe_path": image or "[unreadable]",
            "cmdline": proc["cmdline"],
            "timestamp": _epoch(row.get("Time of Day", ""), day, skew),
            "syscall": row.get("Operation", ""),
            "raw": f"{row.get('Operation', '')} {image}"[:400],
        }
        add(base, "process", "execute", image, cmdline=proc["cmdline"])

    # a log has millions of rows, nearly all of them other processes': those go before anything is built from them
    reader = csv.reader(lines)
    header = next(reader, [])
    if "Operation" not in header or "PID" not in header:
        return []
    op_column, pid_column = header.index("Operation"), header.index("PID")
    needed = max(op_column, pid_column)
    for cells in reader:
        if len(cells) <= needed:
            continue
        op, pid = cells[op_column], cells[pid_column]
        if op != "Process Start" and (pid not in procs or not (op in RECORDED or op.startswith(RECORDED_PREFIXES))):
            continue
        row = dict(zip(header, cells, strict=False))
        path, result, detail = row.get("Path", "") or "", row.get("Result", ""), row.get("Detail", "") or ""
        if op == "Process Start":
            m = START.search(detail)
            cmdline = m.group(2) if m else ""
            low = cmdline.lower()
            # started on the sample, or on what it left
            root = pid not in procs and (any(n in low for n in needles) or cmdline in followed)
            if root:
                procs[pid] = {"ppid": m.group(1) if m else "unknown", "cmdline": cmdline}
            if pid in procs:
                procs[pid]["process_name"] = row.get("Process Name", "")
                followed.ran(row.get("Process Name", ""))
                if row.get("Image Path"):  # not a default column; Process Create rows give it otherwise
                    procs[pid]["exe_path"] = row["Image Path"]
            if root:
                executed(pid, row, procs[pid].get("exe_path") or row.get("Process Name", ""))
            continue
        if op == "Process Exit":  # Windows hands the PID out again: whatever gets it next isn't the sample's
            if m := EXIT.search(detail):
                proc = procs[pid]
                base = {"pid": pid, "ppid": proc["ppid"], "process_name": proc.get("process_name", ""),
                        "timestamp": _epoch(row.get("Time of Day", ""), day, skew), "syscall": op}  # fmt: skip
                add(base, "process", "exit", proc.get("exe_path") or "", code=int(m.group(1)) & 0xFFFFFFFF)
            del procs[pid]
            continue
        proc = procs[pid]
        base = {
            "pid": pid,
            "ppid": proc.get("ppid", "unknown"),
            "process_name": proc.get("process_name") or row.get("Process Name", ""),
            "exe_path": proc.get("exe_path", "") or "[unreadable]",
            "cmdline": proc.get("cmdline", ""),
            "timestamp": _epoch(row.get("Time of Day", ""), day, skew),
            "syscall": op,
            "raw": f"{op} {path} {detail}"[:400],
        }
        if result and result != "SUCCESS":
            base["result"] = result

        if op == "Process Create":
            m = CHILD.search(detail)
            if m and result == "SUCCESS":
                procs[m.group(1)] = {"ppid": pid, "cmdline": m.group(2), "exe_path": path}
                executed(m.group(1), row, path)
        elif op == "CreateFile":
            if CREATED.search(detail):
                if "result" not in base:
                    followed.wrote(path)
                add(base, "file", "write", path, created=True)
            elif WRITE_ACCESS.search(detail):
                add(base, "file", "write", path)
            else:
                add(base, "file", "open", path)
        elif op == "WriteFile":
            add(base, "file", "write", path)
        elif op == "SetBasicInformationFile" and (m := HIDDEN_ATTR.search(detail)):
            add(base, "file", "hide", path, attributes=m.group(1))  # made hidden or system (Explorer won't show it)
        elif op.startswith("SetDispositionInformation") and ("Delete: True" in detail or "DELETE" in detail):
            add(base, "file", "delete", path)
        elif op.startswith("SetRenameInformation"):
            m = RENAMED.search(detail)
            if m and "result" not in base:
                followed.wrote(m.group(1))
            add(base, "file", "rename", m.group(1) if m else path, src=path)
        elif op == "RegSetValue":
            m = REG_DATA.search(detail)
            kind, data = m.groups() if m else ("", "")
            add(base, "registry", "set", path, data=data[:200], reg_type=kind)
        elif op == "RegCreateKey" and "REG_CREATED_NEW_KEY" in detail:
            add(base, "registry", "create", path)
        elif op in ("RegDeleteValue", "RegDeleteKey"):
            add(base, "registry", "delete", path)
        elif op in ("TCP Connect", "UDP Send") and " -> " in path:
            dst = path.split(" -> ", 1)[1]
            ip, _, port = dst.rpartition(":")
            proto = "tcp" if op.startswith("TCP") else "udp"
            add(base, "network", "connect", dst, dst_ip=ip, dst_port=port, proto=proto, source="procmon")
    if after_reboot:
        for e in events:
            e["after_reboot"] = True
            e["pid"] = f"r{e['pid']}"
            if str(e.get("ppid", "")).isdigit():
                e["ppid"] = f"r{e['ppid']}"
    return events
