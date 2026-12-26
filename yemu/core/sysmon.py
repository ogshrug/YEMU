"""
Sysmon on Windows guests: installed with YEMU's configuration (yemu/guest/sysmon.xml), read from the event log
by record ID while the run goes on (Get-WinEvent, about once a second), and reduced to the sample's process tree
in the locked-down parser worker.

Process Monitor stays the record for processes, files and the registry. Sysmon adds what Procmon's log doesn't
show: threads started in other processes, access to lsass.exe, process tampering (hollowing, herpaderping),
DNS queries and unsigned modules loaded. It also gives the live view, and tells when logging was stopped.
"""

import logging
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from yemu import paths
from yemu.core.procmon import Followed

log = logging.getLogger(__name__)
LOG = "Microsoft-Windows-Sysmon/Operational"
SERVICE = "Sysmon64"
CONFIG = paths.PACKAGE_DIR / "guest" / "sysmon.xml"
EVENT = re.compile(r"<Event[ >].*?</Event>", re.S)
MAX_EVENTS = 200_000  # per run, like the other parsers' caps
# what only Sysmon sees; merged into Procmon's events at the end of the run
EXTRA = {("process", "inject"), ("process", "access"), ("process", "tamper"), ("network", "dns"), ("module", "load")}


async def binary():
    """Sysmon64.exe on the host (the pinned download, cached), for a VM provisioned before YEMU used Sysmon; None
    when it can't be had (offline, or Microsoft replaced the file and YEMU hasn't pinned the new one)."""
    import asyncio
    import os

    from yemu.core.provisioning import _extract
    from yemu.core.vm_provisioner import VMProvisioner

    def get():
        provisioner = VMProvisioner()
        out = os.path.join(provisioner.download_dir, "windows-tools")
        os.makedirs(out, exist_ok=True)
        return _extract(provisioner.download_sysmon(), "Sysmon64.exe", out)

    try:
        return await asyncio.to_thread(get)
    except Exception as e:  # noqa: BLE001  (Procmon carries the run without it)
        log.info(f"Sysmon is not available: {e}")
        return None


def query(last, count=500):
    """PowerShell for up to `count` events after record `last`, oldest first, as XML (Get-WinEvent hands back the
    log's own Unicode text; wevtutil's output goes through the console code page)."""
    return (
        f"Get-WinEvent -LogName '{LOG}' -FilterXPath '*[System[EventRecordID>{int(last)}]]' "
        f"-MaxEvents {int(count)} -Oldest -ErrorAction SilentlyContinue | ForEach-Object {{ $_.ToXml() }}"
    )


def _epoch(utc, skew):
    try:
        stamp = datetime.strptime(utc[:23], "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return 0.0
    return round(stamp - skew, 6)


def started(guid):
    """When a process started (epoch seconds), from its Sysmon process GUID ({machine-LLLL-HHHH-...}); 0 unknown."""
    parts = guid.strip("{}").split("-")
    try:
        return int(parts[2] + parts[1], 16) if len(parts) == 5 else 0
    except ValueError:
        return 0


def warm():
    """Load what parsing loads on first use (strptime's module, expat), before the worker locks down: after that
    it can't open a file, a module's included."""
    _epoch("2026-01-01 00:00:00.000", 0)
    ET.fromstring("<a/>")


def _name(image):
    return (image or "").replace("/", "\\").rsplit("\\", 1)[-1]


class Parser:
    """The events' XML in, YEMU's events out, chunk by chunk; the sample's tree is kept by process GUID (PIDs are
    reused). One for the live view and one for the end of the run, both in the parser worker."""

    def __init__(self, sample, skew=0.0):
        self.needle = (sample or "").lower()
        self.skew = float(skew)
        self.tree: dict[str, dict] = {}  # ProcessGuid -> pid, ppid, process_name, exe_path, cmdline
        self.since = 0  # when the sample's first process started (epoch seconds, the guest's clock)
        self.followed = Followed()
        self.last = 0  # the newest record ID seen
        self.count = 0

    def feed(self, text):
        """Events of the sample's tree from this chunk; self.last moves on."""
        if "<!" in text:  # an event's XML never has a DTD or a comment: a chunk with one isn't the log's
            raise ValueError("unexpected markup in the event log")
        out: list[dict] = []
        for raw in EVENT.findall(text):
            try:
                root = ET.fromstring(raw)
            except ET.ParseError:
                continue
            head = root.find("{*}System")
            system = {_tag(e): e for e in (head if head is not None else ())}
            try:
                self.last = max(self.last, int(system["EventRecordID"].text or 0))
                eid = int(system["EventID"].text or 0)
            except (KeyError, ValueError):
                continue
            data = {d.get("Name"): (d.text or "") for d in root.iterfind("{*}EventData/{*}Data")}
            if self.count < MAX_EVENTS:
                out.extend(self._event(eid, data))
        self.count += len(out)
        return out

    def _base(self, guid, data):
        proc = self.tree[guid]
        return {
            "pid": proc["pid"], "ppid": proc["ppid"], "process_name": proc["process_name"],
            "exe_path": proc["exe_path"], "cmdline": proc["cmdline"],
            "timestamp": _epoch(data.get("UtcTime", ""), self.skew), "source": "sysmon",
        }  # fmt: skip

    def _event(self, eid, d):
        guid = d.get("ProcessGuid", "")
        if eid == 1:
            parent = d.get("ParentProcessGuid", "")
            cmdline = d.get("CommandLine", "")
            if parent not in self.tree and self.needle not in cmdline.lower() and cmdline not in self.followed:
                return []
            self.followed.ran(d.get("Image", ""))
            if not self.tree:
                self.since = started(guid)
            self.tree[guid] = {
                "pid": d.get("ProcessId", ""), "ppid": d.get("ParentProcessId", "unknown"),
                "process_name": _name(d.get("Image")), "exe_path": d.get("Image", ""), "cmdline": cmdline,
            }  # fmt: skip
            image = d.get("Image", "")
            return [{**self._base(guid, d), "type": "process", "action": "execute", "path": image}]
        if eid in (8, 10):  # a thread started in, or a handle opened to, another process
            guid = d.get("SourceProcessGuid", "")
            target_guid = d.get("TargetProcessGuid", "")
            if guid not in self.tree or target_guid in self.tree:
                return []
            if eid == 8 and self.since and started(target_guid) >= self.since:
                # a process started during the run (as a rule the sample's own child, whose start Sysmon can miss
                # when it dies at once); hollowing one out shows as tampering (event 25)
                return []
            base = self._base(guid, d)
            target = {"path": d.get("TargetImage", ""), "target_pid": d.get("TargetProcessId", "")}
            if eid == 8:
                return [{**base, "type": "process", "action": "inject", **target}]
            return [{**base, "type": "process", "action": "access", **target, "access": d.get("GrantedAccess", "")}]
        if eid in (4, 16):  # Sysmon's own state: stopped, or its configuration changed
            state = d.get("State", "") if eid == 4 else "configuration changed"
            if eid == 4 and state.lower() != "stopped":
                return []
            return [{"type": "logging", "action": "stopped" if eid == 4 else "changed", "path": SERVICE,
                     "detail": state, "pid": "", "timestamp": _epoch(d.get("UtcTime", ""), self.skew),
                     "source": "sysmon"}]  # fmt: skip
        if guid not in self.tree:
            return []
        base = self._base(guid, d)
        if eid == 5:
            return [{**base, "type": "process", "action": "exit", "path": d.get("Image", "")}]
        if eid == 3:
            ip, port = d.get("DestinationIp", ""), d.get("DestinationPort", "")
            proto = d.get("Protocol", "tcp")
            return [{**base, "type": "network", "action": "connect", "path": f"{ip}:{port}", "dst_ip": ip,
                     "dst_port": port, "proto": proto}]  # fmt: skip
        if eid == 11:
            self.followed.wrote(d.get("TargetFilename", ""))
            return [{**base, "type": "file", "action": "write", "path": d.get("TargetFilename", ""), "created": True}]
        if eid == 26:
            return [{**base, "type": "file", "action": "delete", "path": d.get("TargetFilename", "")}]
        if eid in (12, 13, 14):
            kind = d.get("EventType", "")
            action = {"CreateKey": "create", "SetValue": "set", "DeleteKey": "delete", "DeleteValue": "delete",
                      "RenameKey": "rename"}.get(kind, "set")  # fmt: skip
            return [{**base, "type": "registry", "action": action, "path": d.get("TargetObject", ""),
                     "data": d.get("Details", "")[:400]}]  # fmt: skip
        if eid == 22:
            name = d.get("QueryName", "")
            return [{**base, "type": "network", "action": "dns", "query": name, "path": name}]
        if eid == 25:
            return [{**base, "type": "process", "action": "tamper", "path": d.get("Image", ""),
                     "detail": d.get("Type", "")}]  # fmt: skip
        if eid == 7:
            return [{**base, "type": "module", "action": "load", "path": d.get("ImageLoaded", ""),
                     "signed": d.get("Signed", ""), "sha256": _sha256(d.get("Hashes", ""))}]  # fmt: skip
        return []


def _tag(element):
    return element.tag.rsplit("}", 1)[-1]


def _sha256(hashes):
    m = re.search(r"SHA256=([0-9A-Fa-f]{64})", hashes)
    return m.group(1).lower() if m else ""


def merge(procmon_events, sysmon_events):
    """Procmon's events with what only Sysmon saw, in time order (the heuristics read events in order)."""
    extra = [e for e in sysmon_events if (e.get("type"), e.get("action")) in EXTRA or e.get("type") == "logging"]
    if not extra:
        return procmon_events
    merged = [(e.get("timestamp") or 0, 0, i, e) for i, e in enumerate(procmon_events)]
    merged += [(e.get("timestamp") or 0, 1, i, e) for i, e in enumerate(extra)]
    return [e for *_, e in sorted(merged, key=lambda m: m[:3])]
