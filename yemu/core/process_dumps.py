"""
Process dumps: the memory regions in the sample's own processes that look like injected or unpacked code, copied out
at the end of the run (Linux guests).

A region qualifies when it is executable and either writable or has no file behind it (anonymous memory, not the
kernel's [vdso]/[vsyscall]). The guest lists them from /proc/<pid>/maps and copies each with dd from
/proc/<pid>/mem; YEMU pulls them with a size cap, names them by content, and YARA-scans them in the locked-down
worker. Unlike the Volatility pass this needs no memory image or kernel symbols, and the bytes are kept.
"""

import hashlib
import re
import shlex
from pathlib import Path

from yemu import paths
from yemu.core.memory_forensics import JIT_RUNTIMES

MAX_REGIONS = 32
MAX_REGION = 16 << 20
MAX_TOTAL = 64 << 20
KERNEL = ("[vdso]", "[vsyscall]", "[vvar]", "[vvar_vclock]", "[uprobes]")
_LINE = re.compile(r"^(\d{1,10}) ([0-9a-f]{1,16})-([0-9a-f]{1,16}) ([rwxps-]{4})(?: (.*))?$")


def no_file(path):
    """Memory no file on disk backs: anonymous, shared anonymous (/dev/zero), memfd, or a deleted file."""
    return not path or path.startswith(("/dev/zero", "/memfd:", "memfd:", "[anon")) or path.endswith("(deleted)")


def list_command(pids):
    """A guest command printing "pid start-end perms path" for each candidate region of these processes."""
    ids = " ".join(str(int(p)) for p in pids)
    kernel = " ".join(KERNEL)
    return (
        f"for p in {ids}; do [ -r /proc/$p/maps ] || continue; "
        "while read -r range perms off dev inode path; do "
        'case "$perms" in *x*) ;; *) continue;; esac; '
        f'case " {kernel} " in *" $path "*) continue;; esac; '
        'case "$perms" in *w*) ;; *) [ -z "$path" ] || case "$path" in "["*) ;; *) continue;; esac;; esac; '
        'echo "$p $range $perms $path"; '
        "done < /proc/$p/maps; done 2>/dev/null | head -n 200"
    )


def parse_list(text):
    """[{pid, start, end, perms, path}] from list_command's output: the guest's, so every line is checked."""
    regions = []
    for line in text.splitlines():
        m = _LINE.match(line.strip())
        if not m:
            continue
        start, end = int(m.group(2), 16), int(m.group(3), 16)
        if end <= start:
            continue
        regions.append({
            "pid": int(m.group(1)), "start": start, "end": end, "perms": m.group(4), "path": (m.group(5) or "")[:200],
        })  # fmt: skip
    return regions


def choose(regions):
    """The regions to copy, within the caps: anonymous ones first, then writable and executable ones."""
    chosen: list[dict] = []
    total = 0
    for r in sorted(regions, key=lambda r: (not no_file(r["path"]), r["end"] - r["start"])):
        size = min(r["end"] - r["start"], MAX_REGION)
        if len(chosen) >= MAX_REGIONS or total + size > MAX_TOTAL:
            continue
        chosen.append({**r, "size": size, "truncated": size < r["end"] - r["start"]})
        total += size
    return chosen


def dump_command(region, guest_file):
    """Copies one region out of the process's memory (GNU dd reads /proc/<pid>/mem at byte offsets)."""
    return (
        f"dd if=/proc/{int(region['pid'])}/mem of={shlex.quote(guest_file)} bs=1M iflag=skip_bytes,count_bytes "
        f"skip={int(region['start'])} count={int(region['size'])} status=none 2>/dev/null; "
        f"stat -c %s {shlex.quote(guest_file)} 2>/dev/null"
    )


def header(data):
    if data[:4] == b"\x7fELF":
        return "ELF"
    if data[:2] == b"MZ":
        return "PE"
    return ""


def describe(region, data, names):
    """The report's row for a dumped region: what it is and whether it counts against the sample."""
    process = names.get(region["pid"], "")
    kind = "anonymous" if no_file(region["path"]) else region["path"]
    jit = process in JIT_RUNTIMES
    return {
        "pid": region["pid"], "process": process[:64], "start": hex(region["start"]), "end": hex(region["end"]),
        "perms": region["perms"], "backing": kind, "size": len(data), "truncated": region["truncated"],
        "sha256": hashlib.sha256(data).hexdigest(), "header": header(data),
        "first_bytes": data[:16].hex(" "), "zero": not any(data[:4096]),
        # a JIT runtime keeps such memory by design: only a whole executable there counts
        "scored": bool(data) and any(data[:4096]) and (not jit or bool(header(data))),
    }  # fmt: skip


def folder(analysis_id):
    return paths.captures_dir() / f"{analysis_id}-dumps"


async def collect(cmd, pull, scan, pids, names, analysis_id, workdir, notify):
    """Lists, copies, pulls and scans the regions. cmd(command) -> output; pull(guest, local, max_bytes) -> bool;
    scan(local path) -> YARA matches. Returns {"regions": [...], "matches": [...]}."""
    regions = choose(parse_list(await cmd(list_command(pids))))
    if not regions:
        return {"regions": [], "matches": []}
    notify(f"Dumping {len(regions)} suspicious memory region(s) from the sample's processes...")
    out, matches, local_dir = [], [], folder(analysis_id)
    local_dir.mkdir(parents=True, exist_ok=True)
    for i, region in enumerate(regions):
        guest_file = f"{workdir}/region-{i}.bin"
        size = (await cmd(dump_command(region, guest_file))).strip()
        if not size.isdigit() or not int(size):
            continue
        staged = local_dir / f".region-{i}"
        if not await pull(guest_file, str(staged), MAX_REGION):
            continue
        data = staged.read_bytes()[:MAX_REGION]
        row = describe(region, data, names)
        local = local_dir / f"{row['sha256']}.bin"  # named by content: nothing guest-chosen on the host
        staged.replace(local)
        found = await scan(str(local))
        for m in found:
            m.update(source="dump", pid=region["pid"], region=row["start"])
        row["yara"] = sorted({m["rule"] for m in found})
        row["file"] = local.name
        matches += found
        out.append(row)
    await cmd(f"rm -f {shlex.quote(workdir)}/region-*.bin")
    return {"regions": out, "matches": matches}


def findings(dumps):
    """(score findings, reasons) for the dumped regions that count."""
    ours = [r for r in dumps.get("regions", []) if r["scored"]]
    if not ours:
        return {}, []
    first = next((r for r in ours if r["header"]), ours[0])
    what = f"a whole {first['header']} executable" if first["header"] else "code"
    text = (
        f"{first['process'] or 'The sample'} (PID {first['pid']}) holds {what} in {first['perms']} "
        f"{'memory with no file behind it' if first['backing'] == 'anonymous' else 'memory'} at {first['start']}"
        + (f", and {len(ours) - 1} more such region(s)" if len(ours) > 1 else "")
        + " (injected or unpacked code; dumped)."
    )
    return {"memory_injected": len(ours)}, [{"kind": "memory", "text": text}]


def local_path(analysis_id, row):
    return Path(folder(analysis_id)) / row["file"]
