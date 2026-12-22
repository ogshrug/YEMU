"""
Memory forensics: the guest's RAM at the end of the run, read with Volatility 3.

The backend writes the running guest's memory to a file on the host (an ELF core: QEMU's dump-guest-memory, or
libvirt's memory-only core dump). Volatility then reads from it what tools inside the guest can be lied to about:
the processes, walked from the kernel's list and found by scanning memory (a process unlinked to hide is in the
scan only), code injected into processes (memory that is executable and writable, or executable with no file
behind it), the open sockets, and on Linux the system call table (a rootkit's hook points outside the kernel).

Volatility comes with YEMU (a dependency, and in the release builds; its own license, the VSL) and runs as a separate
program in the locked-down worker (isolate.run_program), one plugin per run, on a copy of the symbols it needs.
Linux needs the guest kernel's symbols (an ISF file): YEMU downloads them once per kernel from the
Abyss-W4tcher/volatility3-symbols index, matched on the guest's /proc/version. Volatility gets Windows symbols
from Microsoft's symbol server itself; YEMU keeps them for the next run.
"""

import importlib.util
import ipaddress
import json
import logging
import os
import re
import shutil
import site
import stat
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import unquote, urlsplit

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None  # type: ignore[assignment]

from yemu import paths
from yemu.core import isolate, programs

logger = logging.getLogger(__name__)

INDEX_URL = "https://github.com/Abyss-W4tcher/volatility3-symbols/raw/master/banners/banners_plain.json"
# where the index and the files it lists are served from (GitHub sends release downloads on to its asset host)
SYMBOL_HOSTS = ("github.com", "raw.githubusercontent.com", "objects.githubusercontent.com",
                "release-assets.githubusercontent.com")  # fmt: skip
INDEX_MAX_AGE = 24 * 3600
MAX_INDEX_MB = 64
MAX_ISF_MB = 256
ISF_NAME = re.compile(r"^[\w.+~-]+\.json(\.xz|\.gz|\.bz2)?$")
USER_AGENT = "YEMU memory forensics"
DUMP_NAME = "memory.elf"
CACHE_FILES = ("identifier.cache", "valid_isf.hashcache")  # Volatility's own names

PLUGINS = {
    "linux": {
        "processes": "linux.pslist.PsList",
        "scan": "linux.psscan.PsScan",
        "injected": "linux.malware.malfind.Malfind",
        "sockets": "linux.sockstat.Sockstat",
        "syscalls": "linux.malware.check_syscall.Check_syscall",
    },
    "windows": {
        "processes": "windows.pslist.PsList",
        "scan": "windows.psscan.PsScan",
        "injected": "windows.malware.malfind.Malfind",
        "sockets": "windows.netstat.NetStat",  # netscan (pool scanning) found none on the Windows 11 VM
    },
}
# runtimes that compile code at run time into memory no file backs (JIT): only a whole PE or ELF there counts
JIT_RUNTIMES = {"node", "java", "dotnet", "pwsh", "mono", "mono-sgen", "luajit", "qemu-x86_64", "electron"}
MAX_ROWS = 300  # per list in the report: processes, sockets, injected regions


class ForensicsError(RuntimeError):
    pass


def remove(folder):
    """Deletes a dump folder. QEMU creates the dump owner-read-only, which on Windows is the read-only attribute:
    plain rmtree can't delete it there, and each run would leave the guest's RAM on disk."""

    def writable(func, path, _):
        try:
            os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
            func(path)
        except OSError:
            pass

    if sys.version_info >= (3, 12):
        shutil.rmtree(folder, onexc=writable)
    else:
        shutil.rmtree(folder, onerror=writable)  # onexc is 3.12+


def dump_folders():
    """The memory dump folders in <data>/captures: whole-memory dumps that were kept ([memory].keep_dump) or that an
    interrupted run or an older YEMU left behind, and the regions copied out of the sample's processes (<id>-dumps;
    the report keeps their hashes and YARA results)."""
    root = paths.captures_dir()
    if not root.is_dir():
        return []
    return sorted(p for pattern in ("*-memory", "*-dumps") for p in root.glob(pattern) if p.is_dir())


def _usage(folder):
    """(bytes, newest modification time) of a folder's files; None if it was deleted meanwhile."""
    try:
        size, newest = 0, folder.stat().st_mtime
        files = list(folder.rglob("*"))
    except OSError:
        return None
    for f in files:
        try:
            st = f.stat()
        except OSError:
            continue
        if f.is_file():
            size += st.st_size
        newest = max(newest, st.st_mtime)
    return size, newest


def dump_usage():
    """(count, bytes) of the memory dumps on disk."""
    found = [u for u in map(_usage, dump_folders()) if u]
    return len(found), sum(size for size, _ in found)


def cleanup(older_than_days=None, busy_seconds=600):
    """Deletes memory dump folders older than the given days (None: all). A folder written to in the last
    busy_seconds is skipped: a run may be writing or reading it. Returns (count, bytes) deleted."""
    now, count, freed = time.time(), 0, 0
    for folder in dump_folders():
        usage = _usage(folder)
        if not usage:
            continue
        size, newest = usage
        age = now - newest
        if age < busy_seconds or (older_than_days is not None and age < older_than_days * 86400):
            continue
        remove(folder)
        if not folder.exists():
            count, freed = count + 1, freed + size
    return count, freed


def auto_cleanup(mcfg):
    """[memory].cleanup = "auto": deletes the dumps older than [memory].cleanup_days. (0, 0) in manual mode."""
    if mcfg.get("cleanup", "auto") != "auto":
        return 0, 0
    return cleanup(max(0, int(mcfg.get("cleanup_days", 7))))


# `python -c` puts the working folder on sys.path, and Volatility's is one it may write in: taken off first.
# With jsonschema installed, Volatility checks the kernel's whole symbol file against a schema, in Python: 3 minutes
# per plugin for Ubuntu's. Without it, it skips the check, as in the release builds, which don't carry jsonschema.
VOLATILITY = (
    "import sys; sys.path[:] = [p for p in sys.path if p]; sys.argv[0] = 'vol'; sys.modules['jsonschema'] = None; "
    "from volatility3.cli import main; main()"
)


def volatility_command(mcfg):
    """How to start Volatility: [memory].volatility, then the bundled or installed volatility3, then `vol` on PATH."""
    configured = (mcfg.get("volatility") or "").strip()
    if configured:
        found = programs.which(configured)
        return [found] if found else None
    if getattr(sys, "frozen", False):
        # the release builds carry it: their console executable runs it (packaging/entry_cli.py)
        return [str(Path(sys.executable).with_name("yemu.exe" if os.name == "nt" else "yemu")), "--yemu-volatility"]
    if importlib.util.find_spec("volatility3") is not None:
        return [sys.executable, "-c", VOLATILITY]
    found = programs.which("vol") or programs.which("vol3")
    return [found] if found else None


def symbols_dir():
    folder = paths.cache_dir() / "volatility"
    for sub in ("linux", "windows"):
        (folder / sub).mkdir(parents=True, exist_ok=True)
    return folder


# --- Linux symbols --------------------------------------------------------------------------------------------------


def _allowed(url):
    parts = urlsplit(url)
    return parts.scheme == "https" and (parts.hostname or "") in SYMBOL_HOSTS


def _download(url, max_mb):
    if requests is None:
        raise ForensicsError("the requests package is not installed")
    if not _allowed(url):
        raise ForensicsError(f"refusing to download symbols from {urlsplit(url).hostname}")
    try:
        with requests.get(url, stream=True, timeout=(15, 120), headers={"User-Agent": USER_AGENT}) as r:
            if not all(_allowed(hop.url) for hop in [*r.history, r]):
                raise ForensicsError("the symbol download was redirected off GitHub")
            r.raise_for_status()
            chunks, size = [], 0
            for chunk in r.iter_content(1 << 16):
                size += len(chunk)
                if size > max_mb << 20:
                    raise ForensicsError(f"the download is larger than {max_mb} MB")
                chunks.append(chunk)
            return b"".join(chunks)
    except requests.RequestException as e:
        raise ForensicsError(f"download failed ({type(e).__name__})") from None


def _index(mcfg, refresh=False):
    """The banner -> ISF URLs index, kept for a day."""
    path = symbols_dir() / "banners_plain.json"
    if refresh or not path.exists() or time.time() - path.stat().st_mtime > INDEX_MAX_AGE:
        data = _download(mcfg.get("symbols_index") or INDEX_URL, MAX_INDEX_MB)
        json.loads(data)  # don't keep a broken one
        tmp = path.with_suffix(".tmp")
        tmp.write_bytes(data)
        os.replace(tmp, path)
    with open(path, encoding="utf-8") as f:
        index = json.load(f)
    if not isinstance(index, dict):
        raise ForensicsError("the symbols index is not a banner list")
    return index


def isf_url(banner, index):
    """The ISF for a kernel banner. /proc/version is the kernel's banner without what some distributions add after
    it (Ubuntu's version signature), so a listed banner that starts with it matches too."""
    banner = banner.strip()
    matches = [index[banner]] if banner in index else [v for k, v in index.items() if k.startswith(banner)]
    for urls in matches:
        for url in urls if isinstance(urls, list) else [urls]:
            if isinstance(url, str) and _allowed(url):
                return url
    return None


def linux_symbols(banner, mcfg):
    """The ISF file for the guest's kernel (downloaded once and kept), or None with the reason."""
    banner = (banner or "").strip()
    if not banner.startswith("Linux version "):
        return None, "the guest's kernel version could not be read"
    release = banner.split()[2]
    folder = symbols_dir() / "linux"
    known_path = folder / "kernels.json"  # banner -> file name, so a known kernel needs no index
    try:
        known = json.loads(known_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        known = {}
    if isinstance(known, dict) and (folder / str(known.get(banner, ""))).is_file() and known.get(banner):
        return folder / known[banner], ""
    try:
        url = isf_url(banner, _index(mcfg))
        if url is None:  # a kernel newer than the cached index
            url = isf_url(banner, _index(mcfg, refresh=True))
        if url is None:
            return None, f"the symbols index has no symbols for the guest's kernel {release}"
        name = unquote(urlsplit(url).path.rsplit("/", 1)[-1])
        if not ISF_NAME.match(name):
            return None, f"unexpected symbol file name {name!r}"
        data = _download(url, MAX_ISF_MB)
        if name.endswith(".xz") and not data.startswith(b"\xfd7zXZ\x00"):
            return None, "the downloaded symbols are not an xz file"
    except (ForensicsError, OSError, ValueError) as e:
        return None, f"could not get symbols for the guest's kernel {release}: {e}"
    tmp = folder / (name + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, folder / name)
    known = known if isinstance(known, dict) else {}
    known[banner] = name
    known_path.write_text(json.dumps(known, indent=1), encoding="utf-8")
    return folder / name, ""


# --- running Volatility ---------------------------------------------------------------------------------------------


def _prepare(workdir, kind, isf):
    """workdir/symbols: what this run's Volatility may read (and on Windows add to)."""
    symbols = workdir / "symbols"
    (symbols / kind).mkdir(parents=True, exist_ok=True)
    if kind == "linux":
        if isf:
            shutil.copy2(isf, symbols / "linux" / Path(isf).name)
        else:  # no download: whatever the analyst put in the folder
            for f in (symbols_dir() / "linux").iterdir():
                if ISF_NAME.match(f.name):
                    shutil.copy2(f, symbols / "linux" / f.name)
    else:
        kept = symbols_dir() / "windows"
        if kept.is_dir():
            shutil.copytree(kept, symbols / "windows", dirs_exist_ok=True)
    return symbols


def _keep_windows_symbols(symbols):
    """Symbols Volatility fetched for a Windows guest: kept for the next run (only ISF files, by their own name)."""
    kept = symbols_dir() / "windows"
    for f in (symbols / "windows").rglob("*"):
        rel = f.relative_to(symbols / "windows")
        if f.is_file() and ISF_NAME.match(f.name) and len(rel.parts) <= 3 and not (kept / rel).exists():
            (kept / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(f, kept / rel)


def _share_cache(done, workdir):
    """What the first plugin worked out about the symbol files (an index of them, and which ones passed the schema),
    for another plugin of the same run, which would work it out again. Each gets a copy: they run at the same time."""
    (workdir / "cache").mkdir(parents=True, exist_ok=True)
    for name in CACHE_FILES:
        f = done / "cache" / name
        try:
            if f.is_file() and not f.is_symlink():  # Volatility may write in that folder
                shutil.copyfile(f, workdir / "cache" / name)
        except OSError as e:
            logger.info(f"Could not reuse Volatility's {name}: {e}")


def run_plugin(command, dump, plugin, workdir, symbols, timeout, network, confine):
    """One Volatility plugin's rows (JSON renderer). Raises ForensicsError."""
    workdir.mkdir(parents=True, exist_ok=True)
    cache = workdir / "cache"
    for sub in ("cache", "tmp", "appdata"):
        (workdir / sub).mkdir(exist_ok=True)
    argv = [*command, "-q", "-r", "json", "--cache-path", str(cache), "-s", str(symbols), "-f", str(dump)]
    if not network:
        argv.append("--offline")
    env = {
        "XDG_CACHE_HOME": str(cache), "APPDATA": str(workdir / "appdata"), "LOCALAPPDATA": str(workdir / "appdata"),
        "TEMP": str(workdir / "tmp"), "TMP": str(workdir / "tmp"), "TMPDIR": str(workdir / "tmp"),
        "PYTHONDONTWRITEBYTECODE": "1",
        # the private APPDATA would hide what `pip install --user` put in the real one, volatility3 itself included
        "PYTHONUSERBASE": site.getuserbase(),
    }  # fmt: skip
    try:
        out = isolate.run_program(
            [*argv, plugin], workdir=workdir, timeout=timeout, env=env, network=network, confine=confine
        )
    except isolate.ParserError as e:
        raise ForensicsError(str(e)) from None
    try:
        rows = json.loads(out["stdout"] or b"null")
    except ValueError:
        rows = None
    if not isinstance(rows, list):
        lines = [x for x in out["stderr"].splitlines() if x.strip() and not x.startswith(("Volatility 3", "  "))]
        raise ForensicsError(lines[-1][:300] if lines else f"no result (exit code {out['code']})")
    return rows


def analyse(command, dump, kind, isf, mcfg, confine=True, progress=None):
    """Run the plugins for this guest kind on the dump: {"rows": {key: rows}, "errors": {key: why},
    "seconds": {key: s}}. The process list goes first, alone: it fails fast when the symbols don't match (then the
    rest is skipped), and on Windows it fetches the kernel's symbols the others use.
    Its index of the symbol files is passed on to them."""
    dump = Path(dump)
    workdir = dump.parent / "work"
    workdir.mkdir(exist_ok=True)
    symbols = _prepare(workdir, kind, isf)
    isolate.label_low(workdir)
    deadline = time.monotonic() + mcfg["timeout"]
    plugins = PLUGINS[kind]
    result: dict = {"rows": {}, "errors": {}, "seconds": {}}

    def one(key):
        left = int(deadline - time.monotonic())
        if left < 10:
            result["errors"][key] = "skipped: [memory].timeout reached"
            return
        if progress:
            progress(key)
        start = time.monotonic()
        if key != "processes":
            _share_cache(workdir / "processes", workdir / key)
        try:
            result["rows"][key] = run_plugin(
                command, dump, plugins[key], workdir / key, symbols, left, network=kind == "windows",
                confine=confine,
            )  # fmt: skip
        except ForensicsError as e:
            result["errors"][key] = str(e)
        result["seconds"][key] = round(time.monotonic() - start, 1)

    one("processes")
    if "processes" in result["rows"]:
        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(one, [k for k in plugins if k != "processes"]))
    if kind == "windows":
        try:
            _keep_windows_symbols(symbols)
        except OSError as e:
            logger.info(f"Could not keep the Windows symbols: {e}")
    return result


# --- what it found --------------------------------------------------------------------------------------------------


def _int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _hex(value):
    if isinstance(value, int):
        return f"0x{value:x}"
    return str(value or "")


def _public(ip):
    try:
        a = ipaddress.ip_address(str(ip).split("%")[0])
    except ValueError:
        return False
    return a.is_global


def _hiding(summary):
    """The hidden processes that count. The scan takes anything in memory shaped like a process record, so it also
    finds leftovers; those have no name, and the report shows them without scoring them."""
    return [h for h in summary["hidden"] if h["name"].strip()]


def summarise(kind, raw, sample_pids):
    """The report's view: processes, hidden processes, injected code, sockets and hooks. sample_pids: the PIDs of
    the sample's process tree (from the trace), which decide what is scored."""
    rows, sample = raw.get("rows", {}), {p for p in map(_int, sample_pids) if p is not None}
    name_key, ppid_key = ("COMM", "PPID") if kind == "linux" else ("ImageFileName", "PPID")
    listed = [r for r in rows.get("processes", []) if isinstance(r, dict)]
    pids = {_int(r.get("PID")) for r in listed}
    names = {_int(r.get("PID")): str(r.get(name_key) or "") for r in listed}

    processes = [
        {"pid": _int(r.get("PID")), "ppid": _int(r.get(ppid_key)), "name": str(r.get(name_key) or ""),
         "sample": _int(r.get("PID")) in sample}
        for r in listed
    ][:MAX_ROWS]  # fmt: skip

    hidden = []
    for r in rows.get("scan", []):
        if not isinstance(r, dict):
            continue
        pid = _int(r.get("PID"))
        if kind == "linux":
            # threads are in the scan too; a live thread-group leader missing from the list is hiding
            alive = r.get("EXIT_STATE") == "TASK_RUNNING" and _int(r.get("TID")) == pid
        else:
            alive = not r.get("ExitTime")
        if alive and pid not in pids and pid not in (None, 0):
            hidden.append({"pid": pid, "name": str(r.get(name_key) or ""), "sample": pid in sample})
            names.setdefault(pid, str(r.get(name_key) or ""))

    injected = []
    for r in rows.get("injected", []):
        if not isinstance(r, dict):
            continue
        pid = _int(r.get("PID"))
        start = r.get("Start") if kind == "linux" else r.get("Start VPN")
        end = r.get("End") if kind == "linux" else r.get("End VPN")
        dump = r.get("Hexdump")
        head = dump if isinstance(dump, str) else ""
        injected.append({
            "pid": pid, "process": str(r.get("Process") or names.get(pid, "")), "start": _hex(start),
            "end": _hex(end), "protection": str(r.get("Protection") or ""), "path": str(r.get("Path") or ""),
            "header": "MZ" if _starts_with(head, b"MZ") else "ELF" if _starts_with(head, b"\x7fELF") else "",
            "hexdump": head[:600], "sample": pid in sample,
        })  # fmt: skip
    for i in injected:
        # Windows is full of executable private memory that isn't malware (.NET and script engines' JIT, Defender,
        # the search host), so there only a whole PE file in it counts; on Linux, anything outside a JIT runtime
        jit = kind == "windows" or i["process"].lower().removesuffix(".exe") in JIT_RUNTIMES
        i["scored"] = i["sample"] and (bool(i["header"]) or not jit)

    sockets = []
    for r in rows.get("sockets", []):
        if not isinstance(r, dict):
            continue
        if kind == "linux":
            if r.get("Family") not in ("AF_INET", "AF_INET6"):
                continue
            pid, proc = _int(r.get("PID")), str(r.get("Process Name") or "")
            local, lport = r.get("Source Addr"), r.get("Source Port")
            remote, rport = r.get("Destination Addr"), r.get("Destination Port")
            proto, state = f"{r.get('Type') or ''}".lower(), str(r.get("State") or "")
        else:
            pid, proc = _int(r.get("PID")), str(r.get("Owner") or "")
            local, lport, remote, rport = (
                r.get("LocalAddr"),
                r.get("LocalPort"),
                r.get("ForeignAddr"),
                r.get("ForeignPort"),
            )
            proto, state = str(r.get("Proto") or "").lower(), str(r.get("State") or "")
        sockets.append({
            "pid": pid, "process": proc, "proto": proto, "local": f"{local or '*'}:{lport or 0}",
            "remote": f"{remote or '*'}:{rport or 0}", "state": state, "public": _public(remote),
            "sample": pid in sample,
        })  # fmt: skip
    sockets.sort(key=lambda s: (not s["sample"], not s["public"], s["pid"] or 0))

    hooks = [
        {"table": str(r.get("Table Name") or ""), "index": _int(r.get("Index")),
         "handler": _hex(r.get("Handler Address"))}
        for r in rows.get("syscalls", [])
        if isinstance(r, dict) and not r.get("Handler Symbol")
    ]  # fmt: skip

    return {
        "kind": kind,
        "processes": processes,
        "process_count": len(listed),
        "hidden": hidden[:MAX_ROWS],
        "injected": sorted(injected, key=lambda i: (not i["scored"], not i["sample"]))[:MAX_ROWS],
        "sockets": sockets[:MAX_ROWS],
        "socket_count": len(sockets),
        "hooks": hooks[:MAX_ROWS],
        "errors": raw.get("errors", {}),
        "seconds": raw.get("seconds", {}),
        "checked": sorted(rows),
    }


def _starts_with(hexdump, magic):
    """Volatility's hexdump text ("4d 5a 90 00 ...  MZ.."): does the region start with these bytes?"""
    digits = re.findall(r"\b[0-9a-fA-F]{2}\b", hexdump[:200])
    try:
        return bytes(int(d, 16) for d in digits[: len(magic)]) == magic
    except ValueError:
        return False


def findings(summary):
    """(score findings, reasons): what in memory counts against the sample."""
    found, reasons = {}, []
    ours = [i for i in summary["injected"] if i.get("scored", i["sample"])]
    if ours:
        pe = [i for i in ours if i["header"]]
        found["memory_injected"] = len(ours)
        first = (pe or ours)[0]
        what = f"a whole {first['header']} executable" if first["header"] else "code"
        reasons.append({
            "kind": "memory",
            "text": f"{first['process'] or 'The sample'} (PID {first['pid']}) holds {what} in {first['protection']} "
                    f"memory with no file behind it at {first['start']}"
                    + (f", and {len(ours) - 1} more such region(s)" if len(ours) > 1 else "")
                    + " (injected or unpacked code).",
            "attack": ["T1055"],
        })  # fmt: skip
    if hidden := _hiding(summary):
        found["memory_rootkit"] = found.get("memory_rootkit", 0) + len(hidden)
        listing = ", ".join(f"{h['name']} ({h['pid']})" for h in hidden[:5])
        reasons.append(
            {
                "kind": "memory",
                "text": f"Hidden from the process list but running in memory: {listing} (as a rootkit hides them).",
                "attack": ["T1014"],
            }
        )
    if summary["hooks"]:
        found["memory_rootkit"] = found.get("memory_rootkit", 0) + len(summary["hooks"])
        reasons.append(
            {
                "kind": "memory",
                "text": f"{len(summary['hooks'])} system call(s) point outside the kernel (hooked, as a rootkit does).",
                "attack": ["T1014"],
            }
        )
    return found, reasons


def describe(summary):
    """One line for the log."""
    parts = [f"{summary['process_count']} processes", f"{summary['socket_count']} sockets"]
    if hidden := _hiding(summary):
        parts.append(f"{len(hidden)} hidden")
    if summary["injected"]:
        parts.append(f"{len(summary['injected'])} injected region(s)")
    if summary["hooks"]:
        parts.append(f"{len(summary['hooks'])} hooked syscall(s)")
    return ", ".join(parts)
