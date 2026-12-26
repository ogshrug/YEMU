"""Static file analysis: type, ELF/PE headers, sections, entropy, imports, packer signs and embedded indicators.

Runs on untrusted input inside the locked-down parser worker (isolate task "static_info"). Standard library only:
every offset and count read from the file is bounds-checked and capped, so a malformed file yields less
information, never an exception or an unbounded loop.
"""

import hashlib
import ipaddress
import math
import re
import struct

from yemu.core.tlsh_hash import histogram

MAX_SECTIONS = 96
MAX_LIBRARIES = 128
MAX_FUNCTIONS = 4096
MAX_SCAN = 64 << 20  # bytes searched for strings
MAX_STRINGS = 200  # indicators kept per kind
ENTROPY_SAMPLE = 8 << 20  # bytes of each section measured

ELF_MACHINES = {
    2: "SPARC", 3: "x86", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64", 40: "ARM", 43: "SPARC64", 62: "x86-64",
    183: "AArch64", 243: "RISC-V",
}  # fmt: skip
PE_MACHINES = {0x14C: "x86", 0x8664: "x86-64", 0x1C0: "ARM", 0x1C4: "ARM", 0xAA64: "ARM64"}
PE_SUBSYSTEMS = {1: "native", 2: "GUI", 3: "console", 9: "Windows CE", 10: "EFI"}

# imports that together inject code into another process (allocate, write, run there)
INJECT_WRITE = {"virtualallocex", "writeprocessmemory", "ntwritevirtualmemory", "zwwritevirtualmemory"}
INJECT_RUN = {
    "createremotethread", "createremotethreadex", "ntcreatethreadex", "rtlcreateuserthread", "queueuserapc",
    "ntqueueapcthread", "setthreadcontext",
}  # fmt: skip
RUNTIME_RESOLVE = {"loadlibrarya", "loadlibraryw", "loadlibraryexa", "loadlibraryexw", "getprocaddress", "ldrloaddll"}

URL = re.compile(rb"\b(?:https?|ftp)://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,200}")
IPV4 = re.compile(rb"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")
REGISTRY = re.compile(rb"(?i)\b(?:HKEY_[A-Z_]+|HK(?:LM|CU)|SOFTWARE)\\[\w\\ .-]{4,160}")
ASCII_STRING = re.compile(rb"[\x20-\x7e]{6,}")
UTF16_STRING = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")


# the hashes a signature may use, by the DER of their object identifiers
DIGESTS = {
    "sha256": bytes.fromhex("0609608648016503040201"),
    "sha1": bytes.fromhex("06052b0e03021a"),
    "sha384": bytes.fromhex("0609608648016503040202"),
    "sha512": bytes.fromhex("0609608648016503040203"),
    "md5": bytes.fromhex("06082a864886f70d0205"),
}
MAX_SIGNATURE = 16 << 20
FORGED = "its signature was made for another file (copied from it, or the file was changed after signing)"

CONTAINERS = (
    (b"!<arch>\ndebian-binary", "Debian package"),
    (b"!<arch>\n", "ar archive"),
    (b"PK\x03\x04", "ZIP archive"),
    (b"\x1f\x8b", "gzip data"),
    (b"\xfd7zXZ\x00", "xz data"),
    (b"BZh", "bzip2 data"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"%PDF-", "PDF document"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE document (old Office, MSI)"),
    (b"{\\rtf", "RTF document"),
    (b"\xca\xfe\xba\xbe", "Mach-O universal or Java class"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit"),
)


def analyse(data):
    """data: bytes, or a read-only mmap of the file. signals are shown in the report; strong ones (rare in benign
    software, checked against real installers and tools) are also scored."""
    size = len(data)
    info = {"size": size, "type": "data", "entropy": _entropy(data[:ENTROPY_SAMPLE]), "signals": [], "strong": []}
    head = bytes(data[:64])
    try:
        if head[:4] == b"\x7fELF":
            _elf(data, info)
        elif head[:2] == b"MZ":
            _pe(data, info)
        elif head[:2] == b"#!":
            line = head.split(b"\n", 1)[0][2:].strip().decode("ascii", "replace")
            info["type"] = f"script ({line[:60]})"
        else:
            info["type"] = next((name for magic, name in CONTAINERS if head.startswith(magic)), "data")
    except (struct.error, IndexError, ValueError, KeyError):
        _signal(info, "malformed headers (the file could not be fully parsed)")
    info["indicators"] = _indicators(data[:MAX_SCAN], whole_ips=info.get("format") != "pe")
    return info


# --- ELF ---------------------------------------------------------------------------------------------------------


def _elf(data, info):
    bits = {1: 32, 2: 64}[data[4]]
    end = {1: "<", 2: ">"}[data[5]]
    e_type, machine = struct.unpack_from(end + "HH", data, 16)
    if bits == 64:
        (shoff,) = struct.unpack_from(end + "Q", data, 40)
        shentsize, shnum, shstrndx = struct.unpack_from(end + "HHH", data, 58)
    else:
        (shoff,) = struct.unpack_from(end + "I", data, 32)
        shentsize, shnum, shstrndx = struct.unpack_from(end + "HHH", data, 46)
    kind = {2: "executable", 3: "shared object or PIE executable", 1: "relocatable", 4: "core dump"}.get(e_type, "")
    arch = ELF_MACHINES.get(machine, f"machine {machine}")
    info.update(type=f"ELF {bits}-bit {arch} {kind}".strip(), format="elf", arch=arch, bits=bits)

    sections = []
    fmt = end + ("IIQQQQIIQQ" if bits == 64 else "IIIIIIIIII")
    if shnum and shoff and shentsize >= struct.calcsize(fmt):
        for i in range(min(shnum, MAX_SECTIONS)):
            off = shoff + i * shentsize
            if off + shentsize > len(data):
                break
            name, stype, flags, _, offset, size, link, *_ = struct.unpack_from(fmt, data, off)
            sections.append({"name_off": name, "type": stype, "flags": flags, "offset": offset, "size": size,
                             "link": link})  # fmt: skip
    names = sections[shstrndx] if shstrndx < len(sections) else None
    for s in sections:
        s["name"] = _cstr(data, names["offset"] + s.pop("name_off")) if names else ""
    info["sections"] = [_section(data, s["name"], s["offset"], s["size"] if s["type"] != 8 else 0,
                                 executable=bool(s["flags"] & 4)) for s in sections if s["name"]]  # fmt: skip

    by_name = {s["name"]: s for s in sections}
    libraries: list[str] = []
    functions: list[str] = []
    dynamic, dynstr, dynsym = by_name.get(".dynamic"), by_name.get(".dynstr"), by_name.get(".dynsym")
    if dynamic and dynstr:
        entry = 16 if bits == 64 else 8
        for i in range(min(dynamic["size"] // entry, 4096)):
            tag, val = struct.unpack_from(end + ("qQ" if bits == 64 else "iI"), data, dynamic["offset"] + i * entry)
            if tag == 0:
                break
            if tag == 1 and len(libraries) < MAX_LIBRARIES:  # DT_NEEDED
                libraries.append(_cstr(data, dynstr["offset"] + val))
    if dynsym and dynstr:
        entry = 24 if bits == 64 else 16
        for i in range(1, min(dynsym["size"] // entry, MAX_FUNCTIONS)):
            off = dynsym["offset"] + i * entry
            if bits == 64:
                name, st_info, _, shndx = struct.unpack_from(end + "IBBH", data, off)
            else:
                (name,) = struct.unpack_from(end + "I", data, off)
                st_info, _, shndx = struct.unpack_from(end + "BBH", data, off + 12)
            if shndx == 0 and name and (st_info & 0xF) in (0, 2):  # undefined function: imported
                functions.append(_cstr(data, dynstr["offset"] + name))
    info["imports"] = {"libraries": libraries, "functions": functions[:MAX_FUNCTIONS]}

    if not sections:
        _signal(info, "ELF without section headers (stripped to hinder analysis)", strong=True)
    elif not dynamic and e_type == 2:
        info["linking"] = "static"
    if sections and ".symtab" not in by_name:
        info["stripped"] = True
    _packer_signs(data, info)


# --- PE ----------------------------------------------------------------------------------------------------------


def _pe(data, info):
    (pe,) = struct.unpack_from("<I", data, 0x3C)
    if pe <= 0 or pe + 24 > len(data) or bytes(data[pe : pe + 4]) != b"PE\0\0":
        info["type"] = "MS-DOS executable"
        return
    machine, nsections, timestamp, _, _, opt_size, characteristics = struct.unpack_from("<HHIIIHH", data, pe + 4)
    opt = pe + 24
    (magic,) = struct.unpack_from("<H", data, opt)
    plus = magic == 0x20B
    (subsystem,) = struct.unpack_from("<H", data, opt + 68)
    (entry_rva,) = struct.unpack_from("<I", data, opt + 16)
    (ndirs,) = struct.unpack_from("<I", data, opt + (108 if plus else 92))
    dirs_at = opt + (112 if plus else 96)
    dirs = [struct.unpack_from("<II", data, dirs_at + 8 * i) for i in range(min(ndirs, 16))]
    arch = PE_MACHINES.get(machine, f"machine {machine:#x}")
    dll = bool(characteristics & 0x2000)
    dotnet = len(dirs) > 14 and dirs[14][1] > 0
    kind = "DLL" if dll else "executable"
    sub = PE_SUBSYSTEMS.get(subsystem, "")
    info.update(
        type=f"PE{'32+' if plus else '32'} {kind}{f' ({sub})' if sub else ''} {arch}{' .NET' if dotnet else ''}",
        format="pe", arch=arch, bits=64 if plus else 32, timestamp=timestamp, dotnet=dotnet,
        authenticode=len(dirs) > 4 and dirs[4][1] > 0,
    )  # fmt: skip

    sections, end_of_sections = [], 0
    table = opt + opt_size
    for i in range(min(nsections, MAX_SECTIONS)):
        off = table + 40 * i
        if off + 40 > len(data):
            break
        raw_name, vsize, vaddr, rsize, rptr = struct.unpack_from("<8sIIII", data, off)
        (flags,) = struct.unpack_from("<I", data, off + 36)
        name = raw_name.split(b"\0", 1)[0].decode("latin-1")
        sections.append({"name": name, "vaddr": vaddr, "vsize": vsize, "rptr": rptr, "rsize": rsize, "flags": flags})
        end_of_sections = max(end_of_sections, rptr + rsize)
    info["sections"] = [_section(data, s["name"], s["rptr"], s["rsize"], executable=bool(s["flags"] & 0x20000000))
                        for s in sections]  # fmt: skip
    if end_of_sections and len(data) > end_of_sections:
        info["overlay"] = len(data) - end_of_sections  # appended data: installers keep their payload here
    if entry_rva and not any(s["vaddr"] <= entry_rva < s["vaddr"] + max(s["vsize"], s["rsize"]) for s in sections):
        _signal(info, "entry point outside every section", strong=True)

    def at(rva):
        for s in sections:
            if s["vaddr"] <= rva < s["vaddr"] + max(s["vsize"], s["rsize"]):
                return s["rptr"] + rva - s["vaddr"]
        return None

    libraries: list[str] = []
    functions: list[str] = []
    budget = 4 * MAX_FUNCTIONS  # thunks read in all: a crafted table can't walk the whole file
    if len(dirs) > 1 and dirs[1][0]:
        desc = at(dirs[1][0])
        while desc is not None and desc + 20 <= len(data) and len(libraries) < MAX_LIBRARIES and budget > 0:
            lookup, _, _, name_rva, first = struct.unpack_from("<IIIII", data, desc)
            if not name_rva:
                break
            name_off = at(name_rva)
            libraries.append(_cstr(data, name_off).lower() if name_off is not None else "?")
            thunk = at(lookup or first)
            step, ordinal = (8, 1 << 63) if plus else (4, 1 << 31)
            while thunk is not None and thunk + step <= len(data) and len(functions) < MAX_FUNCTIONS and budget > 0:
                budget -= 1
                (value,) = struct.unpack_from("<Q" if plus else "<I", data, thunk)
                if not value:
                    break
                if not value & ordinal:
                    hint = at(value & 0x7FFFFFFF)
                    if hint is not None:
                        functions.append(_cstr(data, hint + 2))
                thunk += step
            desc += 20
    info["imports"] = {"libraries": libraries, "functions": functions}

    names = {f.lower() for f in functions}
    if names & INJECT_WRITE and names & INJECT_RUN:
        found = sorted(f for f in functions if f.lower() in INJECT_WRITE | INJECT_RUN)
        _signal(info, f"imports for injecting code into other processes ({', '.join(found[:4])})", strong=True)
    if not dotnet and functions and len(functions) <= 6 and names & RUNTIME_RESOLVE:
        _signal(info, f"only {len(functions)} imports, resolving the rest at run time (packed or hiding)")
    _packer_signs(data, info)
    if info["authenticode"] and not _signature_fits(data, opt + 64, dirs_at + 32, *dirs[4]):
        info["forged_signature"] = True
        _signal(info, FORGED)


def _signature_fits(data, checksum, entry, start, size):
    """False when a file's signature was made for another file: the hash inside it (Authenticode: everything but the
    checksum, the entry pointing at the signature, and the signature) isn't this file's. Says nothing about who
    signed it, or whether Windows trusts them."""
    if size > MAX_SIGNATURE or start < entry + 8 or start + size > len(data):
        return True  # cut off or malformed: can't tell
    blob = bytes(data[start : start + size])
    names = [name for name, oid in DIGESTS.items() if oid in blob]
    if not names:
        return True
    hashes = [hashlib.new(name, usedforsecurity=False) for name in names]
    for a, b in ((0, checksum), (checksum + 4, entry), (entry + 8, start), (start + size, len(data))):
        for at in range(a, b, 1 << 20):
            chunk = bytes(data[at : min(at + (1 << 20), b)])
            for h in hashes:
                h.update(chunk)
    return any(h.digest() in blob for h in hashes)


# --- shared ------------------------------------------------------------------------------------------------------


def _section(data, name, offset, size, executable):
    sample = data[offset : offset + min(size, ENTROPY_SAMPLE)] if 0 <= offset < len(data) else b""
    return {"name": name[:32], "size": size, "entropy": _entropy(sample), "executable": executable}


def _packer_signs(data, info):
    names = [s["name"] for s in info.get("sections", [])]
    if any(n.upper().startswith("UPX") for n in names) or b"UPX!" in bytes(data[:4096]):
        info["packer"] = "UPX"
        _signal(info, "packed with UPX", strong=info.get("format") == "elf")  # common for signed Windows tools
    elif any(n in (".aspack", ".adata", ".petite", ".nsp0", ".mpress1", "MPRESS1", ".themida", ".vmp0") for n in names):
        info["packer"] = next(n for n in names if n in (".aspack", ".adata", ".petite", ".nsp0", ".mpress1",
                                                         "MPRESS1", ".themida", ".vmp0"))  # fmt: skip
        _signal(info, f"packer or protector section {info['packer']}")
    packed = [s for s in info.get("sections", []) if s["executable"] and s["size"] >= 4096 and s["entropy"] >= 7.2]
    if packed and "packer" not in info:
        _signal(info, f"compressed or encrypted code in {packed[0]['name'] or 'a section'} "
                               f"(entropy {packed[0]['entropy']})")  # fmt: skip


def _entropy(chunk):
    if not chunk:
        return 0.0
    total = len(chunk)
    return round(abs(sum(c / total * math.log2(c / total) for c in histogram(bytes(chunk)) if c)), 2)  # abs: no -0.0


def _cstr(data, offset, limit=256):
    if offset is None or not 0 <= offset < len(data):
        return ""
    raw = bytes(data[offset : offset + limit])
    return raw.split(b"\0", 1)[0].decode("latin-1")


def _signal(info, text, strong=False):
    info["signals"].append(text)
    if strong:
        info["strong"].append(text)


def _indicators(chunk, whole_ips=True):
    """URLs, public IPv4 addresses and registry keys in the file's ASCII and UTF-16 strings. An IP counts inside a
    URL, with a port (1.2.3.4:443), or as a whole string (whole_ips; not for PE files, whose version numbers look
    the same: 6.0.0.0)."""
    found: dict[str, list[str]] = {"urls": [], "ips": [], "registry": []}
    seen = set()

    def keep(kind, value):
        if value not in seen and len(found[kind]) < MAX_STRINGS:
            seen.add(value)
            found[kind].append(value)

    texts = [m.group() for m in ASCII_STRING.finditer(chunk)]
    texts += [m.group().replace(b"\0", b"") for m in UTF16_STRING.finditer(chunk)]
    for text in texts:
        for m in URL.finditer(text):
            keep("urls", m.group().decode("ascii").rstrip(".,;)'\""))
        for m in IPV4.finditer(text):
            ip = m.group().decode("ascii")
            in_url = (
                text[max(0, m.start() - 3) : m.start()] == b"://" or text[max(0, m.start() - 1) : m.start()] == b"@"
            )
            with_port = text[m.end() : m.end() + 1] == b":" and text[m.end() + 1 : m.end() + 2].isdigit()
            whole = whole_ips and text.strip() == m.group()
            if (in_url or with_port or whole) and ipaddress.ip_address(ip).is_global:
                keep("ips", ip)
        for m in REGISTRY.finditer(text):
            keep("registry", m.group().decode("ascii").rstrip("\\ "))
    return found


def add_findings(findings, info, max_functions=300):
    """Adds the static analysis to a run's findings: a summary for the report (imports trimmed), the number of
    strong signals for scoring, and a reason for each."""
    if not info:
        return
    imports = info.get("imports") or {}
    findings["static"] = {
        **{k: v for k, v in info.items() if k != "imports"},
        "imports": {
            "libraries": imports.get("libraries", []),
            "functions": imports.get("functions", [])[:max_functions],
            "function_count": len(imports.get("functions", [])),
        },
    }
    findings["static_signals"] = len(info.get("strong", []))
    findings["forged_signature"] = bool(info.get("forged_signature"))
    for text in [*info.get("strong", []), *([FORGED] if info.get("forged_signature") else [])]:
        findings.setdefault("reasons", []).append({"kind": "static", "text": f"The file: {text}"})
