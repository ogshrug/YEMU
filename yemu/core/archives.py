"""
Password-protected archives (zip, including AES, and 7z), the way malware is usually shared ("infected").

Listing an archive and taking one file out of it both run in the locked-down parser process (yemu/core/isolate.py):
the archive is opened, and for an extraction the output file too, before the worker locks down, so a bug in a
decompressor gives a wrong or failed unpack, not the analyst's machine. Only the one file the analyst picks is
written, under a random folder in the data directory, with a sanitised name and a size cap; the caller deletes it
when the analysis ends.
"""

import hashlib
import os
import re
import secrets
import shutil
from pathlib import Path

from yemu import paths

ZIP_MAGIC = (b"PK\x03\x04", b"PK\x05\x06")  # a file, or an empty archive
SEVENZIP_MAGIC = b"7z\xbc\xaf\x27\x1c"
DEFAULT_PASSWORDS = ["infected", "malware", "virus"]
DISK_RESERVE_MB = 2048  # left free on this computer's disk when a file is unpacked with no size limit
MAX_MEMBERS = 10000
PROBE_BYTES = 1 << 16  # a password is right when this much of a file decrypts and decompresses
_SAFE_NAME = re.compile(r"[^A-Za-z0-9._+()\- ]")
# names Windows takes for a device whatever the extension: nul.exe opens the null device, not a file
_DEVICE_NAME = re.compile(r"(?:con|prn|aux|nul|com\d|lpt\d)\s*(?:\.|$)", re.I)


class ArchiveError(RuntimeError):
    pass


def kind(path):
    """'zip', '7z' or None, from the file's first bytes (not its name: samples arrive renamed)."""
    try:
        with open(path, "rb") as f:
            head = f.read(6)
    except OSError:
        return None
    if head.startswith(ZIP_MAGIC):
        return "zip"
    if head == SEVENZIP_MAGIC:
        return "7z"
    return None


def wants_unpack(path):
    """Unpack a 7z, or a zip named .zip. Office documents, JARs and APKs are zips too, and run as they are."""
    found = kind(path)
    return found == "7z" or (found == "zip" and Path(path).suffix.lower() == ".zip")


def pick(listing, member=None):
    """The member to run: the one named, or the only file. Raises ArchiveError with what's inside otherwise."""
    names = [m["name"] for m in listing["members"]]
    if member is not None:
        if member not in names:
            raise ArchiveError(f"{member!r} isn't in the archive")
        return member
    if len(names) == 1:
        return names[0]
    if not names:
        raise ArchiveError("the archive is empty")
    raise ArchiveError("the archive holds more than one file: pick one")


def origin(path, member, listing):
    """What the report shows about where the sample came from."""
    return {"archive": os.path.basename(path), "sha256": sha256_file(path), "member": member, "kind": listing["kind"]}


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def safe_name(member):
    """The member's file name, reduced to characters every OS accepts; the extension is kept (Windows needs it)."""
    base = re.split(r"[\\/]", member)[-1].strip(" .")
    name = _SAFE_NAME.sub("_", base)
    if len(name) > 100:
        stem, dot, ext = name.rpartition(".")
        name = (stem[: 99 - len(ext)] + dot + ext) if dot and len(ext) <= 10 else name[:100]
    if _DEVICE_NAME.match(name):
        name = f"_{name}"
    return name or "sample"


def _passwords(config, extra=None):
    tried = [extra] if extra else []
    tried += list((config or {}).get("analysis", {}).get("archive_passwords", DEFAULT_PASSWORDS))
    return list(dict.fromkeys(p for p in tried if isinstance(p, str)))


def _parse(task, args, config):
    from yemu.core import isolate

    acfg = (config or {}).get("analysis", {})
    if not acfg.get("isolate_parsers", True):
        return isolate.run_inline(task, args)
    result, _lockdown = isolate.run(
        task, args, timeout=int(acfg.get("parser_timeout", 300)), memory_mb=int(acfg.get("parser_memory_mb", 2048))
    )
    return result


def list_members(path, config=None, password=None):
    """{kind, encrypted, password (the one that worked, or None), members: [{name, size, encrypted}]}.
    password is tried before [analysis].archive_passwords. Raises ArchiveError."""
    archive_kind = kind(path)
    if not archive_kind:
        raise ArchiveError("not a zip or 7z archive")
    try:
        return _parse(
            "archive_list",
            {"archive": os.path.abspath(path), "kind": archive_kind, "passwords": _passwords(config, password)},
            config,
        )
    except Exception as e:  # the worker's ParserError, or the parser's own error when run inline
        raise ArchiveError(str(e).removeprefix("archive_list: ")) from None


def max_unpacked(config):
    """The most bytes one file may unpack to: [analysis].max_sample_mb, or what the disk has room for without it."""
    limit = int((config or {}).get("analysis", {}).get("max_sample_mb", 1024))
    if limit:
        return limit << 20
    return max(1 << 20, shutil.disk_usage(paths.data_dir()).free - (DISK_RESERVE_MB << 20))


def extract(path, member, password=None, config=None):
    """Take one file out of the archive into a new private folder; returns its path. Raises ArchiveError."""
    archive_kind = kind(path)
    if not archive_kind:
        raise ArchiveError("not a zip or 7z archive")
    folder = paths.data_dir() / "unpacked" / secrets.token_hex(8)
    folder.mkdir(parents=True, mode=0o700)
    target = folder / safe_name(member)
    target.touch(mode=0o600)

    args = {
        "archive": os.path.abspath(path),  # the worker runs in a folder of its own
        "kind": archive_kind,
        "member": member,
        "password": password,
        "output": str(target),
        "max_bytes": max_unpacked(config),
    }
    try:
        _parse("archive_extract", args, config)
    except Exception as e:  # the worker's ParserError, or the parser's own error when run inline
        discard(target)
        raise ArchiveError(str(e).removeprefix("archive_extract: ")) from None
    return target


def discard(unpacked):
    """Delete a file extract() made, with its folder; anything else is left alone."""
    folder = Path(unpacked).parent
    if folder.parent == paths.data_dir() / "unpacked":
        shutil.rmtree(folder, ignore_errors=True)


# --- the worker's side: open everything first, return run() ------------------------------------------------------


class _Limited:
    """A write-only sink that keeps at most `limit` bytes and stops the decompressor past it."""

    def __init__(self, out, limit):
        self.out, self.limit, self.written = out, limit, 0

    def write(self, data):
        self.written += len(data)
        if self.written > self.limit:
            raise ArchiveError(f"the file is larger than {self.limit >> 20} MB unpacked")
        if self.out is not None:
            self.out.write(data)
        return len(data)


class _Probe(Exception):
    pass


def _zip_open(f):
    import pyzipper

    zf = pyzipper.AESZipFile(f)
    members = [i for i in zf.infolist() if not i.is_dir()]
    if len(members) > MAX_MEMBERS:
        raise ArchiveError(f"the archive holds more than {MAX_MEMBERS} files")
    return zf, members


def _zip_try(zf, info, password, out=None, limit=PROBE_BYTES):
    """Read the member with this password: into out (whole, up to limit), or just its first bytes."""
    zf.setpassword(password.encode() if password else None)
    sink = _Limited(out, limit)
    with zf.open(info) as src:
        while chunk := src.read(1 << 16):
            if out is None and sink.written + len(chunk) > limit:
                return
            sink.write(chunk)


def _7z_open(f, password):
    import py7zr

    f.seek(0)
    sz = py7zr.SevenZipFile(f, password=password)  # a file object: py7zr then extracts in this thread only
    members = [m for m in sz.list() if not m.is_directory]
    if len(members) > MAX_MEMBERS:
        raise ArchiveError(f"the archive holds more than {MAX_MEMBERS} files")
    return sz, members


def _7z_read(sz, name, out, limit, probe=False):
    from py7zr.io import Py7zIO, WriterFactory

    class Writer(Py7zIO):
        def __init__(self):
            self.sink = _Limited(out, limit)

        def write(self, s):
            if probe and self.sink.written + len(s) > limit:
                raise _Probe
            return self.sink.write(bytes(s))

        def read(self, size=None):
            return b""

        def seek(self, offset, whence=0):
            return 0

        def flush(self):
            return None

        def size(self):
            return self.sink.written

    class Factory(WriterFactory):
        def create(self, filename):
            return Writer()

    try:
        sz.extract(targets=[name], factory=Factory())
    except _Probe:
        pass


def _password_errors():
    import lzma
    import zlib

    import py7zr
    import pyzipper

    return (
        RuntimeError, ValueError, lzma.LZMAError, zlib.error, py7zr.exceptions.Bad7zFile, pyzipper.BadZipFile,
        OSError, EOFError,
    )  # fmt: skip


def _entry(name, size, encrypted):
    return {"name": str(name)[:300], "size": int(size or 0), "encrypted": bool(encrypted)}


def _warm_up():
    """Import everything listing and unpacking can need. After the lockdown no file can be opened, module files
    included, and the zip and 7z code imports lazily: codecs for file names, ciphers, decompressors. So both
    libraries run once on archives made here in memory, which pulls those in."""
    import bz2  # noqa: F401
    import encodings.cp437  # noqa: F401  (zip file names that aren't UTF-8)
    import encodings.utf_8  # noqa: F401
    import io
    import lzma  # noqa: F401
    import zlib  # noqa: F401

    import py7zr
    import pyzipper

    for module in ("pyppmd", "pybcj", "inflate64", "brotli", "backports.zstd", "zstandard", "pyzstd"):
        try:
            __import__(module)
        except ImportError:
            pass
    buf = io.BytesIO()
    with pyzipper.AESZipFile(buf, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as z:
        z.setpassword(b"warm")
        z.writestr("\u00e9.txt", b"x" * 64)
    with pyzipper.AESZipFile(buf) as z:
        z.setpassword(b"warm")
        z.read(z.infolist()[0])
    buf = io.BytesIO()
    with _lzma_zip(buf) as z:
        z.writestr("b.txt", b"y")
    with pyzipper.AESZipFile(buf) as z:
        z.read("b.txt")
    buf = io.BytesIO()
    with py7zr.SevenZipFile(buf, "w", password="warm", header_encryption=True) as z:
        z.writestr(b"x" * 64, "a.txt")
    buf.seek(0)
    with py7zr.SevenZipFile(buf, password="warm") as z:
        names = [m.filename for m in z.list()]
        _7z_read(z, names[0], None, 1 << 20)


def _lzma_zip(buf):
    import zipfile

    return zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_LZMA)


def prepare_list(args):
    _warm_up()
    f = open(args["archive"], "rb")  # noqa: SIM115  (closed by run)
    errors = _password_errors()

    def run():
        with f:
            return _list_zip(f, args["passwords"], errors) if args["kind"] == "zip" else _list_7z(f, args, errors)

    return run


def _list_zip(f, passwords, errors):
    zf, members = _zip_open(f)
    entries = [_entry(i.filename, i.file_size, i.flag_bits & 0x1) for i in members]
    locked = [i for i in members if i.flag_bits & 0x1]
    found = None
    if locked:
        smallest = min(locked, key=lambda i: i.compress_size)
        for password in passwords:
            try:
                _zip_try(zf, smallest, password)
            except errors:
                continue
            found = password
            break
    return {"kind": "zip", "encrypted": bool(locked), "password": found, "members": entries}


def _list_7z(f, args, errors):
    import py7zr

    try:
        sz, members = _7z_open(f, None)
        header_locked = False
    except py7zr.exceptions.PasswordRequired:
        sz, members, header_locked = None, [], True
    encrypted = header_locked or bool(sz and sz.password_protected)
    found = None
    if encrypted:
        for password in args["passwords"]:
            try:
                sz, members = _7z_open(f, password)
                if members:
                    _7z_read(sz, min(members, key=lambda m: m.uncompressed).filename, None, PROBE_BYTES, probe=True)
            except (*errors, py7zr.exceptions.PasswordRequired):
                continue
            found = password
            break
    entries = [_entry(m.filename, m.uncompressed, encrypted) for m in members]
    return {"kind": "7z", "encrypted": encrypted, "password": found, "members": entries}


def prepare_extract(args):
    _warm_up()
    f = open(args["archive"], "rb")  # noqa: SIM115  (closed by run)
    out = open(args["output"], "wb")  # noqa: SIM115  (opened before the lockdown, which forbids new files)

    def run():
        with f, out:
            if args["kind"] == "zip":
                zf, members = _zip_open(f)
                info = next((i for i in members if i.filename == args["member"]), None)
                if info is None:
                    raise ArchiveError("that file isn't in the archive")
                _zip_try(zf, info, args["password"], out, args["max_bytes"])
            else:
                sz, members = _7z_open(f, args["password"])
                if not any(m.filename == args["member"] for m in members):
                    raise ArchiveError("that file isn't in the archive")
                _7z_read(sz, args["member"], out, args["max_bytes"])
            return {"size": out.tell()}

    return run
