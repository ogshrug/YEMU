"""capa: what the sample's code can do (capabilities), mapped to MITRE ATT&CK techniques and MBC behaviours.

capa (Mandiant, Apache-2.0) disassembles the sample with vivisect and matches its rules against the code. It
parses untrusted input, so it runs in the locked-down parser worker (isolate task "capa"). The worker can't open
files once locked down, so it reads the sample first and vivisect loads it from memory.

The rules come from github.com/mandiant/capa-rules at the tag of the installed capa version (rules and engine are
released together), downloaded like YARA rules: size-capped, only *.yml files, staged and swapped into place.
"""

import io
import logging
import re
import shutil
import tempfile
import zipfile
from pathlib import Path, PurePosixPath

from yemu import paths

try:
    import capa.version as _capa_version
except ImportError:  # optional: everything else works without it
    _capa_version = None  # type: ignore[assignment,unused-ignore]

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None  # type: ignore[assignment]

RULES_URL = "https://github.com/mandiant/capa-rules/archive/refs/tags/v{version}.zip"
MAX_RULES_MB = 50
MAX_SAMPLE_MB = 64  # capa on bigger files takes too long to be worth it
MAX_CAPABILITIES = 300
# "Tactic::Technique::Sub-technique [T1234.001]" (ATT&CK) or "Objective::Behavior::Method [B0001.032]" (MBC)
ENTRY = re.compile(r"^(?P<path>.+?)\s*\[(?P<id>[A-Z]+\d+(?:\.\d+)?)\]$")

logger = logging.getLogger(__name__)


class CapaError(RuntimeError):
    pass


def version():
    return _capa_version.__version__ if _capa_version else None


def rules_dir():
    return paths.data_dir() / "capa-rules"


def rules_version():
    """The capa-rules tag installed, or None."""
    try:
        return (rules_dir() / ".version").read_text(encoding="utf-8").strip() or None
    except OSError:
        return None


def rules_ready():
    return version() is not None and rules_version() == version()


def sync_rules(max_mb=MAX_RULES_MB):
    """Download the capa rules that match the installed capa. Returns the number of rules."""
    ver = version()
    if ver is None:
        raise CapaError("capa is not installed")
    if requests is None:
        raise CapaError("the requests package is not installed")
    try:
        with requests.get(RULES_URL.format(version=ver), stream=True, timeout=(15, 120)) as r:
            r.raise_for_status()
            data, size = io.BytesIO(), 0
            for chunk in r.iter_content(1 << 16):
                size += len(chunk)
                if size > max_mb << 20:
                    raise CapaError(f"the capa rules download is larger than {max_mb} MB")
                data.write(chunk)
    except requests.RequestException as e:
        raise CapaError(f"could not download the capa rules ({type(e).__name__})") from None
    return _install(data, ver, max_mb)


def _install(data, ver, max_mb=MAX_RULES_MB):
    target = rules_dir()
    staging = Path(tempfile.mkdtemp(prefix=".capa-", dir=target.parent))
    count, total = 0, 0
    try:
        with zipfile.ZipFile(data) as z:
            for info in z.infolist():
                parts = PurePosixPath(info.filename).parts[1:]  # below the archive's top folder
                if info.is_dir() or not info.filename.endswith(".yml") or not parts:
                    continue
                if any(p in ("", ".", "..") or p.startswith(".") or ":" in p or "\\" in p for p in parts):
                    continue  # also skips .github: only plain relative paths
                total += info.file_size
                if total > max_mb << 20:
                    raise CapaError(f"the capa rules unpack to more than {max_mb} MB")
                out = staging.joinpath(*parts)
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_bytes(z.read(info))
                count += 1
        if count == 0:
            raise CapaError("the download held no capa rules")
        (staging / ".version").write_text(ver, encoding="utf-8")
        old = target.with_name(".capa-old")
        shutil.rmtree(old, ignore_errors=True)
        if target.exists():
            target.rename(old)
        staging.rename(target)
        shutil.rmtree(old, ignore_errors=True)
        shutil.rmtree(cache_dir(), ignore_errors=True)  # compiled rules of the old set
        return count
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def cache_dir():
    return paths.cache_dir() / "capa"


# --- the worker side (isolate task "capa") ------------------------------------------------------------------------


def _import_everything():
    """vivisect picks its parsers, architectures and analysis passes by name at run time; after the lockdown no
    module file can be opened, so import them all now."""
    import importlib
    import pkgutil

    import capa
    import envi
    import rich  # capa's progress display, imported when the analysis starts
    import viv_utils
    import vivisect
    import vstruct

    for pkg in (capa, envi, vivisect, viv_utils, vstruct, rich):
        for mod in pkgutil.walk_packages(pkg.__path__, pkg.__name__ + "."):
            # __main__ modules run their program (capa's CLI) when imported
            skips = (".ida", ".ghidra", ".binja", ".tests", "vivisect.qt", "vqt", "__main__")
            if any(skip in mod.name for skip in skips):
                continue
            try:
                importlib.import_module(mod.name)
            except (Exception, SystemExit):  # noqa: S112  (optional GUI, platform or script modules)
                continue


def prepare(args):
    """Load everything (modules, rules, the sample); returns run(), which parses the sample."""
    import capa.rules
    import viv_utils

    _import_everything()
    # read from the installed package's metadata, which can't be opened after the lockdown
    viv_version = viv_utils.getVivisectLibraryVersion()
    cache = Path(args["cache"])
    cache.mkdir(parents=True, exist_ok=True)
    rules = capa.rules.get_rules([Path(args["rules"])], cache_dir=cache)
    with open(args["target"], "rb") as f:
        data = f.read((MAX_SAMPLE_MB << 20) + 1)
    if len(data) > MAX_SAMPLE_MB << 20:
        return lambda: {"skipped": f"larger than {MAX_SAMPLE_MB} MB"}
    return lambda: analyse(rules, data, viv_version)


class _Sample:
    """What capa's extractor reads from the sample's path, from memory."""

    def __init__(self, data):
        self.data = data
        self.name = "sample"

    def read_bytes(self):
        return self.data

    def __str__(self):
        return self.name


def analyse(rules, data, viv_version="N/A"):
    import capa.capabilities.common
    import viv_utils
    import viv_utils.flirt
    import vivisect
    import vivisect.parsers
    from capa.features.common import OS_AUTO
    from capa.features.extractors.viv.extractor import VivisectFeatureExtractor

    fmt = vivisect.parsers.guessFormat(data[:32])
    if fmt not in ("pe", "elf"):
        return {"skipped": "not a PE or ELF file"}
    vw = vivisect.VivWorkspace()
    vw.verbose = False
    pe = vw.config.getSubConfig("viv").getSubConfig("parsers").getSubConfig("pe")
    pe["loadresources"], pe["nx"] = True, True
    try:
        vw.loadFromFd(io.BytesIO(data), fmtname=fmt)
    except Exception as e:  # vivisect raises plain Exception for files it can't parse
        return {"skipped": f"vivisect could not load the file: {str(e)[:200]}"}
    vw.setMeta("version", viv_version)  # what viv_utils.setVwVivisectLibraryVersion records
    viv_utils.flirt.register_flirt_signature_analyzers(vw, [])
    try:
        vw.delFuncAnalysisModule("vivisect.analysis.generic.symswitchcase")  # capa does the same: slow worst case
    except Exception:  # noqa: S110
        pass
    vw.analyze()
    extractor = VivisectFeatureExtractor(vw, _Sample(data), OS_AUTO)  # type: ignore[arg-type,unused-ignore]
    found = capa.capabilities.common.find_capabilities(rules, extractor, disable_progress=True)
    return summarise(rules, found.matches)


def _entries(values):
    out = []
    for value in values or []:
        m = ENTRY.match(str(value).strip())
        if m:
            *path, name = [p.strip() for p in m.group("path").split("::")]
            out.append({"id": m.group("id"), "name": name, "category": path[0] if path else ""})
    return out


def summarise(rules, matches):
    caps = []
    for name in sorted(matches):
        rule = rules[name]
        if rule.is_subscope_rule() or rule.meta.get("lib"):  # building blocks, not capabilities
            continue
        caps.append({
            "name": name,
            "namespace": rule.meta.get("namespace", ""),
            "attack": _entries(rule.meta.get("att&ck")),
            "mbc": _entries(rule.meta.get("mbc")),
            "matches": len(matches[name]),
        })  # fmt: skip
    return {"capabilities": caps[:MAX_CAPABILITIES], "total": len(caps), "version": version()}


def techniques(result):
    """Unique ATT&CK techniques in a capa result: [{"id", "name", "category" (tactic), "capabilities": [...]}]."""
    seen: dict = {}
    for cap in (result or {}).get("capabilities", []):
        for t in cap.get("attack", []):
            entry = seen.setdefault(t["id"], {**t, "capabilities": []})
            entry["capabilities"].append(cap["name"])
    return sorted(seen.values(), key=lambda t: t["id"])
