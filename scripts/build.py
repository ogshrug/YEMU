"""
Build YEMU release artifacts into dist/:

  yemu-<ver>-py3-none-any.whl, yemu-<ver>.tar.gz     Python packages
  YEMU-<ver>-windows-x64.zip | YEMU-<ver>-linux-x86_64.tar.gz   PyInstaller bundle
  YEMU-<ver>-windows-x64-setup.exe                   Windows installer (needs Inno Setup, --installer)

Everything is built from a fresh virtualenv (.build-venv) so unrelated packages from
the developer's machine never end up in the bundle. The frozen executables are
smoke-tested before anything is archived.

  python scripts/build.py [--installer] [--skip-bundle] [--keep-venv]
"""
import argparse
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import venv
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist"
VENV = ROOT / ".build-venv"
IS_WIN = sys.platform == "win32"


def run(*cmd, env=None, cwd=ROOT):
    print("+", " ".join(str(c) for c in cmd), flush=True)
    subprocess.run([str(c) for c in cmd], check=True, cwd=cwd, env=env)


def version():
    ns = {}
    exec((ROOT / "yemu" / "__init__.py").read_text(encoding="utf-8"), ns)
    return ns["__version__"]


def venv_python():
    if not VENV.exists():
        print(f"Creating {VENV}")
        venv.create(VENV, with_pip=True)
    py = VENV / ("Scripts/python.exe" if IS_WIN else "bin/python")
    run(py, "-m", "pip", "install", "--quiet", "--upgrade", "pip")
    # every dependency and build tool at the version and hash locked in packaging/build-requirements*.txt
    run(py, "-m", "pip", "install", "--quiet", "--require-hashes", "-r", "packaging/build-requirements.txt")
    run(py, "-m", "pip", "install", "--quiet", "--no-deps", "-e", ".")
    if not IS_WIN:
        # libvirt-python compiles against the libvirt headers (libvirt-dev and pkg-config)
        lock = ["--require-hashes", "-r", "packaging/build-requirements-libvirt.txt"]
        if subprocess.run([str(py), "-m", "pip", "install", "--quiet", *lock]).returncode:
            if os.environ.get("YEMU_BUILD_REQUIRE_LIBVIRT"):
                sys.exit("libvirt-python did not build: install libvirt-dev and pkg-config")
            print("WARNING: libvirt-python did not build (install libvirt-dev and pkg-config); "
                  "the bundle will only have the qemu backend")
    return py


def build_python_packages(py):
    run(py, "-m", "build", "--no-isolation", "--outdir", DIST)  # with the locked setuptools, not a fresh one


def build_bundle(py, ver):
    shutil.rmtree(ROOT / "build", ignore_errors=True)
    shutil.rmtree(DIST / "YEMU", ignore_errors=True)
    run(py, "-m", "PyInstaller", "packaging/yemu.spec", "--noconfirm", "--log-level", "WARN",
        "--distpath", DIST, "--workpath", ROOT / "build")
    bundle = DIST / "YEMU"
    exe = ".exe" if IS_WIN else ""

    # smoke tests against a throwaway data folder
    env = {**os.environ, "YEMU_HOME": str(ROOT / "build" / "smoke-home"), "QT_QPA_PLATFORM": "offscreen",
           "YEMU_SMOKE_TEST": "1"}
    run(bundle / f"yemu{exe}", "--version", env=env)
    run(bundle / f"yemu{exe}", "doctor", env=env)
    sample = ROOT / "build" / "smoke-sample.sh"
    sample.write_text("encrypt decrypt .locked\ncurl http://example.invalid\n", encoding="utf-8")
    print("+ yemu analyze (mock), parsers in the bundle's locked-down worker", flush=True)
    done = subprocess.run(
        [str(bundle / f"yemu{exe}"), "analyze", str(sample), "--backend", "mock", "--pcap", "--json"],
        env=env, capture_output=True, text=True,
    )
    if done.returncode not in (0, 3):  # 3: a malicious verdict (the mock's canned events), not a failure
        sys.exit(f"smoke test: yemu analyze exited with {done.returncode}\n{done.stdout}\n{done.stderr}")
    out = done.stdout
    rules = [m["rule"] for m in json.loads(json.loads(out)["yara_matches"] or "[]")]
    if not rules:  # the static scan runs in the worker: no match means it failed in the frozen build
        sys.exit(f"smoke test: no YARA match from the isolated static scan\n{out}")
    print(f"  static scan matched {rules}")
    smoke_capa(bundle / f"yemu{exe}")
    smoke_volatility(bundle / f"yemu{exe}")
    run(bundle / f"yemu-gui{exe}", env=env)

    if IS_WIN:
        out = zip_bundle(ver)
    else:
        out = DIST / f"YEMU-{ver}-{platform_tag()}.tar.gz"
        with tarfile.open(out, "w:gz") as t:
            t.add(bundle, arcname="YEMU")
            for extra, mode in (("install.sh", 0o755), ("io.github.ogshrug.YEMU.desktop", 0o644)):
                # set the mode here: a checkout can lose the executable bit, and `./install.sh` then fails
                t.add(ROOT / "packaging" / "linux" / extra, arcname=extra, filter=_with_mode(mode))
    print(f"Bundle: {out}")
    return bundle


CAPA_SMOKE_RULE = """rule:
  meta:
    name: smoke test executable
    namespace: test/format
    authors: [yemu]
    scopes: {static: file, dynamic: file}
    att&ck: ["Execution::Shared Modules [T1129]"]
  features:
    - or:
      - format: pe
      - format: elf
"""


def smoke_capa(yemu):
    """capa in the frozen worker, on the frozen yemu itself: vivisect loads modules by name, which PyInstaller
    can miss, and the worker must import them all before it locks itself down."""
    print("+ capa in the bundle's locked-down worker", flush=True)
    work = ROOT / "build" / "smoke-capa"
    shutil.rmtree(work, ignore_errors=True)
    (work / "rules").mkdir(parents=True)
    (work / "rules" / "smoke.yml").write_text(CAPA_SMOKE_RULE, encoding="utf-8")
    args = {"rules": str(work / "rules"), "cache": str(work / "cache"), "target": str(yemu)}
    request = work / "request.json"
    request.write_text(json.dumps({"task": "capa", "args": args, "memory_mb": 4096, "cpu_seconds": 600}),
                       encoding="utf-8")
    result = work / "result.json"
    result.touch()
    subprocess.run([str(yemu), "--yemu-isolated-worker", str(request), str(result)], cwd=work, timeout=900)
    reply = json.loads(result.read_text(encoding="utf-8") or "{}")
    names = [c["name"] for c in (reply.get("result") or {}).get("capabilities", [])]
    if not reply.get("ok") or names != ["smoke test executable"]:
        sys.exit(f"smoke test: capa in the frozen worker failed: {reply}")
    print(f"  capa matched {names} (lockdown: {', '.join(reply.get('lockdown', []))})")


def smoke_volatility(yemu):
    """The bundled Volatility must find its plugins: it walks its own folders for them, which PyInstaller doesn't."""
    print("+ Volatility 3 in the bundle", flush=True)
    # --help lists every plugin it loaded, by full name
    done = subprocess.run([str(yemu), "--yemu-volatility", "--help"], capture_output=True, text=True, timeout=300)
    names = set(re.findall(r"[\w.]+", done.stdout))
    # the plugins YEMU runs (memory_forensics.PLUGINS), read from the source: this script doesn't import yemu
    source = (ROOT / "yemu" / "core" / "memory_forensics.py").read_text(encoding="utf-8")
    wanted = set(re.findall(r'^\s+"\w+": "((?:linux|windows)\.[\w.]+)"', source, re.M))
    if done.returncode or not wanted <= names:
        sys.exit(f"smoke test: the bundled Volatility misses {sorted(wanted - names)}\n{done.stderr[-2000:]}")
    print(f"  Volatility has its {len(wanted)} plugins")


def zip_bundle(ver):
    """dist/YEMU as the portable zip (again, after the release workflow has signed the executables in it)."""
    bundle = DIST / "YEMU"
    out = DIST / f"YEMU-{ver}-{platform_tag()}.zip"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for f in bundle.rglob("*"):
            z.write(f, Path("YEMU") / f.relative_to(bundle))
    return out


def platform_tag():
    arch = "x64" if platform.machine().lower() in ("amd64", "x86_64") else platform.machine().lower()
    return f"windows-{arch}" if IS_WIN else f"linux-{'x86_64' if arch == 'x64' else arch}"


def write_sbom(py, ver):
    """A CycloneDX SBOM of the build environment: every package, version and hash the bundle was built from."""
    tool = ROOT / ".sbom-venv"
    if not tool.exists():
        venv.create(tool, with_pip=True)
    tpy = tool / ("Scripts/python.exe" if IS_WIN else "bin/python")
    run(tpy, "-m", "pip", "install", "--quiet", "--require-hashes", "-r", "packaging/sbom-requirements.txt")
    out = DIST / f"YEMU-{ver}-{platform_tag()}.cdx.json"
    run(tpy, "-m", "cyclonedx_py", "environment", "--pyproject", "pyproject.toml", "--mc-type", "application",
        "--output-format", "JSON", "--output-file", out, py)
    sbom = json.loads(out.read_text(encoding="utf-8"))
    sbom["metadata"]["component"]["version"] = ver  # pyproject's version is dynamic: the tool can't see it
    out.write_text(json.dumps(sbom, indent=2), encoding="utf-8")
    print(f"SBOM: {out} ({len(sbom.get('components', []))} components)")


def _with_mode(mode):
    def apply(info):
        info.mode = mode
        return info

    return apply


def find_iscc():
    candidates = [shutil.which("iscc"), shutil.which("ISCC")]
    for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles"),
                 os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs")):
        if base:
            candidates.append(os.path.join(base, "Inno Setup 6", "ISCC.exe"))
    return next((c for c in candidates if c and os.path.isfile(c)), None)


def build_installer(ver):
    iscc = find_iscc()
    if not iscc:
        sys.exit("Inno Setup (ISCC.exe) not found. Install it (winget install JRSoftware.InnoSetup) or drop --installer.")
    run(iscc, f"/DAppVersion={ver}", f"/DSourceDir={DIST / 'YEMU'}", f"/DOutputDir={DIST}",
        ROOT / "packaging" / "windows" / "yemu.iss")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--installer", action="store_true", help="also build the Windows installer (Inno Setup)")
    parser.add_argument("--skip-bundle", action="store_true", help="only build the wheel and sdist")
    parser.add_argument("--keep-venv", action="store_true", help="reuse .build-venv instead of recreating it")
    parser.add_argument(
        "--repackage", action="store_true",
        help="Windows: only rebuild the zip (and with --installer, the installer) from dist/YEMU, as it is now",
    )  # fmt: skip
    args = parser.parse_args()

    if args.repackage:
        if not IS_WIN or not (DIST / "YEMU").is_dir():
            sys.exit("--repackage needs Windows and an existing dist/YEMU")
        print(f"Bundle: {zip_bundle(version())}")
        if args.installer:
            build_installer(version())
        return

    if not args.keep_venv:
        shutil.rmtree(VENV, ignore_errors=True)
    DIST.mkdir(exist_ok=True)
    ver = version()
    py = venv_python()
    build_python_packages(py)
    if not args.skip_bundle:
        build_bundle(py, ver)
        write_sbom(py, ver)
        if args.installer:
            if not IS_WIN:
                sys.exit("--installer is only supported on Windows")
            build_installer(ver)
    print("\nArtifacts:")
    for f in sorted(DIST.iterdir()):
        if f.is_file():
            print(f"  {f.name}  ({f.stat().st_size / 1048576:.1f} MB)")


if __name__ == "__main__":
    main()
