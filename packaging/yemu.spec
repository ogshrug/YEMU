# PyInstaller spec: one folder with `yemu` (CLI, console) and `yemu-gui` (desktop app, windowed).
# Build with:  pyinstaller packaging/yemu.spec --noconfirm   (or python scripts/build.py)
import re
import sys
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files, collect_submodules, copy_metadata

ROOT = Path(SPECPATH).parent
ICON = str(ROOT / "yemu" / "gui" / "assets" / ("yemu.ico" if sys.platform == "win32" else "yemu.png"))

datas = [
    (str(ROOT / "yemu" / "rules" / "default.yar"), "yemu/rules"),
    (str(ROOT / "yemu" / "guest" / "fakenet.py"), "yemu/guest"),
    (str(ROOT / "yemu" / "guest" / "gateway.py"), "yemu/guest"),
    (str(ROOT / "yemu" / "guest" / "autounattend.xml"), "yemu/guest"),
    (str(ROOT / "yemu" / "guest" / "windows-debloat.ps1"), "yemu/guest"),
    (str(ROOT / "yemu" / "guest" / "interact.ps1"), "yemu/guest"),
    (str(ROOT / "yemu" / "guest" / "trace.bt"), "yemu/guest"),
    (str(ROOT / "yemu" / "guest" / "sysmon.xml"), "yemu/guest"),
    (str(ROOT / "yemu" / "guest" / "signing-roots.pem"), "yemu/guest"),
    (str(ROOT / "yemu" / "gui" / "assets"), "yemu/gui/assets"),
    (str(ROOT / "LICENSE"), "."),
    (str(ROOT / "NOTICE"), "."),
]
datas += collect_data_files("reportlab")
hiddenimports = collect_submodules("yemu") + collect_submodules("scapy.layers") + ["pycdlib", "aiosqlite"]
# capa and vivisect pick parsers, architectures and analysis passes by name at run time
for pkg in ("capa", "vivisect", "envi", "viv_utils", "vstruct", "PE", "Elf"):
    hiddenimports += collect_submodules(pkg, filter=lambda name: not any(
        part in name for part in (".ida", ".ghidra", ".binja", ".tests", "vivisect.qt", "vqt", "vdb.qt")
    ))
datas += collect_data_files("capa") + collect_data_files("vivisect") + collect_data_files("envi")
# Volatility finds its plugins and symbol tables by walking its folders, so they go in as files too
hiddenimports += collect_submodules("volatility3")
datas += collect_data_files("volatility3", include_py_files=True)
# its license (VSL 1.0) travels with it, in volatility3-<version>.dist-info/LICENSE.txt
datas += copy_metadata("volatility3")
# Qt modules YEMU never uses; keeps the bundle a lot smaller
excludes = [
    "PySide6.QtWebEngineCore", "PySide6.QtWebEngineWidgets", "PySide6.QtWebEngineQuick", "PySide6.Qt3DCore",
    "PySide6.Qt3DRender", "PySide6.QtMultimedia", "PySide6.QtQuick", "PySide6.QtQml", "PySide6.QtCharts",
    "PySide6.QtDataVisualization", "PySide6.QtPdf", "PySide6.QtBluetooth", "PySide6.QtLocation",
    "PySide6.QtPositioning", "PySide6.QtSensors", "PySide6.QtSerialPort", "PySide6.QtWebSockets",
    "tkinter", "matplotlib", "IPython", "numpy.tests", "pytest",
]
libvirt_bindings = []
if sys.platform == "linux":
    try:
        import libvirtmod
        import libvirtmod_qemu
    except ImportError:  # built without libvirt-python: the bundle has the qemu backend only
        pass
    else:
        # The compiled bindings skip Analysis and go straight into the folder (below), so PyInstaller doesn't copy
        # the libvirt client library and its ~50 dependencies from the build machine: they come from the system,
        # matching its libvirtd. Without libvirt installed the import fails and YEMU uses the qemu backend.
        libvirt_bindings = [(Path(m.__file__).name, m.__file__, "BINARY") for m in (libvirtmod, libvirtmod_qemu)]
        hiddenimports += ["libvirt", "libvirt_qemu"]
        excludes += ["libvirtmod", "libvirtmod_qemu"]


def analysis(script):
    return Analysis([str(ROOT / "packaging" / script)], pathex=[str(ROOT)], datas=datas,
                    hiddenimports=hiddenimports, excludes=excludes, noarchive=False)


cli = analysis("entry_cli.py")
gui = analysis("entry_gui.py")

def version_info(description, filename):
    """The Windows version resource: product name and version, which code signing requires to be set."""
    if sys.platform != "win32":
        return None
    from PyInstaller.utils.win32.versioninfo import (
        FixedFileInfo, StringFileInfo, StringStruct, StringTable, VarFileInfo, VarStruct, VSVersionInfo,
    )

    text = re.search(r'__version__ = "([^"]+)"', (ROOT / "yemu" / "__init__.py").read_text(encoding="utf-8"))[1]
    nums = tuple(int(n) for n in (re.findall(r"\d+", text) + ["0"] * 4)[:4])
    strings = [
        StringStruct("CompanyName", "Armaan Guha"),
        StringStruct("FileDescription", description),
        StringStruct("FileVersion", text),
        StringStruct("InternalName", filename),
        StringStruct("LegalCopyright", "Apache-2.0"),
        StringStruct("OriginalFilename", f"{filename}.exe"),
        StringStruct("ProductName", "YEMU"),
        StringStruct("ProductVersion", text),
    ]
    return VSVersionInfo(
        ffi=FixedFileInfo(filevers=nums, prodvers=nums),
        kids=[StringFileInfo([StringTable("040904B0", strings)]), VarFileInfo([VarStruct("Translation", [1033, 1200])])],
    )


cli_exe = EXE(PYZ(cli.pure), cli.scripts, [], exclude_binaries=True, name="yemu", console=True, icon=ICON,
             version=version_info("YEMU command line", "yemu"))
gui_exe = EXE(PYZ(gui.pure), gui.scripts, [], exclude_binaries=True, name="yemu-gui", console=False, icon=ICON,
             version=version_info("YEMU desktop app", "yemu-gui"))

COLLECT(cli_exe, cli.binaries + libvirt_bindings, cli.datas, gui_exe, gui.binaries, gui.datas, name="YEMU")
