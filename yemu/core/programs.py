"""
Finding the programs YEMU runs. Windows looks for a bare name in the current folder before (or besides) the PATH, and
YEMU is often started in a folder full of samples: one named taskkill.exe or qemu-img.exe would run on the host. So
every program is started by its full path, from an absolute PATH folder or the system's own.
"""

import os
import sys
from pathlib import Path


def which(name):
    """The full path of a program on the PATH, never from the current folder; None when there is none. A path is
    taken as it is, if it's absolute."""
    name = os.path.expanduser(str(name))
    if os.path.dirname(name):
        return name if os.path.isabs(name) and os.path.isfile(name) else None
    windows = sys.platform == "win32"
    exe = f"{name}.exe" if windows and not name.lower().endswith(".exe") else name
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        folder = folder.strip('"')
        if not os.path.isabs(folder):  # "", "." and the like: the current folder
            continue
        path = os.path.join(folder, exe)
        if os.path.isfile(path) and (windows or os.access(path, os.X_OK)):
            return path
    return None


def system(name):
    """The full path of one of Windows' own tools (taskkill, icacls)."""
    return str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / f"{name}.exe")


def harden():
    """At start-up on Windows: this process and the ones it starts no longer look for programs or DLLs in the current
    folder. A release build's loader has already pointed the DLL search at the bundle, so that part is left alone."""
    if sys.platform != "win32":
        return
    os.environ["NoDefaultCurrentDirectoryInExePath"] = "1"
    if not getattr(sys, "frozen", False):
        import ctypes

        ctypes.windll.kernel32.SetDllDirectoryW("")
