"""
What YEMU remembers about each VM it built (<data>/vms.json): when, and whether its Windows is the 90-day evaluation,
so it can warn before the evaluation runs out. Reverting to the snapshot doesn't reset it: Windows counts the days
from its install, by the guest's clock, which YEMU keeps in step with the host's.
"""

import json
import logging
import os
import tempfile
from datetime import date, timedelta

from yemu import paths

logger = logging.getLogger(__name__)

EVALUATION_DAYS = 90
WARN_DAYS = 14  # warn when fewer days than this are left


def _today():
    return date.today()


def _file():
    return paths.data_dir() / "vms.json"


def load():
    try:
        data = json.loads(_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def record(vm_name, evaluation, created=None):
    """Note that vm_name was built on created (today by default), from the Windows evaluation or not."""
    data = load()
    data[vm_name] = {"created": (created or _today()).isoformat(), "evaluation": bool(evaluation)}
    fd, tmp = tempfile.mkstemp(dir=_file().parent, prefix=".vms-")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, _file())


def evaluation_start(backend, vm_name):
    """The day the VM's Windows evaluation started, or None (not Windows, not the evaluation, or not known).
    VMs built before YEMU kept records count from the day their folder was made, where the backend knows it."""
    rec = load().get(vm_name)
    if rec:
        try:
            return date.fromisoformat(rec["created"]) if rec.get("evaluation") else None
        except (KeyError, TypeError, ValueError):
            return None
    if backend.guest_os(vm_name) != "windows":
        return None
    return backend.created(vm_name)


def evaluation_warning(backend, vm_name, today=None):
    """A warning when the VM's Windows evaluation has run out or will within WARN_DAYS, else None."""
    try:
        start = evaluation_start(backend, vm_name)
    except Exception as e:  # a VM the backend can't read: no warning, rather than no list
        logger.debug("No evaluation date for %s: %s", vm_name, e)
        return None
    if start is None:
        return None
    ends = start + timedelta(days=EVALUATION_DAYS)
    left = (ends - (today or _today())).days
    if left >= WARN_DAYS:
        return None
    fix = (
        "Rebuild it (yemu vm create --distro windows, or Create VM in the app), "
        "or install from your own licensed ISO with --iso."
    )
    if left <= 0:
        return (
            f"{vm_name}: its Windows evaluation ended on {ends:%d %b %Y}. "
            f"Windows shuts itself down every hour once it has, which cuts runs short. {fix}"
        )
    days = "1 day" if left == 1 else f"{left} days"
    return f"{vm_name}: its Windows evaluation ends in {days}, on {ends:%d %b %Y}. {fix}"
