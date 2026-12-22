"""Deletes an analysis: its record and events, and the captures, screenshots, dropped files and reports it left."""

import asyncio
import os

from yemu import paths
from yemu.core import memory_forensics


class RemovalError(RuntimeError):
    pass


def analysis_files(analysis_id):
    n = int(analysis_id)
    found = {p for pattern in (f"{n}-*", f"{n}.pcap*") for p in paths.captures_dir().glob(pattern)}
    return sorted(found | set(paths.reports_dir().glob(f"report_{n}.*")))


def _remove_files(analysis_id):
    left = []
    for path in analysis_files(analysis_id):
        if path.is_dir() and not path.is_symlink():
            memory_forensics.remove(path)
        else:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
        if os.path.lexists(path):
            left.append(str(path))
    if left:
        raise RemovalError(f"could not delete {left[0]}" + (f" and {len(left) - 1} more" if len(left) > 1 else ""))


async def delete_analysis(db, analysis_id):
    """False if there's no such analysis. The files go first: the record stays if any can't be deleted, so nothing
    is left on disk that no record leads to."""
    details = await db.get_analysis_details(analysis_id)
    if not details:
        return False
    if details.get("status") == "running":
        raise RemovalError(f"analysis #{analysis_id} is still running")
    await asyncio.to_thread(_remove_files, analysis_id)
    await db.delete_analysis(analysis_id)
    return True
