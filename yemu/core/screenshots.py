"""
Screenshots of the guest's screen while the sample runs, for the report's filmstrip.

The QEMU backend asks QEMU for a PNG of the display (QMP `screendump`); libvirt hands over a PPM, which is turned
into a PNG here. Either way the image is drawn by the hypervisor on the host from the guest's framebuffer, so the
guest controls the pixels but not the file format.
"""

import re
import struct
import zlib

from yemu import paths

FRAME_NAME = re.compile(r"^\d{3}\.png$")
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def folder(analysis_id):
    return paths.captures_dir() / f"{int(analysis_id)}-screens"


def frames(analysis_id, recorded):
    """[{path, t}] of an analysis's recorded frames that are still on disk, in order (t: seconds after start)."""
    out = []
    base = folder(analysis_id)
    for frame in recorded or []:
        name = frame.get("file", "") if isinstance(frame, dict) else ""
        path = base / name
        if FRAME_NAME.match(name) and path.is_file():
            out.append({"path": str(path), "t": float(frame.get("t") or 0)})
    return out


def png(width, height, rgb):
    """A PNG of raw 8-bit RGB rows."""

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)

    stride = width * 3
    raw = b"".join(b"\0" + rgb[y * stride : (y + 1) * stride] for y in range(height))
    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return PNG_SIGNATURE + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b"")


def ppm_to_png(data):
    """libvirt's screenshot (binary PPM, P6, 8-bit) as a PNG. Raises ValueError for anything else."""
    m = re.match(rb"P6\s+(?:#[^\n]*\n\s*)*(\d+)\s+(\d+)\s+(\d+)\s", data)
    if not m:
        raise ValueError("not a binary PPM")
    width, height, depth = (int(g) for g in m.groups())
    if depth != 255 or not 0 < width <= 8192 or not 0 < height <= 8192:
        raise ValueError(f"unsupported PPM ({width}x{height}, depth {depth})")
    pixels = data[m.end() : m.end() + width * height * 3]
    if len(pixels) != width * height * 3:
        raise ValueError("truncated PPM")
    return png(width, height, pixels)


def pick(frames, most=12):
    """At most `most` frames, spread evenly over the run, first and last included."""
    if len(frames) <= most:
        return list(frames)
    return [frames[round(i * (len(frames) - 1) / (most - 1))] for i in range(most)]


def is_png(path):
    try:
        with open(path, "rb") as f:
            return f.read(8) == PNG_SIGNATURE
    except OSError:
        return False
