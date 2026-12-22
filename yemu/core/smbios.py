"""
SMBIOS structures a desktop PC has and QEMU doesn't write: caches, port connectors, slots, voltage, temperature and
current probes, fans and onboard devices (layouts from the DMTF SMBIOS reference specification, 3.x).

A guest without them is easy to tell from a PC: Windows lists no Win32_Fan, Win32_CacheMemory, Win32_PortConnector
and so on, and QEMU writes about a dozen structures where a PC has 50 or more (al-khaser checks for 40 or fewer).
The QEMU backend passes each one with -smbios file=, for disguised VMs.
"""

import struct

FIRST_HANDLE = 0x3000  # above the handles QEMU gives its own structures (0x0000 to 0x2900, and 0x7F00)


def structure(kind, handle, body=b"", strings=()):
    """One structure: header, formatted area, then its strings, each NUL-terminated, and a closing NUL."""
    text = b"".join(s.encode("ascii") + b"\0" for s in strings) or b"\0"
    return struct.pack("<BBH", kind, 4 + len(body), handle) + body + text + b"\0"


def _probe(kind, handle, name, location, maximum, minimum, nominal):
    # 26 voltage (mV), 28 temperature (1/10 C), 29 current (mA): description, location (3 processor, 7 board) and
    # status (OK),
    # maximum, minimum, resolution, tolerance, accuracy (unknown: 0x8000), OEM-defined, nominal value
    body = struct.pack("<BBHHHHHIH", 1, location | 0x60, maximum, minimum, 0x8000, 0x8000, 0x8000, 0, nominal)
    return structure(kind, handle, body, [name])


def desktop(ram_mb):
    """The structures, in order, for a desktop with ram_mb of memory."""
    handles = iter(range(FIRST_HANDLE, FIRST_HANDLE + 0x100))
    out = []
    # 7: caches. Configuration (level, enabled, internal, write-back), maximum and installed size in KB,
    # SRAM types, speed, error correction, system cache type, associativity
    for name, level, kb, kind, ways in (("L1 Cache", 0, 512, 4, 7), ("L2 Cache", 1, 4096, 5, 8),
                                        ("L3 Cache", 2, 16384, 5, 9)):  # fmt: skip
        config = 0x0180 | level  # enabled, write-back
        body = struct.pack("<BHHHHHBBBB", 1, config, kb, kb, 0x20, 0x20, 0, 5, kind, ways)
        out.append(structure(7, next(handles), body, [name]))
    # 8: port connectors, as on a small-form-factor office PC's back and front panels
    ports = [("USB1", 0x12, 0x10), ("USB2", 0x12, 0x10), ("USB3", 0x12, 0x10), ("USB4", 0x12, 0x10),
             ("USB5", 0x12, 0x10), ("USB6", 0x12, 0x10), ("USB-C1", 0x23, 0x10), ("USB-C2", 0x23, 0x10),
             ("NIC", 0x0B, 0x1F), ("HDMI", 0xFF, 0x1C), ("DP1", 0xFF, 0x1C), ("DP2", 0xFF, 0x1C),
             ("LINE-OUT", 0x1F, 0x1D), ("AUDIO", 0x1F, 0x1D), ("SERIAL", 0x08, 0x09), ("PS2", 0x0F, 0x0E)]  # fmt: skip
    for name, connector, port in ports:
        body = struct.pack("<BBBBB", 0, 0, 1, connector, port)  # internal: none; external designator and type
        out.append(structure(8, next(handles), body, [name]))
    # 9: system slots (PCI Express x16 and x1, M.2), with their bus addresses
    slots = [("SLOT1", 0xB6, 0x0D, 3, 1), ("SLOT2", 0xB0, 0x08, 4, 2), ("M.2 SLOT1", 0x13, 0x0B, 4, 3),
             ("M.2 SLOT2", 0x13, 0x0B, 3, 4), ("M.2 WLAN", 0x14, 0x08, 4, 5)]  # fmt: skip
    for name, kind, width, usage, slot_id in slots:
        body = struct.pack("<BBBBBHBBHBB", 1, kind, width, usage, 3, slot_id, 0x0C, 0x01, 0, slot_id, 0)
        out.append(structure(9, next(handles), body, [name]))
    # 26, 28, 29: probes; 27: fans, each tied to the temperature probe it cools for
    out.append(_probe(26, next(handles), "CPU Core Voltage", 3, 1500, 600, 1050))
    out.append(_probe(26, next(handles), "+12V", 7, 12600, 11400, 12000))
    cpu_temp = next(handles)
    out.append(_probe(28, cpu_temp, "CPU Temperature", 3, 1000, 0, 450))
    board_temp = next(handles)
    out.append(_probe(28, board_temp, "Ambient Temperature", 7, 850, 0, 300))
    out.append(_probe(29, next(handles), "Processor Current", 3, 65000, 0, 15000))
    for probe, name, rpm in ((cpu_temp, "CPU Fan", 1200), (board_temp, "System Fan", 900)):
        body = struct.pack("<HBBIHB", probe, 0x63, 1, 0, rpm, 1)  # fan, status OK; group, nominal speed
        out.append(structure(27, next(handles), body, [name]))
    # 20: where the memory device sits in the address space (QEMU's own type 17 and 19 handles)
    kb = ram_mb * 1024
    out.append(structure(20, next(handles), struct.pack("<IIHHBBB", 0, kb - 1, 0x1100, 0x1300, 1, 1, 0)))
    # 41: onboard devices (video, Ethernet, sound, SATA), enabled
    for name, kind, bus, devfn in (("Onboard IGD", 0x83, 0, 0x10), ("Onboard LAN", 0x85, 0, 0xFE),
                                   ("Onboard Audio", 0x87, 0, 0xFB), ("Onboard SATA", 0x89, 0, 0xB8)):  # fmt: skip
        out.append(structure(41, next(handles), struct.pack("<BBBHBB", 1, kind, 1, 0, bus, devfn), [name]))
    out.append(structure(11, next(handles), struct.pack("<B", 2), ["Dell System", "1[0A9C]"]))  # OEM strings
    out.append(structure(12, next(handles), struct.pack("<B", 1), ["To Be Filled By O.E.M."]))  # config options
    # 13: BIOS language, one installed and current; 24: hardware security, every setting "not implemented"
    out.append(structure(13, next(handles), struct.pack("<BB15sB", 1, 1, b"", 1), ["enUS"]))
    out.append(structure(24, next(handles), struct.pack("<B", 0xFF)))
    return out
