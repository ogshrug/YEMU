"""Metasploit reverse-shell stagers (linux/x86, linux/x64, windows/x86): the address they connect back to, which
the shellcode builds as a sockaddr_in on the stack or in a register."""

import ipaddress
import re

FAMILY = "Metasploit"
RULE = """
rule yemu_config_metasploit
{
    meta:
        family = "Metasploit"
    strings:
        $x86 = { 68 ?? ?? ?? ?? 68 02 00 ?? ?? 89 E1 }
        $x64 = { 48 B9 02 00 ?? ?? ?? ?? ?? ?? 51 48 89 E6 }
        $win = { 68 ?? ?? ?? ?? 68 02 00 ?? ?? 89 E6 }
    condition:
        any of them
}
"""
# push <ip>; push 0x<port>0002; mov ecx, esp (linux) or mov esi, esp (windows)
X86 = re.compile(rb"\x68(.{4})\x68\x02\x00(.{2})\x89[\xe1\xe6]", re.S)
# mov rcx, <sockaddr: 02 00, port, ip>; push rcx; mov rsi, rsp
X64 = re.compile(rb"\x48\xb9\x02\x00(.{2})(.{4})\x51\x48\x89\xe6", re.S)


def extract(data):
    found = []
    for m in X86.finditer(data):
        found.append((m.group(1), m.group(2), "x86"))
    for m in X64.finditer(data):
        found.append((m.group(2), m.group(1), "x64"))
    c2, arches = [], []
    for ip, port, arch in found[:10]:
        address = ipaddress.IPv4Address(ip)
        number = int.from_bytes(port, "big")
        if address.is_unspecified or not number:
            continue
        c2.append({"host": str(address), "port": number, "protocol": "tcp"})
        arches.append(arch)
    if not c2:
        return None
    return {"c2": c2, "other": {"payload": "reverse shell", "arch": ", ".join(sorted(set(arches)))}}
