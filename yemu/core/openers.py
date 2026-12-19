"""
Custom openers: [[analysis.openers]] entries say which program opens a file type in the guest, in place of running
the file itself (Linux) or its usual host (Windows). Each entry: ext (".pdf"), os ("linux" or "windows"), program,
and args, where {file} is the sample's path in the guest (quoted by YEMU; added at the end when args leaves it out).
The program runs as the sample would: as the analyst, traced, and on Windows named in the sample's process tree,
since its command line holds the sample's path.
"""

import shlex

OSES = ("linux", "windows")


def problem(entries):
    """Why [[analysis.openers]] can't be used, or ''."""
    seen = set()
    for n, e in enumerate(entries, 1):
        if not isinstance(e, dict):
            return f"opener {n} must be a table"
        ext, os_name, program, args = e.get("ext"), e.get("os"), e.get("program"), e.get("args", "{file}")
        if not isinstance(ext, str) or not ext.startswith(".") or len(ext) < 2 or any(c in ext for c in "/\\ "):
            return f"opener {n}: ext must look like .pdf"
        if os_name not in OSES:
            return f"opener {n}: os must be linux or windows"
        if not isinstance(program, str) or not program.strip():
            return f"opener {n}: program is empty"
        if not isinstance(args, str) or any(c in program + args for c in "\r\n\0"):
            return f"opener {n}: program and args must be one line of text"
        if (ext.lower(), os_name) in seen:
            return f"opener {n}: {ext} has another opener for {os_name}"
        seen.add((ext.lower(), os_name))
    return ""


def find(config, os_name, path):
    """The opener entry for this guest file, or None. The longest matching extension wins (.tar.gz over .gz)."""
    name = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    matches = [
        e for e in config["analysis"].get("openers", []) if e["os"] == os_name and name.endswith(e["ext"].lower())
    ]
    return max(matches, key=lambda e: len(e["ext"]), default=None)


def _args(entry, quoted):
    args = entry.get("args", "{file}") or "{file}"
    return args.replace("{file}", quoted) if "{file}" in args else f"{args} {quoted}"


def linux_command(entry, path):
    """A shell command: the program, then its arguments with the quoted path."""
    return f"{shlex.quote(entry['program'].strip())} {_args(entry, shlex.quote(path))}"


def windows_launch(entry, path):
    """(program, arguments) for a scheduled task."""
    return entry["program"].strip().strip('"'), _args(entry, f'"{path}"')


def describe(entry):
    return f"{entry['program'].strip()} {entry.get('args', '{file}') or '{file}'}"
