"""
Disk diffing: a manifest of the guest's files before the sample runs and after, compared in the guest.
Finds files created, modified and deleted during the run, including those strace or Procmon can't pin on the
sample, and the programs and scripts it dropped, which YEMU copies out, hashes and scans.

The manifests live in YEMU's work folder, which belongs to root (Administrators on Windows): the sample runs
as the unprivileged analyst and can't rewrite them. The diff also shows whatever the guest OS changed in the
meantime, so it is listed but only the dropped programs' YARA and threat-intelligence matches are scored.
"""

import re
import shlex

MAX_CHANGES = 5000  # rows kept from one diff
MAX_DROPPED = 20  # dropped programs copied out per run
MAX_DROPPED_MB = 16  # bigger ones are listed and hashed, not copied
SHA256_RE = re.compile("[0-9a-fA-F]{64}")

LINUX_PRUNE = ("/proc", "/sys", "/dev/pts", "/run", "/tmp/yemu-*", "/var/lib/apt/lists", "/var/log/journal")
# tmpfs mounts malware likes, searched on top of / (find -xdev stays on one filesystem per starting point)
LINUX_ROOTS = ("/", "/tmp", "/dev/shm", "/var/tmp", "/run/user")

WINDOWS_ROOTS = (
    r"C:\Users", r"C:\ProgramData", r"C:\Program Files", r"C:\Program Files (x86)", r"C:\Windows\Temp",
    r"C:\Windows\System32\Tasks", r"C:\Windows\Tasks",
)  # fmt: skip
WINDOWS_PROGRAMS = (
    ".exe", ".dll", ".scr", ".sys", ".com", ".cpl", ".ocx", ".msi", ".ps1", ".psm1", ".bat", ".cmd", ".vbs",
    ".vbe", ".js", ".jse", ".wsf", ".hta", ".lnk", ".jar",
)  # fmt: skip
# ELF, MZ (PE), #! (script)
MAGIC = ("7f454c46", "4d5a", "2321")


def linux_manifest(out):
    q = shlex.quote
    prune = " -o ".join(f"-path {q(p)}" for p in LINUX_PRUNE)
    roots = " ".join(LINUX_ROOTS)
    # type, size, mtime, ctime (catches chmod and rewrites that keep the mtime), inode, path
    return (
        f"find {roots} -xdev \\( {prune} \\) -prune -o ! -type d "
        f"-printf '%y\\t%s\\t%T@\\t%C@\\t%i\\t%p\\n' > {q(out)} 2>/dev/null"
    )


def linux_diff(before, after, report, sample):
    """created/modified/deleted rows, then the dropped programs: 'dropped<TAB>sha256<TAB>size<TAB>path'."""
    q = shlex.quote
    awk = (
        "BEGIN{FS=OFS=\"\\t\"} NR==FNR{seen[$6]=$1 FS $2 FS $3 FS $4 FS $5; next} "
        "{k=$6; v=$1 FS $2 FS $3 FS $4 FS $5; if(!(k in seen)) print \"created\",$2,k; "
        "else if(seen[k]!=v) print \"modified\",$2,k; delete seen[k]} "
        "END{for(k in seen){split(seen[k],a,FS); print \"deleted\",a[2],k}}"
    )
    candidates = (
        f"awk -F '\\t' '($1==\"created\"||$1==\"modified\") && $2>0 {{print $3}}' {q(report)}.all | "
        f"while IFS= read -r f; do [ -f \"$f\" ] && [ \"$f\" != {q(sample)} ] || continue; "
        "m=$(head -c 4 \"$f\" 2>/dev/null | od -An -tx1 | tr -d ' \\n'); "
        f"case $m in {'|'.join(m + '*' for m in MAGIC)}) "
        "printf 'dropped\\t%s\\t%s\\t%s\\n' \"$(sha256sum < \"$f\" | cut -c1-64)\" \"$(stat -c %s \"$f\")\" \"$f\";; "
        f"esac; done | head -n {MAX_DROPPED * 5}"
    )
    return (
        f"awk '{awk}' {q(before)} {q(after)} > {q(report)}.all; "
        f"head -n {MAX_CHANGES} {q(report)}.all > {q(report)}; {candidates} >> {q(report)}; "
        f"echo \"total\t$(wc -l < {q(report)}.all)\t\" >> {q(report)}"
    )


def _ps(value):
    return "'" + str(value).replace("'", "''") + "'"


def windows_manifest(out):
    roots = ", ".join(_ps(r) for r in WINDOWS_ROOTS)
    # one .NET call per folder: Get-ChildItem -Recurse through a pipeline takes three times as long. Links aren't
    # followed, and a folder that can't be read is left out.
    return (
        f"$w = New-Object IO.StreamWriter({_ps(out)}, $false, (New-Object Text.UTF8Encoding($true))); "
        f"$todo = New-Object Collections.Generic.Stack[string]; foreach ($r in @({roots})) {{ $todo.Push($r) }}; "
        "while ($todo.Count) { "
        "try { $items = (New-Object IO.DirectoryInfo($todo.Pop())).GetFileSystemInfos() } catch { continue }; "
        "foreach ($i in $items) { if ($i -is [IO.FileInfo]) { "
        "$w.WriteLine(\"$($i.LastWriteTimeUtc.Ticks)`t$($i.Length)`t$($i.FullName)\") } "
        "elseif (-not ($i.Attributes -band [IO.FileAttributes]::ReparsePoint)) { $todo.Push($i.FullName) } } }; "
        "$w.Close()"
    )


def windows_diff(before, after, report, sample):
    before, after, report, sample = (_ps(v) for v in (before, after, report, sample))
    exts = ", ".join(f"'{e}'" for e in WINDOWS_PROGRAMS)
    return (
        "$seen = @{}; "
        f"foreach ($l in [IO.File]::ReadLines({before})) {{ $p = $l.Split(\"`t\", 3); $seen[$p[2]] = $l }}; "
        "$rows = New-Object Collections.Generic.List[string]; $new = New-Object Collections.Generic.List[string]; "
        f"foreach ($l in [IO.File]::ReadLines({after})) {{ $p = $l.Split(\"`t\", 3); "
        "if (-not $seen.ContainsKey($p[2])) { $rows.Add(\"created`t$($p[1])`t$($p[2])\"); $new.Add($p[2]) } "
        "elseif ($seen[$p[2]] -ne $l) { $rows.Add(\"modified`t$($p[1])`t$($p[2])\"); $new.Add($p[2]) }; "
        "$seen.Remove($p[2]) }; "
        "foreach ($k in $seen.Keys) { $p = $seen[$k].Split(\"`t\", 3); $rows.Add(\"deleted`t$($p[1])`t$k\") }; "
        f"$out = @($rows | Select-Object -First {MAX_CHANGES}); "
        f"$exts = @({exts}); $n = 0; "
        "foreach ($f in $new) { "
        f"if ($n -ge {MAX_DROPPED * 5} -or $f -eq {sample}) {{ continue }}; "
        "$i = Get-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue; "
        "if (-not $i -or $i.Length -eq 0) { continue }; "
        "$head = [byte[]]::new(2); try { $s = [IO.File]::OpenRead($f); [void]$s.Read($head, 0, 2); $s.Close() } "
        "catch { continue }; "
        "if (($head[0] -eq 0x4d -and $head[1] -eq 0x5a) -or $exts -contains $i.Extension.ToLower()) { "
        "$h = (Get-FileHash -Algorithm SHA256 -LiteralPath $f -ErrorAction SilentlyContinue).Hash; "
        "if ($h) { $out += \"dropped`t$($h.ToLower())`t$($i.Length)`t$f\"; $n++ } } }; "
        "$out += \"total`t$($rows.Count)`t\"; "
        f"Set-Content -Encoding UTF8 -LiteralPath {report} -Value $out"
    )


def parse_report(text):
    """(changes [{change, size, path}], dropped [{sha256, size, path}], total changes before the cap)."""
    changes, dropped, total = [], [], 0
    for line in text.lstrip("\ufeff").splitlines():
        parts = line.split("\t")
        # the hash becomes a host file name: only 64 hex digits, never a path the guest chose
        if parts[0] == "dropped" and len(parts) == 4 and SHA256_RE.fullmatch(parts[1]):
            try:
                dropped.append({"sha256": parts[1].lower(), "size": int(parts[2]), "path": parts[3]})
            except ValueError:
                continue
        elif parts[0] in ("created", "modified", "deleted") and len(parts) == 3 and parts[2]:
            try:
                size = int(float(parts[1] or 0))
            except ValueError:
                size = 0
            changes.append({"change": parts[0], "size": size, "path": parts[2]})
        elif parts[0] == "total" and len(parts) >= 2 and parts[1].strip().isdigit():
            total = int(parts[1])
    seen, unique = set(), []
    for d in dropped:  # one copy per content: a payload written to three places is one file to scan
        if d["sha256"] not in seen:
            seen.add(d["sha256"])
            unique.append(d)
    return changes, unique[:MAX_DROPPED], max(total, len(changes))
