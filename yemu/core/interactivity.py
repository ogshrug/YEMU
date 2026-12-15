"""
Automated interactivity: in an automatic run, the guest gets a stand-in for the person a sample is aimed at. An
email's attachments are opened, the links in it and in its documents are followed, what they download is opened
(with the mark of the web), and installer and security dialogs are clicked through (Windows). The stages come from
yemu/core/lures.py, in the parser worker; the guest side is yemu/guest/interact.ps1 on Windows and a shell script,
run under the tracer, on Linux. [analysis].interactivity = false turns it off.

On Windows the stages live in a folder whose path starts with the sample's, so every process opened from them names
the sample and joins its tree (Procmon's, Sysmon's and the live view's rule); the helper scripts don't, so they stay
out of it. On Linux the opener itself runs under the tracer in place of the sample.
"""

import asyncio
import json
import os
import posixpath
import re
import secrets
import shlex
import shutil
import tempfile
from pathlib import Path

GUEST_SCRIPT = Path(__file__).resolve().parent.parent / "guest" / "interact.ps1"
PAUSE = 8  # seconds between two stages, as a person would take
MAX_STEPS = 500
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 "
    "Safari/537.36 Edg/138.0.0.0"
)
# Windows: an administrator's elevation goes through without a prompt (the secure desktop can't be clicked), and
# Office runs macros, including in files from the internet; the run's snapshot is reverted afterwards
WINDOWS_SETUP = r"""
$k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
Set-ItemProperty $k -Name ConsentPromptBehaviorAdmin -Value 0 -Type DWord
Set-ItemProperty $k -Name PromptOnSecureDesktop -Value 0 -Type DWord
# SmartScreen can't reach its service on the isolated network, and holds each downloaded program until it gives up
# (more than a minute); the files keep their mark of the web
$p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'
if (-not (Test-Path $p)) { New-Item $p -Force | Out-Null }  # -Force on a key that exists would empty it
Set-ItemProperty $p -Name EnableSmartScreen -Value 0 -Type DWord
Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' -Name SmartScreenEnabled -Value 'Off'
$sid = (New-Object Security.Principal.NTAccount('analyst')).Translate([Security.Principal.SecurityIdentifier]).Value
if (-not (Test-Path "Registry::HKEY_USERS\$sid")) { 'no-profile'; return }
foreach ($app in 'Word', 'Excel', 'PowerPoint') {
    $s = "Registry::HKEY_USERS\$sid\Software\Microsoft\Office\16.0\$app\Security"
    if (-not (Test-Path "$s\ProtectedView")) { New-Item "$s\ProtectedView" -Force | Out-Null }
    Set-ItemProperty $s -Name VBAWarnings -Value 1 -Type DWord
    Set-ItemProperty $s -Name blockcontentexecutionfrominternet -Value 0 -Type DWord
    foreach ($v in 'DisableInternetFilesInPV', 'DisableAttachementsInPV', 'DisableUnsafeLocationsInPV') {
        Set-ItemProperty "$s\ProtectedView" -Name $v -Value 1 -Type DWord
    }
}
'ok'
"""
TASK = (
    # conhost --headless: no console window (Windows 11 would show the script in Windows Terminal)
    "$a = New-ScheduledTaskAction -Execute 'conhost.exe' -Argument {args}; "
    "$p = New-ScheduledTaskPrincipal -UserId 'analyst' -LogonType Interactive -RunLevel {level}; "
    "$s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries "
    "-ExecutionTimeLimit ([TimeSpan]::Zero); "
    "Register-ScheduledTask -TaskName {name} -Action $a -Principal $p -Settings $s -Force | Out-Null; "
    "Start-ScheduledTask -TaskName {name}"
)
LINUX_OPENER = r"""
d={stages}; log={log}
step() {{ printf '%s\t%s\n' "$1" "$2" >>"$log"; }}
open_stage() {{
    f=$1
    case "$(head -c 4 "$f" | od -An -tx1 | tr -d ' \n')" in
        7f454c46*|2321*) chmod +x "$f"; ("$f" </dev/null >/dev/null 2>&1 &); step run "$f" ;;
        *) if command -v xdg-open >/dev/null && [ -n "$DISPLAY" ]; then (xdg-open "$f" </dev/null >/dev/null 2>&1 &); \
           step open "$f"; else step skipped "$f (nothing opens it here)"; fi ;;
    esac
}}
follow() {{
    url=$1; tmp="$d/.download-$$"; h="$d/.headers-$$"
    if command -v curl >/dev/null; then curl -sSL -m 20 --max-redirs 5 -A {ua} -D "$h" -o "$tmp" -- "$url" 2>/dev/null
    elif command -v wget >/dev/null; then wget -q -T 20 --max-redirect 5 -U {ua} -S -O "$tmp" -- "$url" 2>"$h"
    else step link-failed "$url (no curl or wget)"; return; fi
    if [ ! -s "$tmp" ]; then rm -f "$tmp" "$h"; step link-failed "$url"; return; fi
    if grep -qi '^ *content-type: *text/html' "$h" && ! grep -qi '^ *content-disposition: *attachment' "$h"; then
        rm -f "$tmp" "$h"
        if command -v xdg-open >/dev/null && [ -n "$DISPLAY" ]; then (xdg-open "$url" </dev/null >/dev/null 2>&1 &); fi
        step page "$url"; return
    fi
    name=$(printf '%s' "${{url%%[?#]*}}" | sed 's|.*/||' | tr -c 'A-Za-z0-9._-' '_' | cut -c1-100)
    [ -n "$name" ] && [ "$name" != . ] && [ "$name" != .. ] || name=download
    dest="$d/$name"; n=1; while [ -e "$dest" ]; do n=$((n + 1)); dest="$d/$n-$name"; done
    mv "$tmp" "$dest"; rm -f "$h"
    step download "$url -> $dest ($(wc -c <"$dest") bytes)"
    open_stage "$dest"
}}
"""


class Interaction:
    """What the run did for the user: the plan from lures.py, the guest paths, and the steps it logged."""

    def __init__(self, plan):
        self.plan = plan
        self.files: list[str] = []  # guest paths of the staged attachments
        self.stages = self.tools = self.config = ""
        self.tasks: list[str] = []
        self.steps: list[dict] = []

    def report(self):
        p = self.plan
        return {
            "root": p["root"], "subject": p["subject"], "sender": p["sender"],
            "files": [{k: f[k] for k in ("name", "original", "from", "size", "sha256", "kind")} for f in p["files"]],
            "links": p["links"], "steps": self.steps, "qr": p.get("qr", False),
        }  # fmt: skip


def enabled(orch, run):
    return orch.config["analysis"].get("interactivity", True) and not run.run_gui


async def plan(orch, run):
    """Before the sample starts: what's in it for a user to open (in the parser worker)."""
    run.interaction = None
    if not enabled(orch, run):
        return None
    folder = tempfile.mkdtemp(prefix="yemu-lures-")
    blob = os.path.join(folder, "stages.bin")
    try:
        name = re.split(r"[\\/]", run.guest_sample)[-1]
        result = await orch._parse("lures", {"path": run.sample_path, "name": name, "output": blob})
        result = _checked(result)
    except Exception as e:  # noqa: BLE001  (the run goes on without it)
        orch._notify_ui(f"Could not look for attachments and links in the sample: {e}", "WARN")
        shutil.rmtree(folder, ignore_errors=True)
        return None
    run.interaction = Interaction(result)
    run.interaction_blob = blob
    run.interaction_folder = folder
    files, links = len(result["files"]), len(result["links"])
    if result["root"] == "email":
        orch._notify_ui(
            f"The sample is an email ({result['subject'][:80] or 'no subject'}) with {files} attachment(s) and "
            f"{links} link(s); they're opened as the recipient would."
        )
    elif links:
        orch._notify_ui(f"The sample links to {links} address(es); they're followed during the run.")
    return run.interaction


def _checked(result):
    """The worker's answer, shaped as expected (it parsed hostile data)."""
    if not isinstance(result, dict):
        raise ValueError("unexpected answer from the parser")
    files, links = result.get("files") or [], result.get("links") or []
    kept_files: list[dict] = []
    kept_links: list[dict] = []
    out = {
        "root": str(result.get("root", "file"))[:20], "subject": str(result.get("subject", ""))[:300],
        "sender": str(result.get("sender", ""))[:300], "qr": bool(result.get("qr")), "files": kept_files,
        "links": kept_links,
    }  # fmt: skip
    for f in files[:50]:
        name = str(f["name"])
        if not name or re.search(r"""[\x00-\x1f<>:"/\\|?*%^&!`';$]""", name) or name.strip(" .") != name:
            continue  # lures.safe_name makes every name pass this
        kept_files.append({
            "name": name[:120], "original": str(f.get("original", ""))[:200], "from": str(f.get("from", ""))[:200],
            "offset": int(f["offset"]), "size": int(f["size"]), "sha256": str(f.get("sha256", ""))[:64],
            "kind": str(f.get("kind", ""))[:20],
        })  # fmt: skip
    for link in links[:50]:
        url = str(link.get("url", ""))
        if re.fullmatch(r"""https?://[^\s"'<>()\[\]{}\\^`|]{3,2000}""", url, re.IGNORECASE):
            kept_links.append({"url": url, "wrapped": str(link.get("wrapped", ""))[:2000],
                                 "from": str(link.get("from", ""))[:200]})  # fmt: skip
    return out


def _write_file(run, entry):
    """One attachment, from the worker's output, as a file of its own on the host."""
    path = os.path.join(run.interaction_folder, secrets.token_hex(8))
    with open(run.interaction_blob, "rb") as src, open(path, "wb") as dst:
        src.seek(entry["offset"])
        dst.write(src.read(entry["size"]))
    return path


def launches_sample(run):
    """False for an email: there's no mail client in the guest, so its attachments and links are opened instead."""
    return not (run.interaction and run.interaction.plan["root"] == "email")


# ---------------------------------------------------------------- Windows
async def start_windows(orch, run):
    """After Procmon and Sysmon are running: stage the attachments and start the opener and the clicker."""
    from yemu.core.windows_guest import q

    if not enabled(orch, run):
        return
    it = run.interaction or Interaction({"root": "file", "subject": "", "sender": "", "files": [], "links": []})
    run.interaction = it
    vm, w = orch.vm_manager, run.windows
    it.stages, it.tools = run.guest_sample + ".d", run.workdir + "-ui"
    it.config = it.tools + r"\interact.json"
    users = "'*S-1-5-32-545:(OI)(CI)M'"
    try:
        await w.ps(
            f"New-Item -ItemType Directory -Force {q(it.stages)}, {q(it.tools)} | Out-Null; "
            # the folder by its name alone: a command line with the sample's path counts as the sample's (procmon.py)
            f"Push-Location -LiteralPath {q(it.stages.rsplit(chr(92), 1)[0])}; "
            f"icacls {q(it.stages.rsplit(chr(92), 1)[1])} /grant {users} | Out-Null; Pop-Location; "
            f"icacls {q(it.tools)} /grant {users} | Out-Null"
        )
        for entry in it.plan["files"]:
            guest = rf"{it.stages}\{entry['name']}"
            if await vm.inject_file_via_agent(run.guest_os, _write_file(run, entry), guest):
                it.files.append(guest)
        config = {
            "files": it.files, "links": [link["url"] for link in it.plan["links"]], "stages": it.stages,
            "log": it.tools + r"\steps", "stop": it.tools + r"\stop", "pause": PAUSE, "user_agent": USER_AGENT,
        }  # fmt: skip
        local = os.path.join(_folder(run), "interact.json")
        with open(local, "w", encoding="utf-8") as f:
            json.dump(config, f)
        if not (
            await vm.inject_file_via_agent(run.guest_os, local, it.config)
            and await vm.inject_file_via_agent(run.guest_os, str(GUEST_SCRIPT), it.tools + r"\interact.ps1")
        ):
            orch._notify_ui(
                "Could not copy the interactivity script into the VM; nothing is clicked or opened.", "WARN"
            )
            return
        if (await w.ps(WINDOWS_SETUP)).strip() != "ok":
            orch._notify_ui("The analyst's profile isn't loaded; Office's macro settings weren't changed.", "WARN")
        script = it.tools + r"\interact.ps1"
        for mode, level in (("click", "Highest"), ("open", "Limited")):
            name = f"yemu-{mode}-{secrets.token_hex(4)}"
            args = (
                f'--headless powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{script}" '
                f'-Config "{it.config}" -Mode {mode}'
            )
            await w.ps(TASK.format(args=q(args), level=level, name=q(name)))
            it.tasks.append(name)
    finally:
        _cleanup(run)
    if not launches_sample(run):
        orch._launched(run)


async def stages_done(orch, run):
    """Whether the opener has been through every stage (an automatic run waits for that, up to its time)."""
    from yemu.core.windows_guest import q

    it = run.interaction
    if not it or not it.tasks:
        return True
    log = q(it.tools + r"\steps.open")
    out = await run.windows.ps(f"[bool](Select-String -SimpleMatch 'stages-done' -LiteralPath {log} -Quiet)")
    return out.strip() == "True"


async def stop_windows(orch, run):
    """Stops the opener and the clicker and reads their logs."""
    from yemu.core.windows_guest import q

    it = run.interaction
    if not it or not it.tasks:
        return
    try:
        stop_file = q(it.tools + "\\stop")
        script = f"New-Item -ItemType File -Force {stop_file} | Out-Null; Start-Sleep 2; "
        for t in it.tasks:
            script += (
                f"Stop-ScheduledTask -TaskName {q(t)}; Unregister-ScheduledTask -TaskName {q(t)} -Confirm:$false; "
            )
        await run.windows.ps(script)
        lines = []
        for mode in ("open", "click"):
            log = q(it.tools + "\\steps." + mode)
            out = await run.windows.ps(
                f"$f = {log}; if (Test-Path -LiteralPath $f) "
                "{ Get-Content -LiteralPath $f -TotalCount 2000 -Encoding UTF8 }"
            )
            lines += out.splitlines()
        it.steps = parse_steps(lines)
    except Exception as e:  # noqa: BLE001
        orch._notify_ui(f"Could not read what the interactivity script did: {e}", "WARN")
    _announce(orch, run)


# ---------------------------------------------------------------- Linux
async def linux_command(orch, run, workdir):
    """The command that runs in place of the sample when there are stages to open (under the tracer, as the
    analyst); None to run the sample as usual."""
    it = run.interaction
    if not it or not (it.plan["files"] or it.plan["links"]):
        return None
    vm = orch.vm_manager
    it.stages, it.tools = posixpath.join(workdir, "stages"), posixpath.join(workdir, "ui")
    try:
        await orch._cmd(run, f"mkdir -p {shlex.quote(it.stages)} {shlex.quote(it.tools)} && "
                             f"chmod 777 {shlex.quote(it.stages)} {shlex.quote(it.tools)}")  # fmt: skip
        for entry in it.plan["files"]:
            guest = posixpath.join(it.stages, entry["name"])
            if await vm.inject_file_via_agent(run.guest_os, _write_file(run, entry), guest):
                it.files.append(guest)
        script = LINUX_OPENER.format(
            stages=shlex.quote(it.stages), log=shlex.quote(posixpath.join(it.tools, "steps")),
            ua=shlex.quote(USER_AGENT),
        )  # fmt: skip
        if launches_sample(run):
            script += f"open_stage {shlex.quote(run.guest_sample)}\nsleep {PAUSE}\n"
        for path in it.files:
            script += f"open_stage {shlex.quote(path)}\nsleep {PAUSE}\n"
        for link in it.plan["links"]:
            script += f"follow {shlex.quote(link['url'])}\nsleep {PAUSE}\n"
        script += "step stages-done ''\n"
        local = os.path.join(_folder(run), "open.sh")
        with open(local, "w", encoding="utf-8", newline="\n") as f:
            f.write(script)
        opener = posixpath.join(it.tools, "open.sh")
        if not await vm.inject_file_via_agent(run.guest_os, local, opener):
            return None
    finally:
        _cleanup(run)
    it.tasks.append("open.sh")
    return f"sh {shlex.quote(opener)}"


async def collect_linux(orch, run):
    it = run.interaction
    if not it or not it.tasks:
        return
    out = await orch._cmd(run, f"head -n 2000 {shlex.quote(posixpath.join(it.tools, 'steps'))} 2>/dev/null")
    it.steps = parse_steps(out.splitlines())
    _announce(orch, run)


# ---------------------------------------------------------------- both
def parse_steps(lines):
    """The guest's log (hostile: the sample can write to it): JSON lines from Windows, kind<TAB>text from Linux."""
    steps = []
    for line in lines:
        line = line.strip().lstrip("﻿")
        if not line:
            continue
        try:
            if line.startswith("{"):
                item = json.loads(line)
            else:
                kind, _, text = line.partition("\t")
                item = {"kind": kind, "text": text}
        except ValueError:
            continue
        if not isinstance(item, dict):
            continue
        kind = str(item.get("kind", ""))
        if kind not in (
            "open",
            "open-failed",
            "run",
            "page",
            "download",
            "link-failed",
            "click",
            "skipped",
            "stages-done",
        ):
            continue
        t = item.get("t")
        steps.append({"kind": kind, "text": str(item.get("text", ""))[:400],
                      "time": float(t) if isinstance(t, (int, float)) else None})  # fmt: skip
        if len(steps) >= MAX_STEPS:
            break
    steps.sort(key=lambda s: s["time"] or 0)
    return [s for s in steps if s["kind"] != "stages-done"]


def _announce(orch, run):
    steps = run.interaction.steps
    clicks = sum(s["kind"] == "click" for s in steps)
    opened = sum(s["kind"] in ("open", "run") for s in steps)
    downloads = sum(s["kind"] == "download" for s in steps)
    if steps:
        orch._notify_ui(f"Interactivity: opened {opened} file(s), downloaded {downloads}, clicked {clicks} button(s).")


def _folder(run):
    if not run.interaction_folder:
        run.interaction_folder = tempfile.mkdtemp(prefix="yemu-lures-")
    return run.interaction_folder


def _cleanup(run):
    if run.interaction_folder:
        shutil.rmtree(run.interaction_folder, ignore_errors=True)
        run.interaction_folder = None


async def stop(orch, run):
    if run.windows:
        await stop_windows(orch, run)
    else:
        await collect_linux(orch, run)


async def wait_stages(orch, run, until):
    """Windows: wait for the opener to finish, up to the loop time until."""
    loop = asyncio.get_running_loop()
    while loop.time() < until and not await stages_done(orch, run):
        await asyncio.sleep(3)
