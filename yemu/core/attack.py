"""
MITRE ATT&CK for YEMU's behaviour findings: the technique IDs each heuristic stands for, their names and tactics,
and the matrix a report shows. Techniques a finding *observed* in the run are kept apart from the ones capa says
the code *could* use (yemu/core/capa_scan.py).

Every finding carries "attack": [ids]; an empty list means no technique fits (an explicit "none").
"""

# id -> (name, tactic); the tactic is the one the finding stands for when a technique has several
TECHNIQUES = {
    "T1003.001": ("OS Credential Dumping: LSASS Memory", "Credential Access"),
    "T1003.002": ("OS Credential Dumping: Security Account Manager", "Credential Access"),
    "T1003.008": ("OS Credential Dumping: /etc/passwd and /etc/shadow", "Credential Access"),
    "T1005": ("Data from Local System", "Collection"),
    "T1008": ("Fallback Channels", "Command and Control"),
    "T1014": ("Rootkit", "Defense Evasion"),
    "T1016": ("System Network Configuration Discovery", "Discovery"),
    "T1033": ("System Owner/User Discovery", "Discovery"),
    "T1036.004": ("Masquerading: Masquerade Task or Service", "Defense Evasion"),
    "T1036.005": ("Masquerading: Match Legitimate Name or Location", "Defense Evasion"),
    "T1037.001": ("Boot or Logon Initialization Scripts: Logon Script (Windows)", "Persistence"),
    "T1037.004": ("Boot or Logon Initialization Scripts: RC Scripts", "Persistence"),
    "T1041": ("Exfiltration Over C2 Channel", "Exfiltration"),
    "T1047": ("Windows Management Instrumentation", "Execution"),
    "T1048": ("Exfiltration Over Alternative Protocol", "Exfiltration"),
    "T1053.002": ("Scheduled Task/Job: At", "Persistence"),
    "T1053.003": ("Scheduled Task/Job: Cron", "Persistence"),
    "T1053.005": ("Scheduled Task/Job: Scheduled Task", "Persistence"),
    "T1055": ("Process Injection", "Defense Evasion"),
    "T1055.012": ("Process Injection: Process Hollowing", "Defense Evasion"),
    "T1059": ("Command and Scripting Interpreter", "Execution"),
    "T1059.001": ("Command and Scripting Interpreter: PowerShell", "Execution"),
    "T1059.003": ("Command and Scripting Interpreter: Windows Command Shell", "Execution"),
    "T1059.004": ("Command and Scripting Interpreter: Unix Shell", "Execution"),
    "T1059.005": ("Command and Scripting Interpreter: Visual Basic", "Execution"),
    "T1059.006": ("Command and Scripting Interpreter: Python", "Execution"),
    "T1059.010": ("Command and Scripting Interpreter: AutoHotKey & AutoIT", "Execution"),
    "T1070.001": ("Indicator Removal: Clear Windows Event Logs", "Defense Evasion"),
    "T1070.003": ("Indicator Removal: Clear Command History", "Defense Evasion"),
    "T1070.004": ("Indicator Removal: File Deletion", "Defense Evasion"),
    "T1071": ("Application Layer Protocol", "Command and Control"),
    "T1074.001": ("Data Staged: Local Data Staging", "Collection"),
    "T1087": ("Account Discovery", "Discovery"),
    "T1095": ("Non-Application Layer Protocol", "Command and Control"),
    "T1098": ("Account Manipulation", "Persistence"),
    "T1098.004": ("Account Manipulation: SSH Authorized Keys", "Persistence"),
    "T1102": ("Web Service", "Command and Control"),
    "T1102.001": ("Web Service: Dead Drop Resolver", "Command and Control"),
    "T1105": ("Ingress Tool Transfer", "Command and Control"),
    "T1112": ("Modify Registry", "Defense Evasion"),
    "T1136.001": ("Create Account: Local Account", "Persistence"),
    "T1140": ("Deobfuscate/Decode Files or Information", "Defense Evasion"),
    "T1197": ("BITS Jobs", "Defense Evasion"),
    "T1204.002": ("User Execution: Malicious File", "Execution"),
    "T1218.004": ("System Binary Proxy Execution: InstallUtil", "Defense Evasion"),
    "T1218.005": ("System Binary Proxy Execution: Mshta", "Defense Evasion"),
    "T1218.007": ("System Binary Proxy Execution: Msiexec", "Defense Evasion"),
    "T1218.009": ("System Binary Proxy Execution: Regsvcs/Regasm", "Defense Evasion"),
    "T1218.010": ("System Binary Proxy Execution: Regsvr32", "Defense Evasion"),
    "T1218.011": ("System Binary Proxy Execution: Rundll32", "Defense Evasion"),
    "T1222.001": ("File and Directory Permissions Modification: Windows", "Defense Evasion"),
    "T1222.002": ("File and Directory Permissions Modification: Linux and Mac", "Defense Evasion"),
    "T1485": ("Data Destruction", "Impact"),
    "T1486": ("Data Encrypted for Impact", "Impact"),
    "T1489": ("Service Stop", "Impact"),
    "T1490": ("Inhibit System Recovery", "Impact"),
    "T1497.001": ("Virtualization/Sandbox Evasion: System Checks", "Defense Evasion"),
    "T1543.002": ("Create or Modify System Process: Systemd Service", "Persistence"),
    "T1543.003": ("Create or Modify System Process: Windows Service", "Persistence"),
    "T1546.004": ("Event Triggered Execution: Unix Shell Configuration Modification", "Persistence"),
    "T1546.010": ("Event Triggered Execution: AppInit DLLs", "Persistence"),
    "T1546.012": ("Event Triggered Execution: Image File Execution Options Injection", "Persistence"),
    "T1546.015": ("Event Triggered Execution: Component Object Model Hijacking", "Persistence"),
    "T1547.001": ("Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder", "Persistence"),
    "T1547.004": ("Boot or Logon Autostart Execution: Winlogon Helper DLL", "Persistence"),
    "T1547.013": ("Boot or Logon Autostart Execution: XDG Autostart Entries", "Persistence"),
    "T1548.003": ("Abuse Elevation Control Mechanism: Sudo and Sudo Caching", "Privilege Escalation"),
    "T1552.001": ("Unsecured Credentials: Credentials In Files", "Credential Access"),
    "T1552.003": ("Unsecured Credentials: Bash History", "Credential Access"),
    "T1552.004": ("Unsecured Credentials: Private Keys", "Credential Access"),
    "T1555.003": ("Credentials from Password Stores: Credentials from Web Browsers", "Credential Access"),
    "T1555.004": ("Credentials from Password Stores: Windows Credential Manager", "Credential Access"),
    "T1562.001": ("Impair Defenses: Disable or Modify Tools", "Defense Evasion"),
    "T1562.002": ("Impair Defenses: Disable Windows Event Logging", "Defense Evasion"),
    "T1562.004": ("Impair Defenses: Disable or Modify System Firewall", "Defense Evasion"),
    "T1564.001": ("Hide Artifacts: Hidden Files and Directories", "Defense Evasion"),
    "T1574.006": ("Hijack Execution Flow: Dynamic Linker Hijacking", "Persistence"),
}
TACTICS = (
    "Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence", "Privilege Escalation",
    "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement", "Collection", "Command and Control",
    "Exfiltration", "Impact",
)  # fmt: skip

CHAINS = {
    "download_exec": ["T1105", "T1204.002"],
    "download_persist": ["T1105"],
    "hidden_exec": ["T1564.001"],
    "hidden_persist": ["T1564.001"],
    "remote_script": ["T1218.010", "T1218.005"],
    "logging": ["T1562.002", "T1070.001"],
    "exfiltration": ["T1041"],
    "self_delete": ["T1070.004"],
    "encrypt_replace": ["T1486"],
    "history_wipe": ["T1070.003"],
    "ssh_key": ["T1098.004"],
    "upload_hidden": ["T1074.001", "T1048"],
    "shell_network": ["T1059.004"],
    "masquerade": ["T1036.004"],
    "pipe_to_shell": ["T1059.004"],
    "mass_delete": ["T1485"],
    "lsass": ["T1003.001"],
    "injection": ["T1055"],
    "tamper": ["T1055.012"],
    "survives_reboot": ["T1547.001"],
    "autoit": ["T1059.010"],
    "dead_drop": ["T1102.001"],
    "self_copies": ["T1055.012"],
    "self_copy": ["T1036.005"],
    "shared_payload": ["T1105", "T1102"],
    "persist_tries": ["T1543.002", "T1053.003"],
    "server_list": ["T1008"],
    "irc": ["T1071"],
    "ip_lookup": ["T1016"],
    "evasion": ["T1497.001"],
}
# a tool the sample ran (Linux names and Windows LOLBINs); one without a fitting technique maps to []
TOOLS = {
    "curl": ["T1105"], "wget": ["T1105"], "curl.exe": ["T1105"],
    "nc": ["T1095"], "ncat": ["T1095"], "netcat": ["T1095"], "socat": ["T1095"],
    "python": ["T1059.006"], "python3": ["T1059.006"], "perl": ["T1059"],
    "base64": ["T1140"], "crontab": ["T1053.003"], "systemctl": ["T1543.002"],
    "useradd": ["T1136.001"], "passwd": ["T1098"], "iptables": ["T1562.004"],
    "nohup": [], "setsid": [], "dd": [], "shred": ["T1070.004"],
    "shell": ["T1059.004"],
    "powershell.exe": ["T1059.001"], "pwsh.exe": ["T1059.001"], "cmd.exe": ["T1059.003"],
    "wscript.exe": ["T1059.005"], "cscript.exe": ["T1059.005"], "mshta.exe": ["T1218.005"],
    "rundll32.exe": ["T1218.011"], "regsvr32.exe": ["T1218.010"], "certutil.exe": ["T1140", "T1105"],
    "bitsadmin.exe": ["T1197"], "vssadmin.exe": ["T1490"], "wmic.exe": ["T1047"], "bcdedit.exe": ["T1490"],
    "schtasks.exe": ["T1053.005"], "reg.exe": ["T1112"], "net.exe": ["T1087"], "net1.exe": ["T1087"],
    "whoami.exe": ["T1033"], "msiexec.exe": ["T1218.007"], "installutil.exe": ["T1218.004"],
    "regasm.exe": ["T1218.009"], "wevtutil.exe": ["T1070.001"], "sc.exe": ["T1543.003"],
    "taskkill.exe": ["T1489"], "netsh.exe": ["T1562.004"], "attrib.exe": ["T1564.001"],
    "icacls.exe": ["T1222.001"], "takeown.exe": ["T1222.001"],
}  # fmt: skip
AUTOSTART_TOOLS = {
    "crontab": ["T1053.003"], "systemctl": ["T1543.002"], "schtasks.exe": ["T1053.005"], "schtasks": ["T1053.005"],
    "sc.exe": ["T1543.003"], "sc": ["T1543.003"], "at": ["T1053.002"],
}  # fmt: skip
# (substring of the path, ids); the first that matches wins. Linux paths as written, Windows ones lower-case
PERSISTENCE = (
    ("/etc/cron", ["T1053.003"]), ("/var/spool/cron", ["T1053.003"]),
    ("/systemd/", ["T1543.002"]), ("/etc/init.d", ["T1037.004"]), ("/etc/rc.local", ["T1037.004"]),
    ("/etc/profile", ["T1546.004"]), ("/.bashrc", ["T1546.004"]), ("/.bash_profile", ["T1546.004"]),
    ("/.profile", ["T1546.004"]), ("/etc/ld.so.preload", ["T1574.006"]),
    ("/.ssh/authorized_keys", ["T1098.004"]), ("autostart", ["T1547.013"]),
    (r"\currentversion\winlogon", ["T1547.004"]), (r"\currentcontrolset\services", ["T1543.003"]),
    (r"\image file execution options", ["T1546.012"]), (r"\appinit_dlls", ["T1546.010"]),
    (r"\userinitmprlogonscript", ["T1037.001"]), (r"\software\classes\clsid", ["T1546.015"]),
    (r"\run", ["T1547.001"]), (r"\shell folders", ["T1547.001"]), (r"\start menu\programs\startup", ["T1547.001"]),
    (r"\tasks", ["T1053.005"]),
)  # fmt: skip
SENSITIVE = (
    ("/etc/shadow", ["T1003.008"]), ("/etc/gshadow", ["T1003.008"]), ("/etc/sudoers", ["T1548.003"]),
    ("/.ssh", ["T1552.004"]), ("/.gnupg", ["T1552.004"]), ("/etc/ssh/ssh_host_", ["T1552.004"]),
    ("/.aws/credentials", ["T1552.001"]), ("/.bash_history", ["T1552.003"]),
    (r"\user data", ["T1555.003"]), (r"\firefox\profiles", ["T1555.003"]),
    (r"\microsoft\credentials", ["T1555.004"]), (r"\microsoft\protect", ["T1555.004"]),
    (r"\config\sam", ["T1003.002"]), (r"\config\security", ["T1003.002"]),
    (r"\.ssh", ["T1552.004"]), (r"\wallet", ["T1005"]),
)  # fmt: skip
NETWORK = ["T1071"]
DELETE = ["T1070.004"]
DEFENSE_REGISTRY = ["T1562.001"]


def for_path(path, table):
    """The ids of the first entry in table whose substring is in path (case-insensitive), or []."""
    low = (path or "").lower()
    return next((list(ids) for needle, ids in table if needle.lower() in low), [])


def url(technique_id):
    return "https://attack.mitre.org/techniques/" + technique_id.replace(".", "/") + "/"


def matrix(findings, capa_techniques=()):
    """The report's ATT&CK view: [{"id", "name", "tactic", "observed": [finding texts], "possible": [capa
    capabilities]}], ordered by tactic then id. Findings stored before YEMU mapped them have no "attack" and add
    nothing."""
    rows: dict[str, dict] = {}

    def row(tid, name="", tactic=""):
        if tid not in rows:
            known = TECHNIQUES.get(tid, (name, tactic))
            rows[tid] = {"id": tid, "name": known[0] or name or tid, "tactic": known[1] or tactic,
                         "observed": [], "possible": []}  # fmt: skip
        return rows[tid]

    for finding in findings or []:
        for tid in finding.get("attack") or []:
            if finding.get("text") and finding["text"] not in row(tid)["observed"]:
                row(tid)["observed"].append(finding["text"])
    for t in capa_techniques or []:
        r = row(t["id"], t.get("name", ""), t.get("category", ""))
        r["possible"] += [c for c in t.get("capabilities", []) if c not in r["possible"]]
    order = {t: i for i, t in enumerate(TACTICS)}
    return sorted(rows.values(), key=lambda r: (order.get(r["tactic"], len(order)), r["id"]))
