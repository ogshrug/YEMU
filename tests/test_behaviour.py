import json

import pytest

from yemu.core import heuristics
from yemu.core.behaviour_monitor import BehaviourMonitor, _unescape, dns_query_name
from yemu.core.report_model import build_report
from yemu.core.stages.common import sample_kind
from yemu.core.threat_scorer import ThreatScorer, rule_scores

# glibc's resolver as strace prints it: the 12-byte label length comes out as \f
DNS_SEND = (
    '10:00:01.000000 sendmmsg(5, [{msg_hdr={msg_name=NULL, msg_namelen=0, msg_iov=[{iov_base="\\22\\4\\1\\0\\0\\1\\0\\0'
    '\\0\\0\\0\\0\\6update\\4code\\fvisualstudio\\3com\\0\\0\\1\\0\\1", iov_len=45}], msg_iovlen=1, msg_controllen=0, '
    "msg_flags=0}, msg_len=45}], 1, MSG_NOSIGNAL) = 1"
)


def parse(lines, pid="100"):
    return BehaviourMonitor().parse_strace(lines, pid=pid)


def test_dns_lookups_are_decoded_from_the_resolver_payload():
    (ev,) = parse([DNS_SEND])
    assert ev["type"] == "network" and ev["action"] == "dns" and ev["query"] == "update.code.visualstudio.com"
    assert dns_query_name(_unescape("\\1\\0\\1\\0\\0\\1")) is None  # too short to be a query
    assert dns_query_name(b"\x00" * 12 + b"\x03abc\x00") is None  # qdcount 0


def test_file_changes_carry_paths_and_writes_are_reported_once_per_file():
    events = parse(
        [
            '10:00:00.1 openat(AT_FDCWD, "/usr/lib/libc.so.6", O_RDONLY|O_CLOEXEC) = 3',
            '10:00:00.2 openat(AT_FDCWD, "/etc/apt/sources.list.d/x.list", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 4',
            "10:00:00.3 write(4, \"deb https://x\\n\", 14) = 14",
            '10:00:00.4 write(4, "more", 4) = 4',
            '10:00:00.5 renameat2(AT_FDCWD, "/usr/bin/code.new", AT_FDCWD, "/usr/bin/code", RENAME_NOREPLACE) = 0',
            '10:00:00.6 symlinkat("/usr/share/code/bin/code", AT_FDCWD, "/usr/bin/code") = 0',
            '10:00:00.7 fchmodat(AT_FDCWD, "/usr/share/code/chrome-sandbox", 04755) = 0',
            '10:00:00.8 unlinkat(AT_FDCWD, "/tmp/x", 0) = -1 ENOENT (No such file or directory)',
            '10:00:00.9 mkdir("/opt/thing", 0755) = 0',
        ]
    )
    got = [(e["action"], e["path"], e.get("result")) for e in events]
    assert got == [
        ("open", "/usr/lib/libc.so.6", None),
        ("write", "/etc/apt/sources.list.d/x.list", None),
        ("write", "/etc/apt/sources.list.d/x.list", None),  # the first write() only
        ("rename", "/usr/bin/code", None),
        ("link", "/usr/bin/code", None),
        ("chmod", "/usr/share/code/chrome-sandbox", None),
        ("delete", "/tmp/x", "ENOENT"),
        ("mkdir", "/opt/thing", None),
    ]
    assert events[3]["src"] == "/usr/bin/code.new" and events[5]["mode"] == "04755"


def test_connect_handles_ipv6_and_records_failures():
    (v4, v6) = parse(
        [
            '10:00:00.1 connect(3, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("13.107.6.1")}, 16)'
            " = -1 ENETUNREACH (Network is unreachable)",
            '10:00:00.2 connect(4, {sa_family=AF_INET6, sin6_port=htons(443), sin6_flowinfo=htonl(0), '
            'inet_pton(AF_INET6, "2620:1ec:c11::200", &sin6_addr), sin6_scope_id=0}, 28) = 0',
        ]
    )
    assert (v4["dst_ip"], v4["dst_port"], v4["result"]) == ("13.107.6.1", "443", "ENETUNREACH")
    assert (v6["dst_ip"], v6["dst_port"], v6.get("result")) == ("2620:1ec:c11::200", "443", None)


def test_failed_execve_is_marked_and_keeps_the_parent_identity():
    (ev,) = parse(
        ['10:00:00.1 execve("/tmp/x.deb", ["/tmp/x.deb"], 0x7ffd /* 10 vars */) = -1 ENOEXEC (Exec format error)']
    )
    assert ev["action"] == "execute" and ev["result"] == "ENOEXEC" and ev["process_name"] == "unknown"


def test_disk_diff_is_reported_but_never_scored():
    events = [{"type": "file", "action": "changed", "path": "/etc/cron.d/x", "source": "fsdiff"}]
    assert heuristics.analyse(events)["persistence_detected"] is False
    rows = [{"event_type": "file", "details": '{"action": "changed", "path": "/etc/cron.d/x", "source": "fsdiff"}'}]
    rows.append({"event_type": "network", "details": '{"action": "dns", "query": "evil.example", "process_name": "x"}'})
    report = build_report({}, rows)
    assert report["changed_files"] == [
        {"path": "/etc/cron.d/x", "action": "changed", "process": "", "source": "fsdiff"}
    ]
    assert {"type": "domain", "value": "evil.example", "source": "strace", "process": "x"} in report["iocs"]


def test_an_indicator_seen_by_strace_and_pcap_is_one_row_crediting_the_process():
    rows = [
        {"event_type": "network", "details": '{"type": "domain", "value": "ntp.ubuntu.com", "source": "pcap"}'},
        {"event_type": "network", "details": '{"type": "domain", "value": "x.example", "source": "pcap"}'},
        {"event_type": "network", "details": '{"action": "dns", "query": "x.example", "process_name": "curl"}'},
    ]
    iocs = build_report({}, rows)["iocs"]
    assert iocs == [
        {"type": "domain", "value": "x.example", "source": "strace, pcap", "process": "curl"},
        {"type": "domain", "value": "ntp.ubuntu.com", "source": "pcap", "process": ""},
    ]


@pytest.mark.parametrize(
    "head,kind",
    [
        (b"!<arch>\ndebian-binary   ", "deb"),
        (b"\x7fELF\x02\x01", "elf"),
        (b"#!/bin/sh\n", "script"),
        (b"PK\x03\x04", "unknown"),
    ],
)
def test_sample_kind(tmp_path, head, kind):
    p = tmp_path / "s"
    p.write_bytes(head + b"\0" * 64)
    assert sample_kind(str(p)) == kind


def test_event_cap_keeps_processes_over_file_churn():
    from yemu.core.stages.common import _keep_events

    churn = [{"type": "file", "action": "write", "path": f"/usr/share/x/{i}", "timestamp": i} for i in range(50)]
    failed = [{"type": "file", "action": "delete", "path": "/x", "result": "ENOENT", "timestamp": 1}]
    late = [{"type": "process", "action": "execute", "path": "/bin/ln", "timestamp": 99}]
    kept = _keep_events(failed + churn + late, 10)
    assert len(kept) == 10 and kept[-1] is late[0] and failed[0] not in kept
    assert [e["timestamp"] for e in kept] == sorted(e["timestamp"] for e in kept)


def test_relative_paths_follow_chdir_and_fork():
    m = BehaviourMonitor()
    m.parse_strace(['10:00:00.1 chdir("/var/lib/dpkg/tmp.ci") = 0', "10:00:00.2 vfork() = 7"], pid="5")
    (ev,) = m.parse_strace(['10:00:00.3 unlinkat(AT_FDCWD, "control", 0) = 0'], pid="7")
    assert ev["path"] == "/var/lib/dpkg/tmp.ci/control"
    (ev,) = m.parse_strace(['10:00:00.4 openat(9, "x", O_WRONLY|O_CREAT, 0644) = 3'], pid="7")
    assert ev["path"] == "x"  # relative to an fd YEMU can't resolve


def test_failed_probe_of_a_sensitive_file_is_not_a_finding():
    probe = {"type": "file", "action": "open", "path": "/root/.gnupg/gpg.conf", "result": "ENOENT"}
    denied = {"type": "file", "action": "open", "path": "/etc/shadow", "result": "EACCES"}
    assert heuristics.analyse([probe])["reasons"] == []
    assert heuristics.analyse([denied])["reasons"] == [
        {"kind": "suspicious", "text": "Accessed sensitive file /etc/shadow", "attack": ["T1003.008"]}
    ]


def test_writes_through_an_fd_keep_the_resolved_path():
    events = parse(
        [
            '10:00:00.1 chdir("/var/lib/dpkg/tmp.ci") = 0',
            '10:00:00.2 openat(AT_FDCWD, "control", O_WRONLY|O_CREAT, 0600) = 3',
            '10:00:00.3 write(3, "Package: code", 13) = 13',
        ]
    )
    assert [e["path"] for e in events] == ["/var/lib/dpkg/tmp.ci/control"] * 2


def test_event_cap_keeps_sensitive_reads():
    from yemu.core.stages.common import _keep_events

    reads = [{"type": "file", "action": "open", "path": f"/usr/lib/{i}.so"} for i in range(20)]
    shadow = {"type": "file", "action": "open", "path": "/etc/shadow"}
    assert shadow in _keep_events(reads + [shadow], 5)


def test_deleting_what_the_run_created_is_housekeeping_but_old_files_count():
    events = [
        {
            "type": "file",
            "action": "write",
            "path": "/home/a/.cache/x.LCK",
            "raw": 'openat(.., O_WRONLY|O_CREAT, 0644)',
        },
        {"type": "file", "action": "delete", "path": "/home/a/.cache/x.LCK", "raw": "unlink(..) = 0"},
        {"type": "file", "action": "delete", "path": "/home/a/Documents/report.odt", "raw": "unlink(..) = 0"},
    ]
    assert [r["text"] for r in heuristics.analyse(events)["reasons"]] == ["Deleted /home/a/Documents/report.odt"]


def test_shells_are_expected_in_packages_but_what_they_run_is_not():
    events = [
        {"type": "process", "action": "execute", "path": "/usr/bin/bash", "cmdline": "bash postinst", "ppid": "1"},
        {"type": "process", "action": "execute", "path": "/usr/bin/curl", "cmdline": "curl x", "ppid": "2"},
    ]
    assert [r["text"] for r in heuristics.analyse(events, kind="deb")["reasons"]] == ["Ran curl: curl x"]
    assert len(heuristics.analyse(events)["reasons"]) == 2


def test_proc_self_exe_keeps_the_program_name():
    m = BehaviourMonitor()
    m.parse_strace(
        ['10:00:00.1 execve("/usr/share/code/code", ["code"], 0x1 /* 1 vars */) = 0', "10:00:00.2 clone() = 9"], pid="8"
    )
    (ev,) = m.parse_strace(
        ['10:00:00.3 execve("/proc/self/exe", ["code", "--type=gpu"], 0x1 /* 1 vars */) = 0'], pid="9"
    )
    assert ev["process_name"] == "code" and ev["path"] == "/proc/self/exe"


def test_epoch_and_time_of_day_stamps_both_parse():
    from yemu.core.behaviour_monitor import BehaviourMonitor

    line = 'openat(AT_FDCWD, "/etc/passwd", O_RDONLY) = 3'
    (new,) = BehaviourMonitor().parse_strace([f"1796329845.250000 {line}"], pid="7")
    (old,) = BehaviourMonitor().parse_strace([f"23:59:59.500000 {line}"], pid="7")
    assert new["timestamp"] == 1796329845.25 and old["timestamp"] == 86399.5


def _win(path, cmdline):
    return {"type": "process", "action": "execute", "source": "procmon", "pid": "9", "path": path, "cmdline": cmdline}


def test_an_autoit_script_run_from_outside_program_files_is_a_chain():
    launch = _win(r"C:\yemu-1\a.exe", r"C:\yemu-1\a.exe")
    run = _win(r"c:\temp\test\Autoit3.exe", r'"c:\temp\test\Autoit3.exe" c:\temp\test\script.a3x')
    found = heuristics.analyse([launch, run], kind="windows")
    assert found["behaviour_chains"] == 1 and "script.a3x" in found["reasons"][0]["text"]
    installed = _win(r"C:\Program Files (x86)\AutoIt3\AutoIt3.exe", r"AutoIt3.exe C:\work\job.au3")
    assert heuristics.analyse([launch, installed], kind="windows")["behaviour_chains"] == 0


def test_going_from_telegram_to_steam_is_looking_for_a_server():
    rows = [{"kind": "dns", "query": "Telegram.me."}, {"kind": "tls", "sni": "steamcommunity.com"}]
    found = heuristics.analyse([], kind="windows", names=heuristics.contacted(rows))
    assert found["behaviour_chains"] == 1 and found["reasons"][0]["attack"] == ["T1102.001"]
    for alone in ("t.me", "steamcommunity.com", "nott.me", "steamcommunity.com.example.net"):
        assert heuristics.analyse([], names={alone, "example.com"})["behaviour_chains"] == 0
    assert heuristics.analyse([], names={"nott.me", "steamcommunity.com"})["behaviour_chains"] == 0


def test_files_changed_on_windows_are_procmons():
    event = {"action": "write", "path": r"C:\Users\u\a.exe", "process_name": "s.exe", "pid": "5"}
    rows = [{"event_type": "file", "details": json.dumps(event)}]
    assert build_report({}, rows)["changed_files"][0]["source"] == "procmon"


EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
PROFILE = r"C:\Users\analyst\AppData\Local\Microsoft\Edge\User Data\Default\Login Data"


def _file(path, exe, action="open", pid="9", **kw):
    return {"type": "file", "action": action, "pid": pid, "path": path, "exe_path": exe, "source": "procmon", **kw}


def _out(pid="9"):
    return {"type": "network", "action": "connect", "pid": pid, "dst_ip": "203.0.113.1", "dst_port": 443}


def _run(*events):
    return heuristics.analyse([_win(r"C:\yemu-1\a.exe", r"C:\yemu-1\a.exe"), *events], kind="windows")


def test_a_browser_reading_its_own_profile_is_not_a_stealer():
    assert _run(_file(PROFILE, EDGE), _out())["strong_chains"] == 0
    assert _run(_file(PROFILE, r"C:\yemu-1\a.exe"), _out())["strong_chains"] == 1
    # a browser going through another one's data, and a sample that calls itself Edge
    assert _run(_file(PROFILE.replace("Microsoft\\Edge", "Google\\Chrome"), EDGE), _out())["strong_chains"] == 1
    assert _run(_file(PROFILE, r"C:\yemu-1\msedge.exe"), _out())["strong_chains"] == 1


def test_windows_own_files_are_neither_wallets_nor_autostarts():
    found = _run(
        _file(r"C:\Windows\System32\WalletService.dll", r"C:\yemu-1\a.exe"),
        {"type": "registry", "action": "set", "source": "procmon",
         "path": r"HKLM\System\CurrentControlSet\Services\WinSock2\Parameters\AppId_Catalog\1F97E3EE"},
        {"type": "file", "action": "modified", "source": "diskdiff", "path": PROFILE},
    )  # fmt: skip
    assert not found["reasons"]
    assert _run(_file(r"C:\Windows\System32\config\SAM", r"C:\yemu-1\a.exe"))["syscall_alerts"] == 1


def test_a_downloaded_folder_named_on_a_command_line_was_not_run():
    def after(cmdline, made):
        return _run(_out(), _file(made, r"C:\yemu-1\a.exe", "write", created=True), _win(r"C:\app\helper.exe", cmdline))

    assert after(r'"C:\app\helper.exe" "C:\data\Crash Reports"', r"C:\data\Crash Reports")["behaviour_chains"] == 0
    assert after(r'"C:\app\helper.exe" "C:\data\x.dll"', r"C:\data\x.dll")["behaviour_chains"] == 1


def test_a_sample_that_keeps_starting_itself_is_unpacking():
    again = _win(r"C:\yemu-1\a.exe", r"C:\yemu-1\a.exe")
    assert _run(again)["behaviour_chains"] == 0  # once: an installer asking for administrator rights
    assert _run(again, again, again)["behaviour_chains"] == 1
    workers = [_win(r"C:\yemu-1\a.exe", rf"C:\yemu-1\a.exe --type={t}") for t in ("gpu", "renderer")]
    assert _run(*workers)["behaviour_chains"] == 0


def test_a_signed_installer_updating_itself_is_clean_and_a_signed_stealer_is_not():
    installer = {"network_alerts": 2, "persistence_detected": True, "syscall_alerts": 4, "behaviour_chains": 1,
                 "installer_chains": 1, "yara_scores": [30]}  # fmt: skip
    scorer = ThreatScorer()
    assert scorer.get_verdict(scorer.compute(installer)) == "malicious"
    assert scorer.get_verdict(scorer.compute({**installer, "signer": "Example Ltd."})) == "clean"
    for proof in ({"strong_chains": 1}, {"intel_network": 1}, {"malware_configs": 1}, {"behaviour_chains": 2}):
        assert scorer.get_verdict(scorer.compute({**installer, "signer": "Example Ltd.", **proof})) != "clean"


def _dns(name):
    return {"type": "network", "action": "dns", "query": name, "path": name, "pid": "9", "source": "sysmon"}


def _chains(*events):
    return [r["text"] for r in _run(*events)["reasons"] if r["kind"] == "chain"]


def test_a_sample_deleting_itself_through_cmd_is_a_chain():
    gone = r'cmd.exe /C choice /C Y /N /D Y /T 3 & Del "C:\yemu-1\a.exe"'
    assert any("Deleted itself" in t for t in _chains(_win(r"C:\Windows\System32\cmd.exe", gone)))
    other = r'cmd.exe /C Del "C:\yemu-1\data.exe"'
    assert not _chains(_win(r"C:\Windows\System32\cmd.exe", other))


def test_going_through_a_list_of_servers_counts_unless_signed():
    names = [f"www.host{i}.xyz" for i in range(6)]
    found = _run(*map(_dns, names))
    assert any("a list of 6 servers" in r["text"] for r in found["reasons"])
    assert ThreatScorer().compute(found) == 45 and ThreatScorer().compute({**found, "signer": "Mozilla"}) == 0
    assert not _chains(*map(_dns, names[:5]), _dns("ocsp.digicert.com"), _dns("go.microsoft.com"))
    assert not _chains(*[_dns(f"cdn{i}.example.com") for i in range(9)])  # one company's servers


def test_asking_several_services_for_the_public_address_is_a_chain_and_one_is_not():
    assert any("its own public address" in t for t in _chains(_dns("checkip.dyndns.org"), _dns("reallyfreegeoip.org")))
    one = _run(_dns("ip-api.com"))
    assert one["behaviour_chains"] == 0 and one["syscall_alerts"] == 1


def test_logging_in_to_an_irc_server_is_a_chain():
    def rows(*texts):
        return [{"dst_ip": "45.33.32.156", "dst_port": 6667, "first_bytes": t.encode().hex()} for t in texts]

    for login in ("PASS x\nNICK ABCD\nUSER a b c :d", "NICK bot1\r\n", "USER a localhost localhost :bot\n"):
        irc = heuristics.irc_logins(rows(login, login))
        assert irc == ["45.33.32.156:6667"]
        assert heuristics.analyse([], irc=irc)["behaviour_chains"] == 1
    assert heuristics.irc_logins([*rows("USER alice\r\n", "HELLO NICK x\n", ""), {"first_bytes": "zz"}, {}]) == []


def test_a_program_that_calls_itself_a_system_one_is_disguised():
    def disguised(exe, cmdline):
        found = heuristics.analyse([])
        heuristics.add_disguise(found, [("/usr/bin/bash", "bash"), (exe, cmdline)])
        return found["strong_chains"]

    assert disguised("/tmp/yemu-1/x", "/usr/bin/sshd") == disguised("/home/a/.x (deleted)", "[kworker/0:2]") == 1
    for exe, cmdline in (
        ("/tmp/yemu-1/x", "/tmp/yemu-1/x -d"),
        ("/tmp/yemu-1/x", "nginx: master process /usr/sbin/nginx"),
        ("/usr/sbin/sshd", "/usr/bin/sshd"),
        ("/opt/app/app", "/usr/bin/app"),
    ):
        assert disguised(exe, cmdline) == 0


def _quit(*events, after=8.0, code=0, **static):
    start = {**_win(r"C:\yemu-1\s.exe", r"C:\yemu-1\s.exe"), "pid": "9", "timestamp": 100.0}
    end = {"type": "process", "action": "exit", "pid": "9", "code": code, "timestamp": 100.0 + after}
    found = heuristics.analyse([start, *events, end], kind="windows")
    found["static"] = {"type": "PE32 executable (GUI) x86 .NET", "authenticode": False, **static}
    found["capa"] = {"capabilities": [{"name": "reference analysis tools strings", "namespace": "anti-analysis"}]}
    heuristics.add_evasion(found)
    return found["behaviour_chains"]


def test_a_program_that_looks_for_a_sandbox_and_quits_is_evading():
    opened = _file(r"C:\Windows\System32\a.dll", "s.exe")
    background = {"type": "network", "action": "dns", "query": "go.microsoft.com", "source": "fakenet"}
    assert _quit(opened, background) == 1
    assert _quit(after=40.0) == _quit(code=0xC000042C) == 0  # stayed a while; needs administrator rights
    assert _quit(_file(r"C:\Users\a\x.txt", "s.exe", "write", created=True)) == 0  # it did something
    assert _quit(type="PE32 executable (console) x86") == _quit(authenticode=True) == 0


def test_old_packages_in_the_package_cache_are_an_installers_to_delete():
    gone = [_file(rf"C:\ProgramData\Package Cache\{{A}}v1\p{i}.msi", "setup.exe", "delete") for i in range(6)]
    assert _run(*gone)["syscall_alerts"] == 0


def test_yara_matches_in_the_publishers_own_program_are_loose_ones():
    hit = {"rule": "SomeFamily", "meta": {"score": "75"}, "source": "dropped"}
    tool = {"rule": "DITEKSHEN_INDICATOR_TOOL_UAC_NSISUAC", "meta": {"score": "75"}, "source": "dropped"}
    assert rule_scores([hit, tool], "Figma") == {hit["rule"]: 75, tool["rule"]: 50}
    assert rule_scores([{**hit, "signer": "Figma"}], "Figma") == {hit["rule"]: 50}
    assert rule_scores([{**hit, "signer": "Figma"}, tool]) == {hit["rule"]: 75, tool["rule"]: 75}


def _refused(path):
    return {"type": "file", "action": "write", "path": path, "result": "EACCES", "pid": "9", "raw": "openat O_WRONLY"}


def test_trying_every_autostart_place_without_the_rights_is_a_chain():
    places = ["/etc/crontab", "/etc/cron.d/x", "/etc/systemd/system/x.service", "/etc/rc.local"]
    assert "chain" not in _kinds([_refused(p) for p in places[:2]])
    found = heuristics.analyse([_refused(p) for p in places])
    assert found["behaviour_chains"] == 1 and not found["persistence_detected"]


def _kinds(events):
    return [r["kind"] for r in heuristics.analyse(events)["reasons"]]


def _from_memory(argv0):
    raw = f'1.5 execveat(3, "", ["{argv0}"], 0x0, 0) = 0'
    return {"type": "process", "action": "execute", "path": "", "cmdline": argv0, "pid": "9", "ppid": "8", "raw": raw}


def test_a_program_run_from_memory_is_a_chain_and_a_strong_one_in_disguise():
    first = {"type": "process", "action": "execute", "path": "/tmp/a", "cmdline": "/tmp/a", "pid": "8", "raw": ""}
    plain = heuristics.analyse([first, _from_memory("worker")])
    assert (plain["behaviour_chains"], plain["strong_chains"]) == (1, 0)
    posing = heuristics.analyse([first, _from_memory("/usr/sbin/NetworkManager")])
    assert (posing["behaviour_chains"], posing["strong_chains"]) == (0, 1)


@pytest.mark.parametrize(
    "path,counts",
    [
        (r"C:\ProgramData\OneDrive.exe", True),
        (r"C:\Users\a\Local\SumatraPDF\SumatraPDF.exe", False),  # installs itself in its own folder
        (r"C:\Users\a\Desktop\x.exe", False),  # the same name: only moved
    ],
)
def test_a_copy_of_the_sample_under_another_name(path, counts):
    findings = {"reasons": []}
    heuristics.add_self_copy(findings, [{"path": path, "sha256": "ab"}], "ab", r"C:\yemu-1\x.exe")
    assert bool(findings.get("behaviour_chains")) == counts
    # a signed updater keeps a copy of its installer
    assert ThreatScorer().compute({**findings, "signer": "Notion Labs, Inc."}) == 0


def test_a_link_to_a_shared_file_counts_when_the_sample_goes_there():
    url = "https://www.dropbox.com/scl/fi/abc/tool.zip?rlkey=1&dl=1"

    def found(url, names, signer=""):
        findings = {"reasons": [], "signer": signer, "static": {"indicators": {"urls": [url]}}}
        heuristics.add_shared_payload(findings, names)
        return bool(findings.get("behaviour_chains"))

    assert found(url, {"www.dropbox.com"}, "Some Cement Company")
    assert not found(url, {"example.com"})  # never went there
    assert not found(url, {"www.dropbox.com"}, "Dropbox, Inc")
    assert not found("https://www.dropbox.com/help", {"www.dropbox.com"})


def test_a_signed_installer_may_run_scripts_from_its_temporary_folder():
    title = "Script Interpreter Execution From Suspicious Folder"
    findings = {"sigma": {"matches": [{"title": title, "level": "high"}]}}
    assert ThreatScorer().compute(findings) == 30
    assert ThreatScorer().compute({**findings, "signer": "DBeaver Corp"}) == 0


def test_the_installer_services_own_work_is_not_the_samples():
    service = r"C:\WINDOWS\system32\msiexec.exe /V"

    def run(parent):
        def ev(pid, ppid, cmdline, **e):
            return {"source": "procmon", "pid": pid, "ppid": ppid, "cmdline": cmdline, "process_name": "m.exe", **e}

        exe = r"C:\Windows\System32\msiexec.exe"
        key = r"HKU\S-1\Software\Microsoft\Windows\CurrentVersion\Run\App"
        return heuristics.analyse(
            [
                ev("9", "1", "msiexec /i a.msi", type="process", action="execute", path=exe),
                ev("20", parent, service, type="process", action="execute", path=exe),
                ev("20", parent, service, type="file", action="hide", path=r"C:\Windows\Installer"),
                ev("20", parent, service, type="network", action="connect", dst_ip="93.184.216.34", dst_port=80),
                ev("20", parent, service, type="registry", action="set", path=key),
            ],
            kind="windows",
        )

    by_windows, by_sample = run("800"), run("9")
    assert by_windows["behaviour_chains"] == 0 and by_windows["network_alerts"] == 0
    assert by_windows["syscall_alerts"] == 0
    assert by_windows["persistence_detected"]  # what the package sets up still counts
    # a sample that starts something under that name itself doesn't get away with it
    assert by_sample["behaviour_chains"] and by_sample["network_alerts"]


def test_a_package_that_did_not_install_is_noticed():
    def failed(code, sample=r"C:\\yemu-1\\a.msi"):
        start = {"type": "process", "action": "execute", "pid": "9"}
        other = {"type": "process", "action": "exit", "pid": "8", "code": 5}
        return heuristics.install_failed([start, other, {**other, "pid": "9", "code": code}], sample)

    assert failed(1603) == 1603
    assert failed(0) == failed(3010) == failed(1603, r"C:\\yemu-1\\a.exe") == 0
    assert heuristics.install_failed([], "a.msi") == 0
