<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/yemu-logo-horizontal-sand.svg">
    <img src="docs/brand/yemu-logo-horizontal-ink.svg" alt="YEMU" width="300">
  </picture>
</h1>

<p align="center">YARA + QEMU malware identifier</p>

YEMU is a local malware analysis sandbox for Linux and Windows. It runs a sample inside a disposable QEMU virtual machine (KVM on Linux, Windows Hypervisor Platform on Windows), watches what it does, scans it with YARA, and gives it a 0–100 threat score and a verdict. It has a desktop app (Qt, same on both platforms) and a command-line tool (`yemu`).

![YEMU report for a Windows 11 sample: score 100, malicious, with the findings behind the verdict and the process tree](docs/screenshots/report.png)

> [!WARNING]
> This tool executes real malware. Only run samples on a host you are willing to lose, and check the VM network before every run (see [Safety](#safety)). YEMU isolates the VM, parses what comes back in a locked-down process and powers the VM off after every run, but no sandbox is escape-proof: read the [threat model](docs/threat-model.md) first, and use a dedicated machine for hostile samples.

## How it works

```
 sample ──► static YARA scan + ELF/PE analysis (host, locked-down worker)
        │
        ├─► revert VM to "clean-baseline" snapshot ─► start VM ─► wait for qemu-guest-agent
        │
        ├─► inject sample into the guest ─► run as `analyst` under eBPF or strace (Linux) or Procmon and Sysmon (Windows), + PCAP
        │
        ├─► dump the guest's RAM (Volatility reads it on the host while the run goes on), in-guest YARA scan of the sample's live processes
        │
        ├─► collect eBPF / strace / Procmon / Sysmon logs, PCAP ─► parse behaviour & network IOCs
        │
        ├─► disk diff (file list before vs after) ─► copy out dropped programs ─► YARA + intel hash lookup
        │
        └─► threat score + verdict ─► SQLite + JSON/PDF report ─► stop VM
                                     (export: HTML, STIX 2.1, MISP)
```

| Stage | Module |
|---|---|
| Pipeline orchestration | `yemu/core/orchestrator.py`, its stages in `yemu/core/stages/` (Linux tracing, fake and real internet, Windows, memory, collection, scoring) |
| VM backend interface and factory | `yemu/core/vm_backend.py` |
| libvirt backend and mock backend | `yemu/core/vm_manager.py` |
| Standalone QEMU backend (Windows + Linux) and guest-agent client | `yemu/core/qemu_backend.py`, `yemu/core/qga.py` |
| Shared VM preparation flow | `yemu/core/provisioning.py`, `yemu/core/vm_provisioner.py` |
| YARA scanning and rule compilation | `yemu/core/yara_engine.py` |
| Rule sync (default: [YARA Forge](https://github.com/YARAHQ/yara-forge) core, refreshed weekly) | `yemu/core/yara_sync.py` |
| App and rule update checks | `yemu/core/updates.py` |
| strace parsing and behaviour events | `yemu/core/behaviour_monitor.py` |
| Windows guests: the run under Process Monitor and Sysmon, and their logs reduced to the sample's process tree | `yemu/core/windows_guest.py`, `yemu/core/procmon.py`, `yemu/core/sysmon.py` |
| eBPF syscall tracer (bpftrace program, and its records as strace logs) | `yemu/guest/trace.bt`, `yemu/core/ebpf_trace.py` |
| PCAP → IP and domain IOCs (scapy) | `yemu/core/network_capture.py` |
| Fake internet in the guest (DNS, HTTP, TLS, banners), and the real-internet relay on the host | `yemu/guest/fakenet.py`, `yemu/core/relay.py` |
| The real internet for one run, through Tor, a proxy or a VPN and a gateway VM with no way out of its own | `yemu/core/internet.py`, `yemu/core/vpn.py`, `yemu/core/gateway_vm.py`, `yemu/guest/gateway.py` |
| Threat intelligence (abuse.ch lists, matched locally) and online hash lookups | `yemu/core/threat_intel.py`, `yemu/core/enrichment.py` |
| Locked-down parser process for everything the sample controls | `yemu/core/isolate.py` |
| Zip and 7z samples: listing, passwords and unpacking one file (in the locked-down process) | `yemu/core/archives.py` |
| Screenshots of the guest while the sample runs | `yemu/core/screenshots.py` |
| Similar samples: TLSH and shared features | `yemu/core/similarity.py`, `yemu/core/tlsh_hash.py` |
| Search across every analysis: hashes, hosts, paths, registry keys, command lines, ATT&CK IDs and rules | `yemu/core/search.py` |
| URL analysis: fetch, redirects, the page's download | `yemu/core/url_fetch.py` |
| Disk diff and dropped programs | `yemu/core/disk_diff.py` |
| Static analysis: ELF and PE headers, sections, imports, packers, embedded URLs and IPs | `yemu/core/static_info.py` |
| Capabilities of the code ([capa](https://github.com/mandiant/capa)), mapped to MITRE ATT&CK and MBC | `yemu/core/capa_scan.py` |
| Memory forensics: the guest's RAM dumped and read by [Volatility 3](https://github.com/volatilityfoundation/volatility3), and old dumps cleaned up | `yemu/core/memory_forensics.py` |
| Process dumps: the sample's suspicious memory regions copied out of Linux guests | `yemu/core/process_dumps.py` |
| Malware configurations (Cobalt Strike, Metasploit, Mirai, XorDDoS, AsyncRAT/DcRat, njRAT, XWorm, Quasar, Remcos, Snake Keylogger) | `yemu/core/configs/` |
| Network signatures ([Suricata](https://suricata.io), ET Open) | `yemu/core/suricata.py` |
| Sigma rules over the run's events | `yemu/core/sigma.py` |
| MITRE ATT&CK mapping of findings | `yemu/core/attack.py` |
| Event bus and live events (eBPF and Sysmon while the run goes on) | `yemu/core/events.py`, `yemu/core/live.py` |
| Interactive sessions | `yemu/core/interactive.py` |
| Automated interactivity: email attachments and links taken apart in the worker, opened and clicked through in the guest | `yemu/core/lures.py`, `yemu/core/interactivity.py`, `yemu/guest/interact.ps1` |
| Lived-in guests: an owner, dated documents, recent files, browser history and software presets before the snapshot; a time zone and locale per run | `yemu/core/lived_in.py` |
| Restarting Windows mid-run: Procmon again after the logon, the second log followed from what the sample left to start | `yemu/core/reboot.py` |
| Process graph | `yemu/core/process_graph.py` |
| HTTPS decryption: a certificate authority made for each analysis, trusted only in its guest | `yemu/core/tls_ca.py` |
| Scoring and verdict (weights set in config), behaviour heuristics and calibration corpus | `yemu/core/threat_scorer.py`, `yemu/core/heuristics.py`, `yemu/core/calibration.py` |
| SQLite storage (`samples`, `analyses`, `events`, `iocs`) | `yemu/storage/db.py` |
| JSON and PDF reports | `yemu/storage/report_store.py`, `yemu/core/report_generator.py` |
| HTML, STIX 2.1 and MISP export | `yemu/core/export.py` |
| Per-user paths and settings | `yemu/paths.py`, `yemu/config.py` |
| CLI and desktop app | `yemu/cli.py`, `yemu/gui/` (PySide6) |
| Normalized report model (shared by the GUI, CLI and PDF) | `yemu/core/report_model.py` |

### Scoring

Only activity from the sample's own process tree (eBPF or strace on Linux, Process Monitor on Windows) is scored. Background traffic from the guest OS shows up in the PCAP as IOCs, but it doesn't count.

| Finding | Points |
|---|---|
| YARA matches (static or in memory; each rule counts once) | Up to +80, times the square of the surest rule's `score` meta (0–100): a rule rated 90 gives +65, one rated 30 gives +7. Unrated rules count as 75 (+45). YEMU's loose built-in heuristics are rated 10–75, and their matches in memory aren't scored. +10 more if over 3 rules rated 50 or higher matched |
| Connection to a public IP address | +15 |
| Suspicious behaviour: reading sensitive files (`/etc/shadow`, SSH keys, browser logins, ...); running downloaders, interpreters or system tools (`curl`, `wget`, `nc`, `python`, `bitsadmin`, `rundll32`, ...; each tool once); spawning a shell; deleting files the sample didn't make | +5 each, max +20 |
| Persistence: cron, systemd units, init scripts, shell profiles, `ld.so.preload`, `authorized_keys`, Run keys, the Startup folder, scheduled tasks, services | +20 |
| Behaviour chain: a combination benign software rarely shows. Downloaded a file and ran it; dropped and ran a hidden file; deleted itself; downloaded then set up autostart; hid a file and set up autostart; piped a download into a shell; wiped shell history; collected data into a hidden file and uploaded it; ran a script straight from a URL (`regsvr32 /i:http`, `mshta http`) | +45 each |
| Strong chain: decisive on its own. Gave a network connection a shell (reverse shell); read credentials or browser data, then connected out; planted an SSH key; deleted many user files; replaced files with encrypted copies; ran under a kernel thread's name (`[kworker/0:2]`) | +60 each |
| [Threat intelligence](#threat-intelligence-abusech): the sample contacted an IP, domain or URL on an abuse.ch list | +60 |
| Threat intelligence: the sample's own SHA-256 is on an abuse.ch list | +70 |
| ... but the sample is validly signed (Windows guests check its Authenticode signature before it runs). Campaigns ship real tools alongside their payload (ClickFix and PuTTY), so the hit is reported but not scored as malware | +15 instead |
| Static signal in the file itself: an ELF without section headers, a UPX-packed ELF, a PE entry point outside every section, or imports for writing into and running code in another process | +15 each, max +30 |
| [Memory forensics](#memory-forensics-volatility): the sample's processes hold code in memory that no file backs (injected or unpacked; on Windows only a whole PE file counts, since .NET's JIT does the rest) | +35 |
| Memory forensics: a process hidden from the kernel's process list, or a system call that points outside the kernel (a rootkit) | +60 |
| [Malware configuration](#malware-configurations): a known family's configuration (C2 addresses, keys) decoded and checked in the sample, a dropped file or a memory dump | +70 |
| [Sigma](#sigma-rules): a rule rated high or critical matched the sample's events (once, however many match) | +30 |
| [Suricata](#network-signatures-suricata): an alert of severity 1, outside ET Open's `INFO`, `POLICY` and `HUNTING` rules (once) | +15 |

URLs and IP addresses written in the sample's file are looked up in the threat-intelligence lists too, so a listed C2 address counts even when the sample never got to contact it. The report's **Static** tab shows the file's type, architecture, entropy, sections, imports, packer, appended data, signature block and embedded indicators.

Some activity is never scored: work done by `apt` and `dpkg` on the sample's behalf (their hooks start services), `sudo` checking a password, the guest's own DNS, and tidying files the sample made itself.

The score is capped at 100. Under 30 is **clean**, 30–69 is **suspicious**, and 70 or more is **malicious**. You can change every weight and threshold in the `[scoring]` section of the config file. Each analysis stores the weights it was scored with and the list of reasons. The report's **Why this verdict** section shows that list.

#### Calibration

The default weights are tuned against a corpus of real traces in `tests/corpus`: 127 analyses from the real VMs. It covers real installers (Zoom, Firefox, Git, 7-Zip, Notepad++, PuTTY, Sysinternals, rustup, Docker, nvm, uv, Deno, Debian packages, ...), benign scripts, and imitations of common malware techniques (droppers, miners, reverse shells, stealers, ransomware, wipers, loaders, masquerading, Run keys, Startup scripts). The imitations' sources are in `tests/corpus/samples`. A test checks that every case still gets its expected verdict.

70 of the cases are real runs from the [detection benchmark](#detection-benchmark): Windows and Linux malware (AgentTesla, Formbook, Lumma, RedLine, Remcos, AsyncRAT, njRAT, XWorm, Quasar, Snake Keylogger, DarkGate, Amadey, Mirai, Gafgyt, XorDDoS, Tsunami, coin miners) and benign programs and installers, some of which look suspicious. Benign files that YEMU calls suspicious are expected as "clean or suspicious". Malware is expected as "suspicious or malicious". 10 malware runs are left out because their trace alone shows nothing (the sample saw the VM, or needed something it didn't get), so no weights could pass them.

A further 40 runs, picked by hash (SHA-256 starting 0 to 3) before anything was tuned, are held out in `tests/corpus/heldout`. They are never used to tune weights; don't pass that folder to `--search`. They say how well the weights do on traces they weren't fitted to: 38 of 40 right (20 of 20 benign files clean, 18 of 20 malware suspicious or malicious). A test fails if that drops.

```bash
yemu calibrate export 42 --expect clean --name my-installer   # add an analysis to a corpus
yemu calibrate run                     # score a corpus (default: <data>/corpus) with your [scoring] weights
yemu calibrate run tests/corpus --search   # try weight sets and show the ones with the fewest wrong verdicts
yemu calibrate run tests/corpus/heldout    # how the weights do on runs they weren't tuned on
```

When a YEMU update changes the default weights, weights you left at the old defaults move to the new ones. Weights you changed are kept (`[scoring].weights_version` records this).

#### Detection benchmark

The calibration corpus says whether the weights still give the same verdicts. `yemu benchmark` says how often YEMU is right on real files: it runs a labelled set through the whole pipeline, one at a time, and writes a table of the verdicts.

```bash
yemu benchmark set.json                 # results in <data>/benchmark/set/results.md and results.json
yemu benchmark set.json --fresh         # run every file again (default: only those not done yet)
yemu benchmark set.json --rescore       # score the finished runs again with the current weights (runs nothing)
```

The manifest lists each file's SHA-256, the verdict it should get (`clean`, `suspicious`, `malicious`, or a list of them) and its family or tag. Files are found in `samples_dir` as `<sha256>.zip`, `<sha256>.7z` or `<sha256>`, the way MalwareBazaar names its downloads, or by `file`. Archives are unpacked like `yemu analyze` does, and the file that runs must have the listed SHA-256. `vm`, `snapshot`, `wait`, `password` and `member` can be set per file or for the whole set.

```json
{"samples_dir": "samples", "wait": 120,
 "samples": [{"sha256": "<64 hex digits>", "expect": "malicious", "family": "Mirai", "vm": "ubuntu-clean"},
             {"sha256": "<64 hex digits>", "file": "7z2408-x64.exe", "expect": "clean", "family": "benign", "vm": "win11"}]}
```

The table gives verdict accuracy, the malware detection rate, the false-positive rate on benign files, the false positives and false negatives, malware that was only called suspicious, runs that failed or timed out (left out of the rates and run again next time), the average time to verdict, and the misses by family. Results are saved after each file, so a long benchmark can be stopped and resumed. After changing `[scoring]`, `--rescore` scores the stored runs again in seconds and writes `rescored/results.md`, which marks each verdict that changed. Keep manifests and results that name real samples out of the repository; `tests/corpus/benchmark/mock-manifest.json` runs the project's harmless imitations on the mock backend.

#### Disk changes

Before the sample runs, YEMU lists the guest's files (path, size, times and inode). It lists them again after the run and compares the two inside the guest. This finds files that were created, modified or deleted, including ones written by processes the trace doesn't follow (services, scheduled tasks, BITS). On Linux it covers `/` plus `/tmp`, `/dev/shm`, `/var/tmp` and `/run/user`. On Windows it covers the user profiles, `ProgramData`, `Program Files`, `Windows\Temp` and the scheduled-task folders.

New or modified programs and scripts are **dropped files**: ELF, PE (`MZ`) or `#!` files on Linux, and executables, DLLs and scripts by extension on Windows. Each one is hashed and copied back to `<data>/captures/<id>-dropped/<sha256>` (up to 20 per run, 16 MB each; bigger ones are listed and hashed, not copied). It's YARA-scanned in the locked-down parser process, and its hash is checked against the [threat intelligence](#threat-intelligence-abusech) lists. YARA matches and listed hashes in dropped files score like the sample's own. A dropped file on an abuse.ch list counts as known malware even if the sample is signed. The file list itself is shown in the report but isn't scored, because it includes the guest OS's own changes. Set `[analysis].disk_diff = false` to turn it off.

#### Capabilities (capa)

For PE and ELF samples, YEMU runs Mandiant's [capa](https://github.com/mandiant/capa) on the file. capa disassembles the code and lists what it can do ("acquire debug privileges", "encode data using XOR", "inject shellcode"), each mapped to [MITRE ATT&CK](https://attack.mitre.org) techniques and [MBC](https://github.com/MBCProject/mbc-markdown) behaviours. The report's **Capabilities** tab lists the techniques first, then every capability by area. The HTML and PDF reports have a "Capabilities (capa)" section, the STIX export adds an `attack-pattern` per technique, and the MISP export tags the event with the MITRE ATT&CK galaxy.

- capa runs while the VM does, in the locked-down parser process like every other parser of the sample. It reads the file first, then vivisect loads it from memory, so the worker still opens no file after locking down.
- It shows what the code *can* do, not what it did, and ordinary programs have many of the same capabilities. So it isn't scored: the verdict still comes from the behaviour, YARA, static signals and threat intelligence.
- The rules come from [capa-rules](https://github.com/mandiant/capa-rules) at the tag of the installed capa (they're released together). They're downloaded the first time they're needed (with `[rules].auto_update`) or with `yemu sync-rules`. `yemu doctor` shows whether they're ready.
- Big programs take minutes to disassemble: `[analysis].capa_timeout` (default 600 s) stops it, and files over 64 MB are skipped. Set `[analysis].capa = false` to turn it off.

#### Memory forensics (Volatility)

At the end of the run, before anything else runs in the guest, YEMU writes the guest's RAM to a file on the host and reads it with [Volatility 3](https://github.com/volatilityfoundation/volatility3). Tools inside the guest can be lied to by malware; the memory itself can't hide that easily. The report's **Memory** tab, and the HTML and PDF reports, list:

- **Injected code**: memory that is executable and writable, or executable with no file behind it (Volatility's `malfind`), with its address, protection and first bytes, and whether it holds a whole PE or ELF file. It's scored (+35) only in the sample's own processes, and only where it can't be a JIT compiler's work: on Windows, where .NET, script engines, Defender and the search host all keep such memory, only a region holding a whole PE file counts; on Linux any region does, except in JIT runtimes (node, java, dotnet, pwsh, mono). The rest is shown but not scored.
- **Hidden processes**: running in memory (found by scanning for process structures) but missing from the kernel's process list, which is how rootkits hide them (+60).
- **Hooked system calls** (Linux): entries of the system call table that point outside the kernel (+60).
- The **network sockets** and **processes** in memory, the sample's marked.

How it runs:

- Volatility 3 comes with YEMU: the installer and the Windows and Linux bundles include it, and installing YEMU with pip installs it too. `[memory].volatility` can point at another `vol` program instead. Volatility has its own license (the [Volatility Software License](https://www.volatilityfoundation.org/license/vsl-v1.0)); see NOTICE. `yemu doctor` shows which one is used.
- The dump is as big as the guest's RAM (3 GB for the catalog's Ubuntu VM: about 10 s to write). It goes to `<data>/captures/<id>-memory/` and is deleted once read, unless `[memory].keep_dump = true`. YEMU checks there's room first.
- Dumps you keep, any an interrupted run left, and the [process dumps](#process-dumps) (up to 64 MB a run) are deleted automatically once they're older than `[memory].cleanup_days` (7 by default; the report keeps the process dumps' hashes and YARA results), when the app starts and before each analysis. In **Settings → Memory dumps**, one button switches that between automatic and manual (`[memory].cleanup = "auto"` or `"manual"`); the card also shows how much space dumps take and has **Delete all dumps now**. From the command line: `yemu cleanup` (older than `cleanup_days`), `yemu cleanup --older-than 3` or `yemu cleanup --all`. A dump written in the last 10 minutes is never touched, since a run may be using it.
- Volatility runs on the host while the run collects its logs, two checks at a time, each in a separate process with the parser worker's limits (memory, CPU, Low integrity on Windows; on Linux no network). The whole set takes 1 to 2 minutes for a 3 GB Linux dump and about 3 for the Windows 11 VM's 6 GB; `[memory].timeout` (default 900 s) caps it.
- Linux needs the guest kernel's symbols. YEMU looks up the guest's `/proc/version` in the [Abyss-W4tcher/volatility3-symbols](https://github.com/Abyss-W4tcher/volatility3-symbols) index (Ubuntu, Debian, Kali, AlmaLinux, Rocky) and downloads the matching file from GitHub once per kernel, into `<cache>/volatility/linux/`. For another kernel, make the symbol file with [dwarf2json](https://github.com/volatilityfoundation/dwarf2json) and put it there. Windows symbols come from Microsoft's symbol server, which Volatility asks itself; they're kept in `<cache>/volatility/windows/`.
- Works on the qemu backend (QEMU's `dump-guest-memory`) and libvirt (a memory-only core dump; the file must be readable by your user, which depends on libvirt's settings). Turn it off with `[memory].enabled = false`.

#### Process dumps

On Linux guests, at the end of the run, YEMU also copies the suspicious parts of the sample's own memory out of the guest, without a full memory image or kernel symbols:

- For each of the sample's processes still running, it lists the regions that are executable and either writable or backed by no file (from `/proc/<pid>/maps`, leaving out the kernel's own pages such as `[vdso]`). That's where injected or unpacked code lives.
- Each region is copied with `dd` from `/proc/<pid>/mem`, at most 32 regions, 16 MB each and 64 MB in all, pulled to the host and saved by content under `<data>/captures/<id>-dumps/<sha256>.bin`. YARA scans them in the locked-down parser worker; matches join the run's memory matches.
- The **Memory** tab and the HTML and PDF reports list each region with its process, address, protection, size, first bytes, what it holds (an ELF or PE file) and its YARA matches. A region with code in it counts as injected code (`memory_injection`, +35, once with Volatility's), except in JIT runtimes (node, java, dotnet...) unless it holds a whole executable.
- `[memory].process_dumps = false` turns it off. Windows guests get the same view from Volatility instead.

#### Network signatures (Suricata)

When [Suricata](https://suricata.io) is installed, YEMU runs it over each run's capture, with the [ET Open](https://rules.emergingthreats.net) rules, and the report's **Alerts** tab (and the HTML and PDF reports) list what fired: signature, category, severity, and where from and to. An alert of severity 1 adds +15 to the score, once (`[scoring].suricata_alert`). ET Open's `INFO`, `POLICY` and `HUNTING` rules don't count, because they fire on ordinary traffic such as the guest's own update checks.

- Suricata isn't bundled: it's GPLv2 native code with its own packages. Install it (`sudo apt install suricata` on Ubuntu, or the Windows installer from suricata.io, which needs [Npcap](https://npcap.com)), then fetch the rules with `yemu update suricata`, which runs `suricata-update` (`pip install suricata-update` if it's missing) into `<data>/suricata/rules`. `yemu doctor` shows what was found. `[suricata].path` and `[suricata].rules` point at others; `[suricata].enabled = false` turns it off.
- ET Open has no versioned releases. `suricata-update` checks each download against the checksum the source publishes, and YEMU records the SHA-256 and rule count of what it installed.
- It runs on the host after the run, one pass at a time, with the parser worker's limits (no network, capped memory and CPU, Low integrity on Windows). Its `eve.json` is read in the locked-down worker.
- HTTPS is encrypted in the capture, so signatures can't see inside it. With [HTTPS decryption](#https-decryption), the fake internet logs what it decrypted, and YEMU writes those requests to a plaintext capture of their own and runs a second pass. Its alerts are listed apart, as **decrypted HTTPS**.
- Live traffic isn't checked while the sample runs: the capture is read once it's finished.

#### Sigma rules

[Sigma](https://github.com/SigmaHQ/sigma) is the community's format for detection rules over logs. `yemu update sigma` downloads SigmaHQ's core rules (release `r2026-07-01`, pinned and SHA-256 checked) and converts each one, once, into an SQLite query with [pySigma](https://github.com/SigmaHQ/pySigma); about 900 of the 1,400 apply to what YEMU records. After a run, the sample's events are laid out the way Sysmon names them (process creation, file and registry changes, network connections, DNS, image loads) and every query runs over them, in the locked-down parser worker. The fake internet's HTTP requests stand in for a proxy log.

The report's **Sigma** tab, and the HTML and PDF reports, list each rule that matched with its level, its author, how many events matched and an example. A rule rated high or critical adds +30 to the score, once however many match (`[scoring].sigma_match`); lower levels are shown only. On the calibration corpus and in the [detection benchmark](#detection-benchmark)'s 55 benign programs, no benign file matched a high or critical rule, while malicious ones did (e.g. *Linux Reverse Shell Indicator*, *Bypass UAC via CMSTP*). The rules are licensed under the [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License), which asks for the attribution the report shows. `[sigma].enabled = false` turns it off; `yemu doctor` shows the rules in use.

#### Malware configurations

Some families keep their settings (C2 addresses, keys, campaign ID) encoded inside the program. YEMU decodes them for ten families, from their published formats:

| Family | What's read |
|---|---|
| Cobalt Strike | The beacon's settings block (XORed with 0x69 or 0x2e): C2 hosts and URIs, port, protocol, sleep, user agent, public key, watermark (as the campaign) |
| Metasploit | Reverse-shell stagers for Linux x86 and x64 and Windows x86: the address and port they connect back to |
| Mirai and its forks | The string table, XORed with one byte (found from its encoded `/dev/watchdog`): the C2 and report domains |
| XorDDoS | The C2 list, XORed with its 16-character key |
| AsyncRAT and DcRat | The AES-encrypted settings: hosts, ports, version, mutex, and the key (only settings whose HMAC checks out count) |
| njRAT | The plain settings beside its field separator (`\|'\|'\|`): host, port, registry key (also its mutex), campaign name and version |
| XWorm | The AES-encrypted settings, with the key made from the MD5 of its mutex: hosts, port, key, splitter, version, install name, and a Telegram bot token when there is one |
| Quasar (1.4 and later) | The AES-encrypted settings, keyed by its plain encryption key (as AsyncRAT, which took the code from Quasar): `host:port` list, version, mutex, install name, startup key and tag |
| Remcos | The `SETTINGS` resource, RC4-encrypted with the key in front and LZNT1-compressed in newer builds: C2 list (with TLS), botnet name, mutex, install name, version |
| Snake Keylogger | The DES-encrypted exfiltration settings: SMTP server, port, account, password and recipient, FTP address, Telegram bot token and chat ID |

The sample, every file it dropped and its [process dumps](#process-dumps) are checked. A YARA rule picks the extractor, but a match alone names nothing: only a configuration that decodes counts. The report's **Config** tab, and the HTML and PDF reports, show it; its C2 addresses join the network IOCs (and the threat-intelligence lookups), and it adds `malware_config` (+70). Extractors run in the locked-down parser worker. On 1,089 benign files (Windows and .NET Framework binaries, Git, and the [detection benchmark](#detection-benchmark)'s 55 installers and tools) none decoded. Of the benchmark's 24 real samples of the six .NET and Remcos families, 14 decoded; the other ten were droppers, crypters or obfuscated builds, whose settings only appear in memory once they run. Each extractor is a module in `yemu/core/configs/` with a `RULE` and `extract(data)`; output uses [MaCo](https://github.com/CybercentreCanada/Maco)'s field names.

#### Syscall tracing (eBPF)

Linux samples are traced with an eBPF program ([bpftrace](https://github.com/bpftrace/bpftrace)) rather than strace. strace uses ptrace, which a sample can see (`TracerPid` in `/proc/self/status`, or a `ptrace(PTRACE_TRACEME)` that fails), and some malware stops when it does. The eBPF program watches from the kernel, so neither check shows anything.

- It records the syscalls YEMU reads from strace: programs started, files written, renamed, linked, deleted and chmod-ed, connections and DNS queries, for the sample and every process it starts. The report is the same either way.
- It needs bpftrace 0.20 or newer, an x86-64 guest whose kernel has BTF (`/sys/kernel/btf/vmlinux`), and `setpriv`. VMs made with `yemu vm create` from 0.9.19 on have bpftrace. Older VMs keep using strace until they're rebuilt, or until bpftrace is installed in the guest and the snapshot is retaken.
- `[analysis].tracer`: `auto` (default) uses eBPF where the guest can run it and strace elsewhere, `ebpf` does the same but warns when it falls back, and `strace` always uses strace.
- Strings (file names, arguments) are cut at 200 bytes; strace keeps 256. If the sample makes syscalls faster than the tracer can hand them over, some are lost, and the run says how many.
- **Live**: while the sample runs, YEMU reads what the trace gained about once a second and shows each new process in the progress log as it starts. The live view is a preview. The full trace is parsed again at the end, and that's what the report and the score use. strace guests show their processes at the end only.

## Platform support

| Host | CLI (`yemu`) | Real VM analysis | Desktop app |
|---|---|---|---|
| Linux (Ubuntu 22.04+ / Debian 12+) | Yes | Yes: `libvirt` backend (KVM) or `qemu` backend | Yes |
| Windows 10/11 | Yes | Yes: `qemu` backend with WHPX acceleration | Yes |
| Windows through WSL2 | Yes | Yes (needs nested virtualization for KVM speed) | Yes, through WSLg |

YEMU has three VM backends. `[vm].backend = "auto"` (the default) picks the first one that works:

| Backend | Hosts | How it works |
|---|---|---|
| `libvirt` | Linux | libvirt/QEMU-KVM domains, the guest agent through libvirt, isolated libvirt networks, and live memory snapshots. Needs libvirt installed (`scripts/setup_linux.sh` sets it up); the Linux bundle and source installs both support it |
| `qemu` | Windows, Linux | Runs `qemu-system-x86_64` directly and talks to the guest agent over a local socket. Uses WHPX, KVM or TCG acceleration. Uses QEMU user-mode networking (`restrict=on` for analysis). Snapshots are qcow2 snapshots; on KVM they keep the running guest's memory too, so a run starts it in seconds instead of booting it (`[qemu].memory_snapshots`). WHPX can't save a running guest, so on Windows hosts every run boots |
| `mock` | any | Canned responses, so you can explore the UI and CLI without a hypervisor |

Guests can be Linux (traced with eBPF, or strace where the guest has no bpftrace) or Windows 11 (traced with Process Monitor). See "Preparing an analysis VM".

## Installation

You need a CPU with VT-x or AMD-V enabled in firmware, and QEMU (or libvirt on Linux) to run real VMs. `yemu doctor` checks everything.

### From a release (no Python needed)

Download from the [Releases](https://github.com/ogshrug/YEMU/releases) page:

| Package | Contents |
|---|---|
| `YEMU-<version>-windows-x64-setup.exe` | Windows installer: Start-menu and desktop shortcuts, and an optional `yemu` entry on PATH. It installs per user by default, so it doesn't need admin. It shows what YEMU downloads ([Privacy](#privacy)) and lets you turn each download off. |
| `YEMU-<version>-windows-x64.zip` | Portable Windows build. Unzip it, then run `yemu-gui.exe` or `yemu.exe`. |
| `YEMU-<version>-linux-x86_64.tar.gz` | Linux bundle. Unpack it, then run `./install.sh` (for your user) or `sudo ./install.sh --system`; `--uninstall` removes it again (your data and settings stay). It supports both the `qemu` and `libvirt` backends; for libvirt it uses the system's libvirt, so install that first (`scripts/setup_linux.sh`). |
| `yemu-<version>-py3-none-any.whl` | For `pip install` into your own environment. Add `[gui]` for the desktop app. |

Each release lists `SHA256SUMS.txt`. The Windows files aren't code-signed yet, so SmartScreen may warn on first run; see [Code signing](docs/code-signing.md). Then install QEMU, or use the setup scripts below for that part, and create a VM: `yemu vm create ubuntu-clean` for Linux samples, `yemu vm create win11-clean --distro windows` for Windows ones (see [Windows 11 guests](#windows-11-guests)).

### Windows (from source)

```powershell
powershell -ExecutionPolicy Bypass -File scripts\setup_windows.ps1 -CreateVM ubuntu-clean
powershell -ExecutionPolicy Bypass -File scripts\setup_windows.ps1 -CreateVM win11-clean -Distro windows
```

The script:

1. Installs QEMU with winget if it's missing.
2. Checks **Windows Hypervisor Platform** (run it as admin to have the feature enabled for you).
3. Creates `.venv`, installs YEMU into it and runs `yemu doctor`.
4. With `-CreateVM`, it also builds the analysis VM (`-Distro windows` for a Windows 11 guest; Ubuntu by default).

To do the same by hand:

```powershell
winget install SoftwareFreedomConservancy.QEMU
# Admin PowerShell, then reboot:
Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -All
py -m venv .venv
.venv\Scripts\activate
pip install -e ".[gui,dev]"
yemu doctor
yemu vm create ubuntu-clean                     # Linux samples
yemu vm create win11-clean --distro windows     # Windows samples: newest Windows 11, about an hour
yemu gui
```

### Linux, including WSL2 (from source)

```bash
bash scripts/setup_linux.sh               # libvirt + desktop app + CLI
bash scripts/setup_linux.sh --qemu-only   # lighter: standalone QEMU backend + CLI
```

The script installs the apt packages, including the Qt runtime libraries, and adds you to the `libvirt` and `kvm` groups (log out and back in afterwards). It then creates `.venv` with system site-packages, which gives it the distro's libvirt bindings, and runs `pip install -e ".[linux,gui,dev]"`.

Inside **WSL2**, the script also:

- Turns on systemd in `/etc/wsl.conf`, because libvirtd needs it.
- Tells you if `/dev/kvm` is missing. To fix that, add the following to `%UserProfile%\.wslconfig` and run `wsl --shutdown`:
  ```ini
  [wsl2]
  nestedVirtualization=true
  ```
- Inside WSL2, WSLg shows the Linux build of the desktop app. On Windows you can also just run the native app.

## Where data goes

| What | Linux | Windows |
|---|---|---|
| Database, reports, captures, synced rules, logs | `~/.local/share/yemu/` | `%LOCALAPPDATA%\YEMU\` |
| Log file (rotated, 5 × 5 MB) | `~/.local/share/yemu/logs/yemu.log` | `%LOCALAPPDATA%\YEMU\logs\yemu.log` |
| Config file | `~/.config/yemu/config.toml` | `%LOCALAPPDATA%\YEMU\config.toml` |
| VM disks and base images | `/var/tmp/yemu-$USER/` (must be readable by QEMU; YEMU refuses it if another user owns it, and keeps it at mode 711) | `%LOCALAPPDATA%\YEMU\vms\` |
| `qemu` backend VMs (config, disk, console log) | `<VM storage>/qemu/<name>/` | same |
| Built-in rules (always loaded) | `yemu/rules/default.yar` | same |

`yemu paths` prints the real locations on your machine. Set `YEMU_HOME=<dir>` to keep everything in one folder (portable installs, tests). Set `YEMU_VM_DIR` to move VM storage.

## Configuration

```bash
yemu config --init    # writes a commented config.toml with the defaults
yemu config           # shows the effective settings
```

| Section | Keys |
|---|---|
| `[vm]` | `backend` (`auto`/`libvirt`/`qemu`/`mock`), `default_vm`, `default_snapshot`, `agent_timeout`, `presets` (software new VMs get; default `browser`, `pdf`, `archive`, and `office` can be added; see [Lived-in guests](#lived-in-guests)), `furnish` (default `true`: new VMs get an owner, documents, recent files and browser history) |
| `[qemu]` | `bin_dir` (where QEMU is installed, if not on PATH), `accel` (`auto`/`whpx`/`kvm`/`hvf`/`tcg`), `extra_args`, `disguise` (default `true`: the guest sees an ordinary PC's firmware, board, disk and (Windows guests on WHPX) processor names instead of QEMU's; see [Anti-evasion](#anti-evasion)) |
| `[network]` | `name`, `allow_internet` (lets samples run on a libvirt NAT network; QEMU's NAT is always refused), `fake_internet` (default `true`: every DNS name resolves to `203.0.113.1` and every TCP connection is answered inside the guest, so the report shows the domains, HTTP requests, TLS server names and raw connections the sample tried; needs `python3` and `nft` in the guest) |
| `[fakenet]` | What the fake internet answers; the desktop app's **Fake internet** page edits all of it. `answer_ip` and `unknown_names` (`fake`, or `nxdomain` so only listed names resolve), `dns_ttl`, `[[fakenet.dns_overrides]]` (`name` with wildcards, `ip`; an empty `ip` answers NXDOMAIN), `tcp_ports` (empty = every port), the default HTTP response (`http_status`, `http_content_type`, `http_headers`, `http_body`) and `[[fakenet.http_rules]]` (`host`/`path` wildcards, `status`, `content_type`, `body`; first match wins), `tls` (`decrypt`, the default: answer HTTPS with a certificate the guest trusts and log the request, see [HTTPS decryption](#https-decryption); `close`; or `hold`), `[[fakenet.banners]]` (`port`, `text` sent on connect, for SMTP/FTP-style protocols), `read_timeout`, `capture_bytes` (request payload kept in the log) and `max_log_mb`. Connections to any answer address count as the sample reaching out. Windows guests also have `unknown_ips` (a connection to a hard-coded address: `ask` in the desktop app, `answer` with the fake internet, or `fail`) and `relay_proxy` (`socks5://host:port`, `http://host:port` or `direct`: when set, the question also offers to send that one connection to the real internet through it; qemu backend only) |
| `[internet]` | The exits for [a run with the real internet](#real-internet-for-one-run): `tor_proxy` (your Tor's SOCKS address), `proxy` (`socks5://host:port` or `http://host:port`; `direct` is refused) and `vpn` (the name of your VPN's network adapter). Setting them gives no sample the internet: each run asks for it |
| `[analysis]` | `execution_wait` (most seconds a sample runs; logs are collected as soon as it exits; per sample with `yemu analyze --wait` or the Analyze page's **Run for**), `simulate_user` (default `true`: move and click the guest's mouse while the sample runs), `interactivity` (default `true`: open an email's attachments, follow links and open downloads, click through dialogs; see [Automated interactivity](#automated-interactivity)), `screenshot_interval` (default 5 seconds; 0 turns [screenshots](#screenshots) off) and `max_screenshots` (default 30), `timeout`, `parallel` (default 1: analyses of one VM at a time; see [Parallel analyses](#parallel-analyses)), `max_sample_mb`, `max_events`, `max_pcap_mb`, `disk_diff` (default `true`: compare the guest's files before and after the run; see [Disk changes](#disk-changes)), `isolate_parsers` (default `true`: the sample, guest logs and captures are parsed in a separate locked-down process; see the [threat model](docs/threat-model.md)), `parser_timeout` and `parser_memory_mb` (its limits), `run_as_root` (default `false`: samples run as the unprivileged `analyst`), `windows_defender` and `windows_defender_scan` (Windows guests: Defender's real-time protection, and whether it may scan the sample; both `false`, also on the Settings page and as `yemu analyze --defender on --defender-scan on`), `archive_passwords` (tried in order on a password-protected zip or 7z sample; default `infected`, `malware`, `virus`; see [Archives](#archives)), `guest_timezone` and `guest_locale` (the guest's time zone, an IANA name such as `Europe/Berlin`, and locale, such as `de-DE`, for every run; empty keeps the VM's own; per run with `yemu analyze --timezone --locale`), `reboot` and `reboot_wait` (Windows guests: restart Windows once after the sample's wait and watch `reboot_wait` seconds more, default 120; see [Restarting Windows](#restarting-windows)) |
| `[scoring]` | score weights and verdict thresholds |
| `[rules]` | `sources` (one `[[rules.sources]]` table per rule set, see [YARA rules](#yara-rules)), `auto_update`, `update_interval_days`, `max_download_mb` (per source) |
| `[url]` | Analyzing a URL: `proxy` (`socks5://host:port` or `http://host:port`; empty or `direct` fetches from this computer), `user_agent` (empty: a current Chrome), `max_redirects`, `max_mb`, `timeout`, `follow_downloads`. See [Analyzing a URL](#analyzing-a-url) |
| `[enrichment]` | `malwarebazaar`, `virustotal` (both off by default), `virustotal_key` (`YEMU_VIRUSTOTAL_KEY` overrides it), `virustotal_min_detections`, `timeout`. See [Online hash lookups](#online-hash-lookups-virustotal-malwarebazaar) |
| `[intel]` | `enabled`, `feeds` (`feodo`, `threatfox`, `urlhaus`), `auth_key` (abuse.ch Auth-Key for ThreatFox and URLhaus; `YEMU_ABUSECH_KEY` overrides it), `auto_update`, `update_interval_hours`, `max_download_mb`. See [Threat intelligence](#threat-intelligence-abusech) |
| `[memory]` | `enabled` (default `true`: runs when Volatility 3 is found), `volatility` (the `vol` program; empty finds it), `timeout` (seconds for all of Volatility's checks, default 900), `keep_dump` (default `false`), `symbols_index` (Linux kernel symbol index; empty: Abyss-W4tcher/volatility3-symbols). See [Memory forensics](#memory-forensics-volatility); `process_dumps` (default `true`: Linux guests, copy the sample's suspicious memory regions out, see [Process dumps](#process-dumps)); `cleanup` (`"auto"`, the default, deletes kept or left-over dumps older than `cleanup_days`, default 7; `"manual"` keeps them) |
| `[suricata]` | `enabled` (default `true`: runs when Suricata and its rules are found), `path` (the `suricata` program; empty: the PATH, then `C:\Program Files\Suricata`), `rules` (the folder with `suricata.rules`; empty: YEMU's own, filled by `yemu update suricata`), `timeout` (seconds per pass, default 300) and `memory_mb` (default 3072). See [Network signatures](#network-signatures-suricata) |
| `[sigma]` | `enabled` (default `true`: runs once `yemu update sigma` has fetched the rules). See [Sigma rules](#sigma-rules) |
| `[updates]` | `check_on_startup`, `include_prereleases`, `check_interval_hours` |
| `[ui]` | `theme` (`system`/`light`/`dark`), `accent` (`terracotta`/`deep-teal`/`violet`/`cyan`) |

You can also edit all of these on the desktop app's **Settings** page. If `config.toml` can't be parsed, or a value has the wrong type or an unknown choice (for example `timeout = "900"` or `backend = "qemuu"`), YEMU stops with a `Config error:` naming the file and the key instead of running on defaults; `yemu paths` and `yemu config --init --force` still work so you can find or reset the file.

## Updates

### YARA rules

YEMU's default rule source is **[YARA Forge](https://github.com/YARAHQ/yara-forge)**. It's a curated, deduplicated and quality-tested bundle built from about 40 actively maintained rule repositories, including Florian Roth's signature-base, Elastic and ReversingLabs, and it's republished every week.

| Package | Rules (Sept 2026) | Use it when |
|---|---|---|
| `core` (default) | ~5,100 | You want high-confidence detections and few false positives |
| `extended` | ~10,700 | You'd rather see more hits and don't mind triaging a few false positives |
| `full` | everything | You're researching or hunting and noise is acceptable |

You can sync several sources at once. Each `[[rules.sources]]` entry is either a YARA Forge package or any GitHub rule repository, and each one lands in its own rule set; all of them are loaded for every analysis. `ref` is optional and pins a release tag or commit.

```toml
[rules]
auto_update = true
update_interval_days = 7

[[rules.sources]]
source = "yara-forge"
package = "core"

[[rules.sources]]
source = "github-repo"
repo_url = "https://github.com/Neo23x0/signature-base"
branch = "master"
```

Older configs with a single `source`/`package`/`repo_url` under `[rules]` are read as one entry, and saving from Settings writes the new format. In the desktop app, **Settings → Updates** has the source list with **Add source** and **Remove**.

With `[rules].auto_update = true` (the default), the desktop app re-syncs in the background when any configured set has never been synced or is older than `update_interval_days` (7 by default). From the command line:

```bash
yemu sync-rules              # sync every configured source
yemu update rules            # sync if an update is due
yemu update rules --force    # sync now
yemu sync-rules --package extended                                        # one extra set, just this once
yemu sync-rules --repo https://github.com/<owner>/<repo> --branch main   # any GitHub rule repository
```

One failing source doesn't stop the others: its previous set stays in place, the failure is reported, and the command exits with 1. A full sync removes YEMU-managed sets that are no longer in `[rules].sources`, including one-off `--package`/`--repo` sets. Your own rules, in the **My rules** group or the `rules/custom` folder, are never touched.

To automate this on a server, schedule `yemu update rules` with cron or Task Scheduler.

### Threat intelligence (abuse.ch)

YEMU downloads lists of known-bad indicators from [abuse.ch](https://abuse.ch) and checks every analysis against them **on your computer**: nothing from an analysis is sent anywhere (unless you turn on the [online hash lookups](#online-hash-lookups-virustotal-malwarebazaar)). It matches the addresses the sample connected to, everything the fake internet saw (DNS names, HTTP URLs, TLS server names, the addresses it was asked for), and the sample's own SHA-256. A match is listed under **Why this verdict**, for example "The sample connected to 50.16.16.211:443, a known QakBot indicator (botnet C2) (Feodo Tracker, last seen 2026-03-12)", and adds to the score.

| List | What it holds | Key |
|---|---|---|
| Feodo Tracker | Botnet command-and-control IPs (Emotet, QakBot, ...) | None |
| ThreatFox | IPs, domains, URLs and payload hashes linked to malware | Free abuse.ch Auth-Key |
| URLhaus | URLs serving malware (matched as whole URLs, never by host, since many sit on shared hosting) | Free abuse.ch Auth-Key |

Get a key at [auth.abuse.ch](https://auth.abuse.ch) and enter it under **Settings → Threat intelligence**, or set `[intel].auth_key` (or `YEMU_ABUSECH_KEY`). The lists update every 24 hours by default. abuse.ch only serves indicators from roughly the last six months, and a match means "on a list", not proof: check the report's details before acting on it.

```bash
yemu intel update                       # download the lists now
yemu intel status                       # what's downloaded, and when
yemu intel lookup 50.16.16.211 evil.example <sha256>   # check indicators by hand
```

#### Online hash lookups (VirusTotal, MalwareBazaar)

**Off by default.** Turned on under **Settings → Online hash lookups** (or `[enrichment]`), YEMU sends the sample's SHA-256, and only that, to MalwareBazaar and/or VirusTotal while the sample runs. The file itself is never uploaded.

- MalwareBazaar uses the abuse.ch Auth-Key above. It only holds malware, so a hit counts as known malware.
- VirusTotal needs its own API key (`[enrichment].virustotal_key` or `YEMU_VIRUSTOTAL_KEY`). The sample counts as known malware once at least `virustotal_min_detections` engines flag it (5 by default); fewer are reported but not scored.

A hit scores like the sample's hash on an abuse.ch list (+70, or +15 for a validly signed sample) and is listed under **Why this verdict**, for example "The sample is known malware: trojan.mirai/gafgyt (51/70 engines) (VirusTotal, last seen 2026-12-10)". A miss ("VirusTotal has never seen the sample") is reported too. A lookup that fails (no network, refused key, used-up quota) is a warning in the log and never fails the analysis.

### YEMU itself

The desktop app checks GitHub for a newer release when it starts, at most once a day. You can turn this off under **Settings → Updates** or with `[updates].check_on_startup = false`. When there's a new version, a **Update to x.y.z** button appears in the sidebar:

| How YEMU is installed | What happens |
|---|---|
| Windows installer | **Download and install** fetches the new installer, verifies it against the release's signed `SHA256SUMS.txt`, closes YEMU and starts the installer. Your data is kept. |
| Portable zip | Downloads and verifies the new zip, then opens its folder. Unzip it over your current copy. |
| pip / source | Shows the `pip install --upgrade` command for the release wheel. |
| Linux bundle | Links to the new tarball. Re-run `install.sh`. |

On the command line, `yemu update` reports whether an app or rule update is available, and `yemu update app` downloads and verifies the new version. Nothing is downloaded or installed without you asking, and update checks contact only `api.github.com` and `github.com`.

## Preparing an analysis VM

The pipeline needs a VM that has **qemu-guest-agent** running and a snapshot named **`clean-baseline`**.

### Automated (recommended, on any host)

```bash
yemu vm create ubuntu-clean               # --distro fedora, --no-desktop, --ram 4096, --cpus 4, --disk 40
yemu vm create win11-clean --distro windows
yemu vm create win11-office --distro windows --presets browser,pdf,archive,office
yemu vm furnish ubuntu-clean              # presets and a lived-in look for a VM built before 0.9.54
yemu vm catalog                           # the base distros below
```

YEMU builds one VM per Linux family, from the most popular distro in each, and Windows 11 ([below](#windows-11-guests)). Ubuntu stays the default:

| `--distro` | Distro | Family | Installs samples of type |
|---|---|---|---|
| `ubuntu` (default) | Ubuntu 26.04 LTS | Debian | `.deb` |
| `fedora` | Fedora 44 | Red Hat | (ELF and scripts) |
| `arch` | Arch Linux | Arch | (ELF and scripts) |
| `opensuse` | openSUSE Tumbleweed | SUSE | (ELF and scripts) |
| `windows` | Windows 11 Enterprise 26H2 (90-day evaluation) | Windows | `.exe`, `.dll`, `.msi`, Office files, scripts, shortcuts, emails |

Every one gets an XFCE desktop that logs in by itself as `analyst`, so interactive sessions show a real desktop and a package's programs start in that session during an analysis. `--no-desktop` leaves it out, which makes the VM faster to build and boot.

The desktop app's **Prepare New VM** button runs the same flow:

1. Downloads the distro's cloud image. It's cached, so the next VM reuses it.
2. Builds a cloud-init seed. It creates the `analyst` account with no `sudo` (samples run as it; its random password is set later through the guest agent, so the seed holds none), turns off SSH password login, and installs `qemu-guest-agent`, `strace`, `bpftrace`, `tcpdump`, `yara` and the desktop. The guest logs the install to `/var/log/yemu-provision.log`, and YEMU stops with the failing step if one fails.
3. Boots the VM on a **NAT** network so the guest can install its tools (`yemu-provision` on libvirt, user-mode NAT on qemu).
4. Moves the VM onto the **isolated** analysis network: `malware-analysis` with no `<forward>` on libvirt, or `restrict=on` on qemu. Then it checks that the VM can no longer reach the internet.
5. Installs the [software presets](#lived-in-guests) and makes the guest look used, still on the NAT network.
6. Waits for the desktop to start, takes the `clean-baseline` snapshot and prints the `analyst` password. Interactive sessions set a fresh one each time.

#### Lived-in guests

Malware often checks whether a person uses the machine before it does anything: an empty Documents folder, no recent files, no browser history, a computer called `ubuntu-clean` or an account named after a sandbox all give a fresh VM away. So every new VM is furnished before its snapshot is taken:

- **An owner**: a made-up person and company, the same for the same VM name. Windows records them as the account's full name and the registered owner and organization, and the PC is renamed `DESKTOP-XXXXXXX` (Setup names it after the account, `ANALYST-...`); Linux guests get them as the account's full name and a hostname like `maria-thinkpad` instead of the VM's name.
- **Documents with a history**: spreadsheets, letters, meeting notes, invoices and a boarding pass in Documents, Downloads and the desktop, dated over the last months, and in the recent-files list (Windows' Recent folder, Linux's `recently-used.xbel`).
- **Browser history**: the guest's browser visits a handful of popular sites while the VM still has internet (Edge on Windows, Firefox on Linux). Like the provisioning downloads, those visits come from your computer's address. YEMU picks sites that don't redirect to a page for your location, so the history doesn't reveal where you are.
- **Software presets** (`--presets`, `[vm].presets`, or the **Software** row in Create VM): `browser` (Firefox), `pdf` (SumatraPDF on Windows, Atril on Linux), `archive` (7-Zip) and `office` (LibreOffice, which also opens Word and Excel files, so document lures open; Microsoft Office needs your own licence). The first three are the default. Linux guests get them from their distro's signed packages. Windows guests get the publishers' installers, each pinned by SHA-256 (checked weekly, like the other guest tools). `--presets none` installs none.

`--plain` (or unticking **Make it look used**) skips the owner, documents and history. `yemu vm furnish <name>` does all of this for a VM you already have: it starts the VM from its snapshot on the NAT network, furnishes it, moves it back onto the isolated network, checks it's isolated and takes the snapshot again.

Each run can also give the guest a time zone and locale (`yemu analyze --timezone Europe/Berlin --locale de-DE`, or `[analysis].guest_timezone` and `guest_locale`), for samples that only act in some countries. On Windows, the locale sets the analyst's formats and adds that keyboard language. On Linux, it sets the sample's `LANG`.

### Windows 11 guests

```bash
yemu vm create win11-clean --distro windows --ram 6144 --cpus 4   # --iso <your Windows 11 ISO> to skip the download
yemu vm create win11-25h2 --distro windows --windows-version 25H2 # an older build
```

YEMU downloads the newest Windows 11 Enterprise 90-day evaluation it knows, **26H2** (build 26300, about 8 GB, cached), checks its SHA-256 and installs it unattended. `--windows-version 25H2` or `24H2` installs an older build (7 GB and 5 GB); the desktop app's **Create VM** dialog has the same choice. Microsoft's Evaluation Center doesn't let scripts look for new builds, so each YEMU release pins the ones it knows, and a weekly check makes sure the links still work. This takes 30 to 90 minutes; `yemu vm start <name> --console` shows the progress. The install:

- bypasses the TPM, Secure Boot and RAM checks, creates a local `analyst` administrator with a random password that logs in by itself, and installs the virtio-win guest tools (the QEMU guest agent). On qemu the VM uses SATA and e1000e, which Windows supports without extra drivers.
- copies `Procmon64.exe`, `Sysmon64.exe` (installed with YEMU's configuration, `yemu/guest/sysmon.xml`) and `yara64.exe` (the same YARA version as the host, so it loads the host's compiled rules) into `C:\yemu-tools`, installs the Visual C++ runtime that YARA needs, and Python's embeddable build for the fake internet. Every one of these downloads (and virtio-win) is pinned to one version and its SHA-256: a file that doesn't match is refused. Microsoft replaces Process Monitor and Sysmon at the same URL, so when it ships a new one, Windows provisioning stops with a clear error until a YEMU update pins it (a weekly CI job watches for this).
- turns off Defender's scanning (and excludes every drive, in case Tamper Protection keeps it on) and Windows Update, and sets the boot policy so a VM powered off mid-run never stops at the recovery screen.
- runs `yemu/guest/windows-debloat.ps1` (skip it with `--keep-bloat`, or untick it in Create VM): removes consumer apps (Xbox, Teams, Copilot, Clipchamp, widgets...), turns off background services and maintenance tasks (search indexing, SysMain, telemetry, error reporting, Edge's updater), sets policies against telemetry, Edge preloading and OneDrive, and uninstalls OneDrive. The VM settles faster after boot and makes far less background traffic of its own. Edge, PowerShell, .NET and the print spooler stay, because samples expect them. Then it isolates the VM and takes `clean-baseline` like the Linux ones.
- on WHPX, uses a vendor-neutral x86-64-v2 CPU model with XSAVE/AVX/AES, and starts the VM again whenever Windows reboots: QEMU's WHPX support crashes on a guest-initiated reset, so Windows VMs run with `-no-reboot`.

#### Restarting Windows

Persistence only shows itself when Windows starts again: a Run key, a file in the startup folder or a logon task does nothing until the next logon. With `yemu analyze --reboot` (or **Restart Windows once** in Settings, `[analysis].reboot`), YEMU waits for the sample as usual, then:

1. stops Procmon, so its log is written out, and restarts Windows;
2. once the analyst has logged on again, starts a second Procmon log and the fake internet, and watches for `[analysis].reboot_wait` seconds (default 120);
3. follows that second log from what the sample left behind: the programs and scripts it wrote, and the programs named in the autostart registry values it set. A process whose command line names one of them counts as the sample's, even though Explorer or the task scheduler started it.

Anything that starts again is a strong finding, **Started again after the reboot: ...**, and its events join the rest of the report (their PIDs show as `r<pid>`, since Windows reuses the numbers). A restart the sample causes itself is followed the same way. On WHPX, QEMU exits when the guest restarts and YEMU starts it again; the packet capture carries on and is joined into one file. The run's time limit grows by the restart and the extra wait. Memory forensics and the in-guest memory scan look at the guest after the restart.

Defender is off for analyses by default, so it can't quarantine the sample before it runs. To see how a sample behaves against an active Defender, turn on **Defender real-time protection** and/or **Defender scans the sample** in Settings (or pass `--defender on --defender-scan on` to `yemu analyze`). YEMU then waits for Defender's service in the guest, applies the settings, and adds anything Defender detects to the report as a `Defender: <threat>` hit that counts towards the score. Windows' Tamper Protection is on in a fresh install, and only a person can turn it off, in Windows Security. While it's on, real-time protection stays on whatever YEMU asks, and YEMU warns you when that happens. Scanning can always be switched. To get real-time protection truly off, turn off Tamper Protection in the VM's console and take the snapshot again.

During an analysis the sample runs as `analyst` with a limited token, in the desktop session, through a one-off scheduled task, while Procmon records. Executables, DLLs (`rundll32 ,#1`), PowerShell, batch, JScript/VBScript, HTA and MSI files are each opened with their usual host. YEMU keeps only the sample's process tree from the Procmon log, and scores autostart registry keys and folders, LOLBins (`vssadmin`, `certutil`, `schtasks`...), browser and credential stores, and deletions outside temp folders. The fake internet works on Windows guests too, with one difference: Windows has no equivalent of nft to redirect traffic, so YEMU adds the fake addresses to the guest's network card, points its DNS at the fake server and listens on those addresses. Anything that looks up a name reaches it, and Procmon records the connection. When `tcp_ports` is empty Windows answers 43 ports malware commonly uses rather than every port. A Windows guest's clock is often hours off (it reads the hardware clock as local time), so YEMU measures the difference at the start of the run and corrects the fake internet's, Procmon's and Sysmon's times to the host's, which the firewall records and PCAP use.

Sysmon runs alongside Procmon:

- **Live**: while the sample runs, YEMU reads Sysmon's event log about once a second and shows the sample's processes in the progress log as they start, usually within a few seconds (the guest is busy then). Live events are a preview, not stored or scored.
- **What only Sysmon sees** goes into the report and the score: a thread started in a process that was running before the sample (code injection), lsass.exe opened (credential theft, decisive on its own), a process image replaced in memory (hollowing), DNS queries, and unsigned modules loaded. Procmon stays the record for processes, files and the registry.
- **Logging stopped**: a sample that reaches a full token can stop Sysmon or clear an event log. YEMU checks at the end of the run and reports it as a finding.
- VMs made before 0.9.40 get Sysmon at the start of each run (about 5 seconds), from the same pinned download.

A sample that connects to a hard-coded address skips DNS, so the fake internet never hears about it. YEMU watches Windows' firewall audit log during the run, which records every connection attempt along with the process that made it, including ones that fail. Each attempt is scored as a network connection. What happens next depends on `[fakenet].unknown_ips`:

- `ask` (the default): the desktop app asks you in a pop-up window, whichever page you're on, and while it waits the sample keeps retrying (or gives up):
  - **Fake answer**: the fake internet takes over that address and port.
  - **Real internet via proxy**: shown only when `relay_proxy` is set and the address is public.
  - **Let it fail**: the connection stays unanswered. This is also what happens if you close the window or don't answer within 60 seconds (it counts down).

  The CLI can't ask, so there `ask` acts like `fail` and prints a hint.
- `answer`: the fake internet takes every such address without asking.
- `fail`: those connections are left unanswered.

With the real internet, the VM stays isolated. The fake internet in the guest passes that one connection to YEMU on the host through a port QEMU forwards *into* the guest, and YEMU makes the outgoing connection through your proxy. YEMU connects only to addresses and ports you approved during that run, and only public ones, never the host or your LAN. Use a proxy or VPN you're happy for the sample's server to see, because that server will see its address. Every relayed connection is in the report, with the bytes sent each way.

The evaluation expires after 90 days, counted from the install: reverting to the snapshot doesn't reset it. Once it has run out, Windows shuts itself down every hour. YEMU remembers when it built each VM and warns in `yemu doctor`, `yemu vm list` and the VMs page when fewer than 14 days are left. Rebuild the VM then, or install from your own licensed ISO with `--iso` (YEMU doesn't warn about those). A VM built before 0.9.72 counts from the day its folder was made (QEMU backend; on Linux only where the file system keeps that date).

Other VM commands: `yemu vm list`, `yemu vm start <name> [--console]`, `yemu vm stop <name>` and `yemu vm delete <name> --yes`. On the qemu backend `--console` starts the VM in a window of QEMU's own. For a VM that's already running without one, use **Console** on the app's VMs page, which draws the screen itself; on Linux hosts `--console` also opens a VNC viewer on the VM's unix socket if one is installed.

### Manual

1. Create a VM in `virt-manager`, for example `ubuntu-clean`.
2. Inside the guest, install and enable the agent and the monitoring tools:
   ```bash
   sudo apt install -y qemu-guest-agent strace bpftrace tcpdump yara
   sudo systemctl enable --now qemu-guest-agent
   ```
3. Make sure the domain XML has the agent channel:
   ```xml
   <channel type='unix'>
     <target type='virtio' name='org.qemu.guest_agent.0'/>
   </channel>
   ```
4. Attach the VM to the `malware-analysis` network, then take the snapshot:
   ```bash
   virsh snapshot-create-as ubuntu-clean clean-baseline "Clean state for analysis"
   ```

## Usage

### Desktop app (Windows and Linux)

```bash
yemu gui              # or: python main.py, or the yemu-gui launcher
```

| Page | What it does |
|---|---|
| **Analyze** | Drag a file onto the drop zone (or click to browse; a zip or 7z is opened and you pick the file inside it to run, see [Archives](#archives)), or paste a URL and **Fetch** it (see [Analyzing a URL](#analyzing-a-url)), pick the VM and snapshot, set how long it may run, and optionally turn on PCAP or an [interactive session](#interactive-sessions). While it runs, a stage tracker (revert, inject, execute, memory scan, collect, score) shows progress, with two buttons: **Close and report** (orange) ends the sample's time now and goes on to collect and score, and **Stop and kill** (red) powers the VM off and discards the run, with no report. Below it, **Live analysis** shows the process tree, network connections, file and registry changes (reads are hidden until you tick **Show reads**), detections (YARA hits and the behaviour findings) and the score so far, as the run reports them, above the live log. The score so far leaves out capa, memory forensics and lookups, which come at the end. When it finishes, a result card shows the score and verdict. |
| **History** | Every analysis, with verdict counts, search by file name or ID, and a verdict filter. Press Enter in the search box to search inside every analysis (see [Search](#search)); a **Found** column shows what matched. Double-click a row or press Enter to open its report. **Delete** removes the selected analyses with their reports, captures and screenshots. |
| **Report** | Score gauge and verdict. Hashes and times. Counts of YARA hits, processes, file operations and network IOCs. **Why this verdict** lists every finding that added to the score. Tabs for the **process tree**, a process **graph** (processes, the files they dropped and the hosts they reached, with arrows for spawn, injection, file drop, running a dropped file and connections; click a node to see its events), **YARA** matches (with matched strings), **ATT&CK** (the MITRE ATT&CK techniques by tactic, keeping what the sample did in the run apart from what capa says its code could do), the **static** analysis of the file, its **capabilities** (capa, mapped to MITRE ATT&CK), a filterable **behaviour** timeline (files, processes, network and, for Windows samples, registry), the **files** the sample and the disk diff changed, **network** IOCs, **similar** earlier analyses, **screenshots** of the guest's screen while the sample ran, and raw JSON. Export to PDF, JSON, a one-file HTML report, a STIX 2.1 bundle or a MISP event. |
| **VMs** | Shows the backend and its acceleration, and each VM's state and snapshots. Create a VM (with live progress), start, stop, open its console, or delete it. |
| **YARA rules** | Built-in rules (read-only), your own rules and synced rule sets, in an editor with syntax highlighting. **Validate** compiles the rule, and saving also checks it. Synced sets are read-only, because each update replaces them. **Update now** re-syncs every configured source, and the panel shows each source's synced version and date. |
| **Fake internet** | Everything the in-guest fake internet answers: the answer address or NXDOMAIN, per-domain DNS answers, which ports to answer, the default HTTP response and host/path rules, TLS behaviour (decrypt HTTPS, or log the server name and close or hold), per-port banners (with SMTP, FTP, POP3, IMAP, SSH and IRC presets), timeouts and log limits. **Save** checks the settings first. |
| **Settings** | Backend, default VM and snapshot, timeouts, Windows Defender in the guest, [what opens each file type](#opening-files-with-your-own-program), QEMU folder and acceleration, the network-isolation override, theme and accent colour, YARA rule sources (**Add source**, **Remove**) and app updates, the abuse.ch threat-intelligence lists and Auth-Key, and the online hash lookups. Also shows where data is stored, **Run checks** runs `yemu doctor`, and **About** shows the version and licences. In a narrow window the cards stack in one column. |

Shortcuts: `Ctrl+O` opens a sample, `Ctrl+F` goes to the page's search box, and `Ctrl+1` to `Ctrl+6` switch pages. In History, `Enter` opens a report and `Del` deletes. The drop zone and the page list work from the keyboard too. If you quit during an analysis, YEMU asks first, then powers the VM off before it closes. The theme follows the system light/dark setting unless you set one in Settings, where you can also pick one of four accent colours. The app uses the bundled Inter and JetBrains Mono fonts (SIL Open Font License).

A finished run on an Ubuntu guest, in the dark and light themes:

![Analyze page after a run, dark theme](docs/screenshots/analyze-dark.png)
![Analyze page after a run, light theme](docs/screenshots/analyze-light.png)

The four accent colours (terracotta, deep teal, violet and cyan), each in light or dark:

![The Analyze page in each accent colour](docs/screenshots/accents.png)

![Fake internet page](docs/screenshots/fakenet.png)
![VMs page](docs/screenshots/vms.png)

#### Automated interactivity

Much malware needs a person: an email's attachment has to be opened, a link in a PDF followed, a download run, an installer clicked through. In an automatic run YEMU does that for the sample (`[analysis].interactivity = false` turns it off).

- **Before the run**, YEMU looks inside the sample on the host, in the locked-down parser process:
  - an email (`.eml`): its attachments, and the links in its text and HTML, also in emails attached to it;
  - a PDF: the links (`/URI` actions), in compressed streams too;
  - a Word, Excel or PowerPoint file (or an OpenDocument one): external links, remote templates included;
  - a picture: links in QR codes (with `zxing-cpp`, installed with YEMU on Python 3.11 and later);
  - an Internet shortcut (`.url`).
- Rewritten links are unwrapped to the address they stand for: Microsoft Safe Links, Proofpoint URLDefense (v2, v3), Google, Barracuda and Facebook redirects.
- **During the run**, the guest opens each stage a few seconds apart, as the recipient would: an email isn't run itself (there's no mail client); its attachments are opened with their default program. Each link is fetched: a page opens in the browser, and a file is saved with the mark of the web and opened. A `.ps1` is run the way **Run with PowerShell** does.
- **Windows guests** also get a stand-in at the keyboard: it presses **Next**, **Install**, **I agree**, **Run**, **Yes**, **Open**, **Enable Content** and the like in dialogs (never **Cancel**, **No** or **Delete**), and ticks licence-agreement boxes. For the run, an administrator's elevation goes through without a prompt (the secure desktop can't be clicked), Office runs macros, also in files from the internet, and SmartScreen is off (it can't reach its service from the isolated network, and holds each downloaded program for over a minute until it gives up; files keep their mark of the web, so the **Open File - Security Warning** still appears and is clicked); the snapshot is reverted afterwards.
- What's opened from the stages joins the sample's process tree and is scored like the sample: on Windows the stages are in a folder beside the sample (`<sample>.d`), so their programs' command lines name it; on Linux the opener runs under the tracer in place of the sample. The clicker itself isn't in the tree.
- On Windows, documents a browser or viewer shows (PDF, pictures, HTML, text) are opened from the analyst's **Downloads** folder instead, so the viewer (Edge, for a PDF) isn't scored as if it were the sample; YEMU follows their links itself, so the chain stays in the tree. Programs, scripts, shortcuts and Office files open from the stage folder. After the planned stages, what the browser downloads is moved to the stage folder and opened too (a page's link, an HTML attachment that builds a file).
- The report's **Interaction** tab, and the HTML and PDF reports, list the email's subject and sender, the attachments (with their SHA-256), the links (and what they were unwrapped from), and every step: what was opened, downloaded and clicked.
- Links go to the fake internet (`[fakenet]`) like the rest of the run's traffic, so a link only gets an answer the fake internet gives it (`[[fakenet.http_rules]]` can serve a file). CAPTCHAs aren't solved.
- On Linux guests, programs and scripts are run, and documents open with `xdg-open` when the guest has a desktop. There's no dialog clicker.

#### Opening files with your own program

**Open files with** in Settings (or `[[analysis.openers]]` in the config) picks the program that opens a file type in the guest. In an automatic run it takes the place of running the sample (Linux) or of its usual program (Windows: `cmd` for `.bat`, `wscript` for `.js`, and so on). Each row has the type (`.pdf`), the guest (`linux` or `windows`), the program and its arguments, where `{file}` is the sample's path, quoted by YEMU (left out, it goes at the end). The longest matching type wins (`.tar.gz` before `.gz`).

```toml
[[analysis.openers]]
ext = ".pdf"
os = "linux"
program = "evince"
args = "{file}"
```

The program runs as the sample would: as the unprivileged `analyst`, under the tracer, and on Windows inside the sample's process tree (its command line names the sample), so what it does is scored.

#### Interactive sessions

Tick **Interactive session** on the Analyze page to use the VM yourself while YEMU records the run as usual: fake internet, tracer, screenshots, memory dump, collection and score.

- The VM's screen opens inside the YEMU window, beside the live panels, with a fresh password for the `analyst` account shown in the log; the sample waits in its folder. **Start it yourself**: run it in a terminal, double-click it, or open it with something.
- Click into the screen to use the VM: the mouse and keyboard go to the guest until you click elsewhere (Tab too). **Ctrl+Alt+Del** sends that to the guest, for the Windows sign-in screen. While the screen is open, the sample and options column and the stage list make room for it.
- The screen is YEMU's own small VNC client (`yemu/core/rfb.py`, `yemu/gui/vm_screen.py`): QEMU's VNC server is on a unix socket only you can reach on Linux. On Windows it's on `127.0.0.1` with mutual TLS: certificates made for each start of the VM, without which nothing can connect (so outside VNC viewers can't either). libvirt VMs created from this version on have a VNC display that doesn't listen anywhere; libvirt hands YEMU the connection. Older ones with only SPICE open in `virt-viewer` as before. There's no clipboard sharing or file transfer.
- The session lasts until you end it, with no time limit: **Close and report** (orange) collects what was recorded and scores it, and **Stop and kill** (red) powers the VM off and keeps no report. The clock beside them shows how long it has run. **Run for** and `[analysis].timeout` don't apply.
- YEMU doesn't move the mouse while you have the VM.
- What counts on **Linux**:
  - The tracer follows every process started during the session, your shell included; the guest agent's own commands aren't followed.
  - What's scored: the processes that run or open the sample, or a file it dropped, and everything those start.
  - Everything else you did stays in the report as manual activity, and isn't scored.
  - The disk diff and the fake internet's log don't know which process made a change or a request, so what you do there counts too.
  - This needs the eBPF tracer: on a guest with only strace, the session records the disk, the fake internet and the PCAP.
- What counts on **Windows**: as in an automatic run, the processes whose command line names the sample (a double-click, **Open with**, `cmd /c`) and what they start.

### Command line (Linux and Windows)

```bash
yemu vm create ubuntu-clean                  # once
yemu analyze sample.bin                      # uses [vm] defaults from config
yemu analyze sample.bin --vm ubuntu-clean --snapshot clean-baseline --pcap
yemu analyze sample.bin --backend mock --json
yemu analyze a.exe b.exe c.exe --jobs 2         # two at a time (QEMU: the second runs on a clone)
yemu analyze slow.exe --wait 600                # let one sample run up to 10 minutes
yemu analyze sample.zip --member payload.exe    # one file from a zip or 7z ("infected" and co. are tried)
yemu analyze sample.7z --password s3cret        # a password that isn't in [analysis].archive_passwords
yemu analyze invoice.exe --timezone Europe/Berlin --locale de-DE   # a German office PC for this run
yemu analyze dropper.exe --reboot               # Windows: restart once and watch what starts at logon
yemu analyze https://example.com/invoice        # fetch a URL (redirects, the page's download) and run what it delivers
yemu reports                                  # recent analyses
yemu report 12                                # one analysis + events, as JSON
yemu export 12 --format html|stix|misp|json|pdf [-o FILE | -o -]   # default: the reports folder
yemu delete 12 13 --yes                       # with their reports, captures and screenshots
yemu similar 12 [--limit N] [--json]          # earlier analyses like this one
yemu search evil.example [--limit N] [--json] # every analysis with this domain, hash, IP, path, key, rule...
yemu list-vms
yemu update [check | rules [--force] | app]  # app + rule updates
yemu sync-rules [--package core|extended|full | --repo URL --branch BRANCH] [--ref TAG_OR_SHA]
yemu intel update | status | lookup <indicator>...   # abuse.ch lists, matched locally
yemu calibrate export <id> --expect clean | run [dir] [--search]   # scoring corpus (see Calibration)
yemu benchmark <manifest.json> [--out DIR] [--fresh | --rescore]   # detection rate on a labelled set (see Detection benchmark)
yemu paths | yemu config [--init] | yemu doctor
```

`yemu analyze` exit codes for scripts and pipelines:

| Code | Meaning |
|---|---|
| 0 | Done; verdict is `clean` or `suspicious` |
| 3 | Done; verdict is `malicious` |
| 4 | The analysis `failed` or hit its `timeout`; the verdict is based on partial results |
| 1 / 2 | It couldn't start (bad sample, no backend, database error) |

#### Archives

Malware is usually shared in password-protected archives, so you never have to unpack a sample on your own machine. Give YEMU the zip or 7z as it is:

- The passwords in `[analysis].archive_passwords` (`infected`, `malware`, `virus`) are tried in order. If none fits, the Analyze page asks for the password, and the CLI takes `--password`.
- Zip (including WinZip AES, which MalwareBazaar uses) and 7z (including encrypted file names) are supported.
- You pick the file to run: the Analyze page lists what's inside, largest first, and the CLI needs `--member` when there's more than one file.
- Only that file is unpacked, when the analysis starts. Listing and unpacking run in the locked-down parser process, like every other parser of the sample. The file goes into a private folder under `<data>/unpacked/` with a cleaned-up name (its extension kept, since Windows needs it), at most 256 MB, and it's deleted when the analysis ends.
- The report says where the sample came from: "Unpacked from: payload.exe from sample.zip (zip, SHA-256 ...)", in the header, the Static tab, and the HTML and PDF reports.

Office documents, JARs and APKs are zip files too. YEMU only unpacks a zip whose name ends in `.zip` (and any 7z), so those run as they are. `yemu analyze --no-unpack` runs an archive itself.

#### Screenshots

While the sample runs, YEMU takes a screenshot of the guest's screen every `[analysis].screenshot_interval` seconds (5 by default), and one more when the sample exits. The report's **Screenshots** tab shows them as a filmstrip, with the time after the sample started under each frame. Ransom notes, fake error messages and installer windows show up there even when the logs say little.

- The hypervisor draws each frame on the host from the guest's display (QEMU's `screendump`, or libvirt's screenshot), so the guest controls the pixels but not the file.
- A frame identical to the one before it isn't kept. At most `max_screenshots` (30) are taken per run, plus the last one. They're saved as PNGs in `<data>/captures/<id>-screens/`.
- The HTML export embeds up to 12 of them, spread over the run.
- Interactive sessions take them too. Set `screenshot_interval = 0` to turn them off.

![The Screenshots tab of a report: a harmless test script's window on the Ubuntu guest, in four frames](docs/screenshots/screenshots.png)

#### Analyzing a URL

Give `yemu analyze` a URL instead of a file (`yemu analyze https://...`), or paste one under the drop zone on the **Analyze** page and press **Fetch**. YEMU downloads it **from this computer**, through `[url].proxy` when you set one, so use a proxy or VPN when the site shouldn't see your address. Names are still looked up with this computer's DNS, even with a proxy (YEMU checks the address before it connects); use a VPN if the lookup must stay private too. A download may take at most 15 minutes. Then:

- It follows HTTP redirects, the `Refresh` header, and on a page a meta refresh, a script that sets `location`, or a download link (a file ending in `.exe`, `.zip`, `.js`, `.lnk` and so on). Up to `[url].max_redirects` steps; a loop stops it.
- The file at the end is analyzed like a dropped one: a zip or 7z is opened, and you pick the file to run. A page that leads to no download is analyzed itself: the HTML file is scanned and run like any sample, and its title, password fields and links to downloads are in the report.
- Every step is checked: a URL or redirect that points at a private or local address (`127.0.0.1`, `10.x`, `192.168.x`, a name that resolves to one) is refused, so a URL can't be used to reach the host or its network.
- The report shows where the sample came from in its header, and each step (address, HTTP status, how it was reached, the certificate, the page's title) on the Static tab and in the HTML and PDF reports. A page with a password field is noted as a possible phishing page. Every URL, domain and address in the chain is checked against the abuse.ch lists.
- The downloaded copy is deleted when the analysis ends (on the Analyze page, when you choose another sample).

#### Similar samples

Each report has a **Similar** tab (and `yemu similar <id>` on the command line) with the earlier analyses that look like this one, closest first, and why:

- **TLSH**, a fuzzy hash of the file (shown on the Static tab, in the same `T1...` form VirusTotal and MalwareBazaar show). A distance up to 30 means very close, up to 100 related. The same file run before is listed as such.
- **What they share:** YARA rules, domains, URLs and IP addresses contacted, indicators embedded in the file, the set of imported functions, and dropped files (by SHA-256).
- The guest OS's own traffic doesn't count: PCAP-only indicators, the distros' and Windows' update and time servers, and any value that most of your analyses have.

TLSH is computed in Python, about a second per MB (files over 32 MB get none), or by the `py-tlsh` module when it's installed (`pip install py-tlsh`, which needs a C++ compiler). Analyses from before this version are indexed the first time a report is compared with them; they have no TLSH, so they match on shared features only.

#### Search

`yemu search <query>`, or Enter in the History page's search box, finds every analysis on this machine that holds a value:

| Query | Matched as |
|---|---|
| an MD5, SHA-1 or SHA-256 | the sample, the archive it came in, a dropped file or a memory dump, exactly |
| a domain (`evil.example`) | the domain, its subdomains, and URLs on it |
| an IP address | an address contacted or embedded in the file, and URLs on it |
| an ATT&CK ID (`T1547`) | the technique and its sub-techniques, as seen in the run (not capa's possible ones) |
| anything else | a piece of any value: file paths, registry keys, command lines, URLs, file and process names, YARA, Sigma and Suricata rule names |

A prefix picks the kind: `hash:`, `filename:`, `domain:`, `ip:`, `url:`, `path:`, `registry:`, `cmdline:`, `attack:`, `yara:` or `signature:` (for example `registry:CurrentVersion\Run` or `yara:UPX`). Each analysis's values go into the database's `search_terms` table when it's saved; analyses from older versions are indexed the first time you search. Unlike the Similar tab, nothing is left out: the guest OS's own traffic is searchable too.

#### HTTPS decryption

With `[fakenet].tls = "decrypt"` (the default), the fake internet doesn't stop at the server name: it finishes the TLS handshake as the server the sample asked for and logs the request inside, the method, host, path, user agent and the start of the body, just as for plain HTTP. The report lists these as `HTTPS GET c2.example/gate.php`, URL indicators get `https://`, and the threat-intelligence lists are checked against the full URLs.

- Every run gets its own certificate authority, made on the host. The guest trusts it for that run only: in the system store (Debian/Ubuntu, Fedora, Arch and openSUSE each keep it elsewhere), Firefox's enterprise policy, and on Windows the machine's Root store. The snapshot revert removes it, and nothing of it is kept on the host. Checked on Ubuntu (curl, wget, Python) and Windows 11 (PowerShell's `Invoke-WebRequest`, including a POST body).
- The fake internet signs a certificate for each name the sample asks for, with the address as the name when it sends none.
- Programs that use the system's certificates accept it: curl, wget, Python's `urllib` and `ssl`, Edge and Chrome on Windows, PowerShell and .NET. Programs with a CA list of their own (Python `requests` and `certifi`, Node, Java) or a pinned certificate refuse it. The report then shows `certificate refused` with the reason, which says something about the sample too.
- `close` or `hold` (on the **Fake internet** page under TLS) only log the server name, as before.

#### Real internet for one run

Some malware does nothing without its real servers. A run can have the real internet, through **your own Tor, proxy or VPN**:

```
yemu analyze sample.exe --vm win11-clean --internet tor
```

or pick it under **Internet** on the Analyze page. It is off by default, chosen for one run at a time and never saved as a setting. The app asks you to confirm, and **Stop internet** cuts it off during the run. It needs the QEMU backend.

**This is live malware on the real internet.** It can download more malware, send out whatever is in the VM and abuse the sites it can reach, and its operators can see that it ran. The limits below make that smaller, not harmless. Check that your Tor, proxy or VPN provider and the law where you live allow it.

How it works: the analysis VM's only network card is a private cable to a second, throwaway VM, the gateway. The gateway has no way out either. It can only hand each connection to YEMU on your computer, which checks it and makes it through Tor, the proxy or the VPN:

- **Never your own address.** If the exit doesn't work, the sample isn't started. It's checked every 5 seconds during the run; when it fails, every open connection is closed and nothing new is allowed. For Tor, the Tor Project confirms first that it really is Tor. For a VPN, every connection is tied to the VPN's network adapter, so it fails when the VPN drops and never takes the normal way; before the run YEMU asks Cloudflare which address the internet sees through the VPN and through your normal connection, and refuses a VPN that shows your own. A proxy is checked the same way, so one on this computer that has no way out of its own is refused. If the gateway VM stops during the run, the internet is cut too.
- **Only public addresses.** Your computer, your network and private addresses are refused, also when a name leads to them.
- **Ports.** 80 and 443 are allowed. Mail, Windows file sharing, telnet, remote desktop and VNC are always refused. For others the app asks you, and the command line refuses them.
- **TCP only.** UDP (except DNS lookups, which YEMU makes over HTTPS through the exit), ping and IPv6 go nowhere.
- **Limits per run.** 60 connections a minute, 30 different addresses, 20 MB sent, 200 MB received. Past any of them the internet is cut for the rest of the run, and the report says so. At most 10 connections are open at once and 1 MB is sent per second; more has to wait, and more than 120 names looked up in a minute get no answer. Nothing gets out before the sample starts. The guest system's own updates and telemetry (Windows Update, Defender's definitions, Edge, apt, snap) get no answer, so they don't use up the limits; `refuse_names` in the config is that list. Anything else Windows or Ubuntu does by itself counts.

The report shows the exit, every name and connection asked for, whether it was allowed, and the bytes each way. HTTPS isn't decrypted in these runs. The sample starts about a minute later, because the gateway boots first (it uses 1 GB of memory).

Set the exits on the **Fake internet** page or in the config. Tor must already be running: the Tor service listens on port 9050, Tor Browser on 9150. A VPN must be connected, and it must carry internet traffic: Tailscale, for example, only does with an exit node. Give the name of its network adapter; the Fake internet page lists the ones that are connected, and `--internet vpn` without one names them.

```toml
[internet]
tor_proxy = "socks5://127.0.0.1:9050"
proxy = ""                # socks5://host:port or http://host:port
vpn = ""                  # the VPN's network adapter, e.g. "wg0" or "ProTUN" (Proton VPN)
```

#### Parallel analyses

One VM can run more than one analysis at a time on the QEMU backend. The first run uses the VM itself, as before. While it's busy, a second run (from `yemu analyze --jobs N`, another `yemu analyze` or the desktop app) gets a throwaway clone, `<vm>.clone<n>`: a qcow2 overlay on a read-only export of the `clean-baseline` snapshot, on the restricted network, with its own ports and folder. It's deleted when the run ends. `[analysis].parallel` (1 to 16) caps how many runs of one VM go at once; `--jobs` raises it for that command.

The snapshot is exported once, the first time a clone needs it (about as big as the VM's disk), and again only after the snapshot is retaken. Each clone needs the VM's RAM. Clones don't show in `yemu vm list`, and deleting a VM deletes any a killed run left behind. libvirt runs one analysis per VM at a time.

#### Exports

- **HTML**: one file with no scripts and nothing loaded from elsewhere (a strict Content-Security-Policy), safe to attach to a ticket.
- **STIX 2.1**: a bundle with the sample (`file`), a `malware-analysis` (result, times, everything it touched), a `note` with the reasons, and, when the verdict isn't clean, `indicator`s for the addresses, names and URLs the sample used and the hashes of the sample and its dropped programs. Exporting the same analysis twice gives the same ids. It passes the OASIS `stix2-validator --strict`.
- **MISP**: an unpublished, organisation-only event (import it with *Add event from JSON* or the API): a `file` object for the sample, network attributes with `to_ids` set when the verdict isn't clean, dropped programs, YARA rules and the reasons.

Only what the sample's own processes used becomes an indicator: PCAP-only traffic can be the guest OS's, and the fake internet's addresses aren't real. A fake-internet name with no process (Windows) counts when the sample's command lines contain it. URLs and IPs only written in the file are included but never marked for detection.

#### Anti-evasion

Some malware checks whether it's in a sandbox and does nothing if it is. YEMU makes the common checks harder to pass:

- **Hardware names** (QEMU backend, `[qemu].disguise`): the firmware, system, board, chassis, processor and memory (SMBIOS) report an ordinary office PC with a serial that stays the same for each VM, the ACPI tables don't say `BOCHS`, and Windows guests' disk isn't `QEMU HARDDISK` (nor, on VMs created from 0.9.69, their DVD drive `QEMU DVD-ROM`).
- **Hardware a PC has**: QEMU describes a dozen pieces of hardware where a PC lists 50 or more, so Windows shows no fan, caches, ports, slots or sensors. A disguised VM also gets a desktop's caches, port connectors, slots, voltage, temperature and current probes, fans and onboard devices (`yemu/core/smbios.py`). New Windows VMs get a 128 GB disk, since samples take one under 80 GB for a VM. The disk is thin, so it only takes the space the guest writes. On WHPX, a Windows guest's processor has your own PC's vendor and model name instead of `QEMU Virtual CPU`, and its hypervisor bit is off. VMs created from 0.9.14 on also get an Intel network card address instead of QEMU's `52:54:00:...`. Existing VMs keep theirs, because a Linux guest's network configuration is tied to it.
- **A user**: the mouse moves around the screen while the sample runs, with a click about every 2 seconds and a double-click about every 3, in the middle of the screen (`[analysis].simulate_user`), for samples that wait for input before doing anything. Dialogs are clicked through, with the pointer on the button pressed, and lures followed (see [Automated interactivity](#automated-interactivity)).
- **Time**: samples that sleep before acting can be given longer, per sample (`--wait`, **Run for**).
- **No debugger**: Linux samples are traced with eBPF, so `TracerPid` is 0 and `ptrace(PTRACE_TRACEME)` works (see "Syscall tracing (eBPF)").
- **Someone's computer**: an owner, dated documents, recent files, browser history and common software (see [Lived-in guests](#lived-in-guests)), and a time zone and locale per run.

What a determined sample can still see: Linux guests use virtio disks and network cards (vendor Red Hat), the CPU reports a hypervisor (Windows guests on WHPX still show its vendor, `Microsoft Hv`, and the extra time some instructions take), the tracer (bpftrace, or strace) is in the process list, the account is called `analyst`, and a Windows guest booted for each run has only been up for a minute or two.

Measured on a Windows 11 guest under WHPX: pafish as a sample in a full analysis, al-khaser (whose results are only in its own log) the same way by hand, in the analyst's session with the simulated user moving and clicking:

| Tool | Checks | Detected before 0.9.69 | Detected now |
|---|---|---|---|
| [pafish](https://github.com/a0rtega/pafish) 0.6 | about 50 | 6 | 3 |
| [al-khaser](https://github.com/ayoubfaouzi/al-khaser) 1.1.0 (its VM, sandbox, analysis-tool and timing checks) | 286 | 30 | 16 |

What's left, and why it stays:

- **The hypervisor** (pafish 2, al-khaser 3): the hypervisor's vendor (`Microsoft Hv`, from `cpuid` 0x40000000), the time an instruction that exits to the hypervisor takes, and Hyper-V's global objects. WHPX answers these itself, below QEMU; hiding them needs a different hypervisor or a patched QEMU.
- **Uptime under 12 minutes** (pafish 1): Windows boots for each run, because WHPX can't save a running guest's memory. On KVM, a memory snapshot keeps the uptime it was saved with.
- **The guest agent and drivers YEMU needs** (al-khaser 8): `qemu-ga.exe` and its folder, the virtio serial and balloon drivers and their folder, and their PCI vendors (1AF4, 1B36). The agent is how YEMU runs and watches the sample; renaming it wouldn't hide the drivers.
- **QEMU's firmware configuration device in the ACPI tables** (al-khaser 2): QEMU always describes it (`FWCF`, `QEMU0002`), and the firmware needs it to boot.
- **Thermal zones** (al-khaser 1): those come from ACPI, which QEMU doesn't let you add to without a custom table.
- **Disk size and the install drive** (al-khaser 2 on win11-clean): fixed for Windows VMs created from 0.9.69, which have a 128 GB disk and never had a `QEMU DVD-ROM`. Older VMs keep theirs.

Each analysis ends with a **status**: `completed`, `failed` (the VM couldn't be prepared safely), or `timeout` (older versions' unmonitored interactive sessions show `manual`). If YEMU was killed mid-run, or you pressed **Stop and kill**, the status is `interrupted`.

## Privacy

YEMU collects nothing about you: no account, no telemetry, no analytics, and it never uploads samples, reports or analysis results. It only connects to other systems for these features, and each can be turned off:

| Connection | What for | Default | Turn off |
|---|---|---|---|
| GitHub (api.github.com) | checking for a newer YEMU release | on | Settings → Updates, `[updates].check_on_startup = false`, or `YEMU_NO_UPDATE_CHECK=1` |
| GitHub (YARA Forge, capa rules, rule repositories) | downloading YARA and capa rules | on | `[rules].auto_update = false` |
| abuse.ch | downloading lists of known-bad addresses and hashes, matched on your machine | on | `[intel].auto_update = false` (or `[intel].enabled = false`) |
| MalwareBazaar, VirusTotal | looking up the sample's SHA-256 (never the file) | **off** | leave `[enrichment].malwarebazaar` and `virustotal` false |
| Your Tor, proxy or VPN | a run you start with the real internet: the sample's own traffic, DNS lookups (Cloudflare, over HTTPS) and, for Tor, a check with check.torproject.org. For a VPN or a proxy, the check also asks Cloudflare (1.1.1.1) for your normal address, to compare | **off** | don't pass `--internet` or pick it on the Analyze page |
| A proxy you choose | the real-internet relay, only for connections you approve | **off** | leave `[fakenet].relay_proxy` empty |
| GitHub (Abyss-W4tcher/volatility3-symbols), Microsoft's symbol server | Volatility's symbols for the guest's kernel, once per kernel (Linux) or kernel build (Windows); only with Volatility installed | on | `[memory].enabled = false` |
| The URL you analyze (through `[url].proxy` if set) | fetching it and what it redirects to | when asked | don't analyze URLs |
| VM image and tool publishers (Ubuntu, Fedora, Microsoft, Sysinternals, python.org, GitHub) | only when you create an analysis VM | when asked | don't create VMs, or use your own images |

The Windows installer shows this before it installs and has a checkbox for each of the first three. Your choices go to `install-defaults.toml` next to the program, as starting values for every user of that install; each user's own `config.toml` (and **Settings**) overrides them. For a silent install, `/MERGETASKS="!updatecheck,!rulesupdate,!intelupdate"` turns all three off.

## Safety

Read [docs/threat-model.md](docs/threat-model.md) before analysing real malware. It covers what YEMU protects, the trust boundaries between host and guest, and the risks you still have to manage, such as hypervisor escapes, host-side parsers and evasion. To report a vulnerability, see [SECURITY.md](SECURITY.md).

The most important points:


- **The analysis network is offline by default.** Before every run, YEMU checks the VM's interfaces. If any interface can reach the host LAN or the internet, the run stops before the sample starts. On libvirt that means a NAT or routed network, or a bridge/direct interface. On qemu it means user-mode networking without `restrict=on`. To deliberately give samples internet access, attach the VM to a libvirt NAT network yourself and set `allow_internet = true` under `[network]` in the config. QEMU's user-mode NAT is always refused, because it also reaches the host's loopback.
  ```bash
  virsh net-dumpxml malware-analysis   # an isolated network has no <forward> element
  ```
- VMs made by the old `prepare_vm.sh` script (removed) used a NAT network and the fixed password `analysis-password`. Rebuild them with `yemu vm create` or **Create VM** on the VMs page.
- Guest SSH password login is disabled. YEMU talks to the guest only through qemu-guest-agent. Treat the guest as untrusted and never bridge it to your LAN.
- **A sample never runs on a dirty VM.** If the snapshot revert, the boot, the guest agent or the injection fails, the analysis is marked `failed` before anything executes.
- **Every run has hard limits**, set under `[analysis]` in the config:

  | Setting | Default | What it does |
  |---|---|---|
  | `timeout` | 900 s | After this, the analysis stops and the VM is powered off |
  | `max_sample_mb` | 0 (no limit) | Larger samples are refused. With no limit YEMU still checks the VM has room for the sample plus 512 MB before copying it. YARA maps the file instead of reading it, so the sample's size doesn't count against `parser_memory_mb` |
  | `max_events` | 20000 | Behaviour events stored per analysis |
  | `max_pcap_mb` | 200 | Larger captures aren't copied back to the host |

  The VM is always powered off at the end, even after a crash.
- **Guest output is treated as hostile.** Each run uses a random working folder in the guest (`/tmp/yemu-<random>`). All guest commands are shell-quoted. File names read back from the guest are checked against a strict pattern. The in-guest memory scan only looks at the sample's own processes.
- **YARA rule sync is pinned and sandboxed.**
  - The version is resolved to an exact YARA Forge release tag or git commit and recorded in the manifest. To pin one, set `[rules].ref`.
  - Downloads (`max_download_mb`) and individual rule files are size-capped.
  - Archive paths can't escape the rules folder.
  - Every rule must compile, and can't `include` other files.
  - The new rule set replaces the old one atomically.
- **App updates are signature-checked.** The release's `SHA256SUMS.txt` is signed with YEMU's Ed25519 release key (`SHA256SUMS.txt.sig`), and the app refuses a download unless that signature and the file's checksum both match. Someone who takes over the GitHub release page can't swap in a different installer, or offer an older one as new. Windows Authenticode signing is ready in the release workflow and turns on once YEMU is accepted by the SignPath Foundation ([Code signing](docs/code-signing.md)).
- **Programs are found on PATH only.** YEMU never starts a QEMU, Volatility or Suricata lying in the folder you run it from, which may be the folder your samples are in. `[memory].volatility` and `[suricata].path` take a name on PATH or a full path.
- **What a sample names stays text.** File names, command lines and URLs from a sample are never drawn as HTML in the app, and `yemu` shows control characters in them as `\x1b` on a terminal instead of obeying them.
- Always analyse from a reverted snapshot. The pipeline reverts automatically, and powers the VM off after every run, interactive sessions included.

## Development

```bash
pip install -e ".[gui,dev]" ruff mypy
ruff check yemu tests && ruff format --check yemu tests && mypy --platform linux && mypy --platform win32 && pytest -q
python scripts/build.py [--installer]   # wheel, sdist, PyInstaller bundle (+ Windows installer), smoke-tested
```

Tests live in `tests/`. CI (`.github/workflows/tests.yml`) runs lint and type checks, then runs the tests on Ubuntu and Windows with Python 3.10 and 3.12. Pushing a `vX.Y.Z` tag builds and publishes a release (`.github/workflows/release.yml`). See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines. None of them need a real VM, and they never write to your real data folders, because each test gets its own `YEMU_HOME`.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `Failed to connect socket to '/var/run/libvirt/libvirt-sock': Permission denied` | Add yourself to the `libvirt` and `kvm` groups and log in again. The app falls back to `qemu:///session` automatically. |
| `virt-copy-in` / libguestfs: `cannot access /boot/vmlinuz` | `sudo chmod +r /boot/vmlinuz-*`. The app already sets `LIBGUESTFS_BACKEND=direct`. |
| "VM not found" | Check `virsh list --all`. The name must match exactly. |
| Guest agent timeout | Check that the agent channel exists in the domain XML and that `systemctl status qemu-guest-agent` shows it running in the guest. |
| `malware-analysis` network missing | The app tries to create it. To create it manually, use `virsh net-define <xml>`, then `virsh net-start malware-analysis` and `virsh net-autostart malware-analysis`. |
| `yemu gui` says PySide6 is missing | `pip install -e ".[gui]"`. On Linux, also install `libegl1 libxkbcommon-x11-0 libxcb-cursor0` (the setup script does this). |
| App shows "Mock Mode" | No backend is available. Run `yemu doctor`: it checks QEMU, acceleration, libvirt and your groups. |
| Windows: `doctor` reports `tcg` instead of `whpx` | Enable **Windows Hypervisor Platform** (see Installation) and reboot. TCG works, but it's slow. |
| Windows: QEMU exits with `WHPX: Unexpected VP exit code 4` | Don't force a CPU model. Remove `-cpu` from `[qemu].extra_args`. YEMU already uses the default CPU model under WHPX. |
| Windows: a zipped sample fails with `[Errno 22] Invalid argument`, or `yemu benchmark` shows many failed Windows samples | Defender on your computer deleted the sample as soon as YEMU unpacked it. In an administrator PowerShell: `Add-MpPreference -ExclusionPath "$env:LOCALAPPDATA\YEMU\unpacked","$env:LOCALAPPDATA\YEMU\captures"`. Those two folders are then not scanned; samples stay in their archives everywhere else. |
| An analysis shows `failed` | The report's banner and `yemu report <id>` show the reason, for example a missing snapshot or an agent that didn't answer. `yemu.log` has the full trace. |
| Database upgrade | YEMU migrates its SQLite schema automatically when it starts (`PRAGMA user_version`). Older databases are upgraded in place. |
| qemu backend: guest agent timeout during `vm create` | Look at `<VM storage>/qemu/<name>/console.log` to follow cloud-init, and at `qemu.log` for QEMU errors. |

## Project layout

```
yemu/
  app.py             desktop app launcher
  gui/               PySide6 app: main window, theme, widgets, assets/ (logo, icons, fonts), pages/ (analyze, history, report, vms, rules, fakenet, settings)
  cli.py             `yemu` command-line interface
  paths.py           per-user data/config/cache locations
  config.py          config.toml loading and defaults
  core/              pipeline, VM backends (libvirt, qemu, mock), guest agent, YARA, parsing, scoring, provisioning
  storage/           SQLite access layer and report writer
  rules/default.yar  built-in YARA rules
  guest/             runs inside the VM: fake internet, eBPF tracer, Windows unattended install and debloat script
packaging/                 PyInstaller spec, Windows installer (Inno Setup), Linux .desktop + install.sh
scripts/build.py           builds release artifacts
scripts/setup_windows.ps1  one-shot Windows setup (QEMU, WHPX check, venv)
scripts/setup_linux.sh     one-shot Linux / WSL2 setup
tests/               pytest suites
main.py              compatibility launcher for the GUI
docs/threat-model.md       what YEMU defends against and what it doesn't
docs/code-signing.md       how Windows code signing turns on (SignPath)
docs/screenshots/          the pictures in this README
docs/brand/                the YEMU logo for documents (the app's copies are in yemu/gui/assets/)
```

## License

YEMU is licensed under the [Apache License 2.0](LICENSE). Copyright 2026 Armaan Guha; see [NOTICE](NOTICE). The app bundles the Inter and JetBrains Mono fonts under the SIL Open Font License 1.1.

The logo is an emu (the "EMU" in YEMU) whose Y-shaped head is the "Y". Use the files in `docs/brand/` as they are: ink on light backgrounds, sand on dark ones, not recoloured or stretched.

The planned next steps are in [ROADMAP.md](ROADMAP.md).
