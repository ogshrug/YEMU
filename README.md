<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/yemu-logo-horizontal-sand.svg">
    <img src="docs/brand/yemu-logo-horizontal-ink.svg" alt="YEMU" width="300">
  </picture>
</h1>

<p align="center">YARA + QEMU malware identifier</p>

YEMU runs a suspicious file in a virtual machine on your own computer and writes down what the file does. You get a report, a score from 0 to 100 and a verdict. It works on Linux and Windows, as a desktop app or from the command line with `yemu`.

![YEMU report for a Windows 11 sample: score 100, malicious, with the findings behind the verdict and the process tree](docs/screenshots/report.png)

> [!WARNING]
> YEMU runs real malware. Use a computer you can afford to lose, and read the [threat model](docs/threat-model.md) and [Safety](#safety) before your first file. YEMU keeps the VM off your network and switches it off after every run, but malware can escape a VM.

The same docs are on [yemu.armaanguha.com](https://yemu.armaanguha.com/docs/), one page per topic.

## How it works

```text
 sample ──► static YARA scan + ELF/PE analysis (host, locked-down worker)
        │
        ├─► revert VM to "clean-baseline" snapshot ─► start VM ─► wait for qemu-guest-agent
        │
        ├─► inject sample into the guest ─► run as `analyst` under eBPF or strace (Linux)
        │                                   or Procmon and Sysmon (Windows), + PCAP
        │
        ├─► dump the guest's RAM (Volatility reads it on the host while the run goes on),
        │   in-guest YARA scan of the sample's live processes
        │
        ├─► collect eBPF / strace / Procmon / Sysmon logs, PCAP ─► parse behaviour & network IOCs
        │
        ├─► disk diff (file list before vs after) ─► copy out dropped programs
        │                                           ─► YARA + intel hash lookup
        │
        └─► threat score + verdict ─► SQLite + JSON report ─► stop VM
                                     (export: HTML, STIX 2.1, MISP)
```

Every run starts from the clean snapshot. If YEMU can't go back to it, or the VM doesn't boot or answer, the run is marked `failed` and the sample is never started. The VM is switched off at the end, even if something crashed along the way.

Where each part lives in the code:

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
| JSON and PDF reports | `yemu/core/export.py`, `yemu/core/report_generator.py` |
| HTML, STIX 2.1 and MISP export | `yemu/core/export.py` |
| Per-user paths and settings | `yemu/paths.py`, `yemu/config.py` |
| CLI and desktop app | `yemu/cli.py`, `yemu/gui/` (PySide6) |
| Normalized report model (shared by the GUI, CLI and PDF) | `yemu/core/report_model.py` |

### Scoring

Every analysis gets a score from 0 to 100 and one of three verdicts:

| Score | Verdict |
|---|---|
| Under 30 | **clean** |
| 30 to 69 | **suspicious** |
| 70 or more | **malicious** |

`clean` means YEMU saw nothing suspicious. The file could still be dangerous. See [Evasion in the threat model](docs/threat-model.md#residual-risks-what-the-analyst-must-manage).

##### What is scored

Only the sample and what it started are scored. The guest's own background traffic is in the report, but it doesn't count.

| Finding | Points |
|---|---|
| A YARA rule matched, in the file or in memory | Up to +80. It depends on how sure the best rule is (its `score`, 0 to 100): a rule rated 90 gives +65 and one rated 30 gives +7. Rules without a rating count as 75, which gives +45. You get +10 more if over 3 rules rated 50 or higher matched. YEMU's own loose rules are rated 10 to 75 and don't count when they match in memory |
| It connected to a public IP address | +15 |
| It did something suspicious: read sensitive files (`/etc/shadow`, SSH keys, browser logins), used a downloader, interpreter or system tool (`curl`, `wget`, `nc`, `python`, `bitsadmin`, `rundll32` and others, once per tool), opened a shell, or deleted files it didn't make | +5 each, max +20 |
| It set itself to start again: cron, systemd, init scripts, shell profiles, `ld.so.preload`, `authorized_keys`, Run keys, the Startup folder, scheduled tasks or services | +20 |
| It copied itself somewhere under another name (unless it's validly signed), ran a program straight from memory, tried four or more autostart places it has no rights to, or went to Dropbox, Pastebin or a similar site for a file somebody shared there | +45 each, or +60 for a program from memory that poses as a system one |
| It did two things that normal programs rarely combine: downloaded a file and ran it, dropped a hidden file and ran it, downloaded or hid a file and set up autostart, piped a download into a shell, or collected data in a hidden file and uploaded it. Deleting itself, wiping the shell history and running a script straight from a URL (`regsvr32 /i:http`, `mshta http`), running an AutoIt script it brought along, starting copies of itself over and over, looking for a server on both Telegram and Steam, going through a list of six or more servers, asking several services for its own public address, logging in to an IRC server as bots do, and quitting within seconds after looking for a sandbox count here too | +45 each |
| It did something that's enough on its own: opened a reverse shell, read credentials or browser data and then connected out, planted an SSH key, deleted many of the user's files, replaced files with encrypted copies, or ran under the name of a kernel thread or system program (`[kworker/0:2]`, `/usr/sbin/sshd`) | +60 each |
| It contacted an address on an abuse.ch list ([Threat intelligence](#threat-intelligence-abusech)) | +60 |
| Its SHA-256 is on an abuse.ch list | +70 |
| Its SHA-256 is on a list, but the file is validly signed (checked on Windows guests). Criminals sometimes ship real tools like PuTTY next to their malware, so this alone doesn't make it malware. A listed file it installs isn't counted at all if the same publisher signed that too | +15 instead |
| The file itself looks odd: an ELF without section headers or packed with UPX, a PE that starts outside its sections, or imports for running code in another process | +15 each, max +30 |
| It carries a signature that was made for another file: copied from it, or the file was changed after signing | +35 |
| It has injected or unpacked code in memory ([Memory forensics](#memory-forensics-volatility)). On Windows only a whole PE file counts, because .NET and others keep such memory too | +35 |
| Memory forensics found a hidden process or a hooked system call, which means a rootkit | +60 |
| The settings of a known malware family were decoded from the sample, a dropped file or a memory dump ([Malware configurations](#malware-configurations)) | +70 |
| A [Sigma](#sigma-rules) rule rated high or critical matched | +30, once |
| [Suricata](#network-signatures-suricata) raised an alert of severity 1, not counting ET Open's `INFO`, `POLICY` and `HUNTING` rules | +15, once |

Addresses written in the file are looked up too, so a known C2 server counts even if the sample never got to contact it.

If a Windows file has a valid publisher signature, going online, setting up autostart and other small signs add at most 25 points together, and downloading a file to run or autostart it, or contacting many servers, adds nothing. Real installers and updaters do all of that. A YARA match in a program the same publisher signed counts as a rule rated 50 at most. Everything else counts in full, because malware is sometimes signed too.

##### What is never scored

Installing a package with `apt` or `dpkg` does a lot by itself, so that isn't scored. Neither is `sudo` checking a password, the guest's own DNS, a browser using its own profile, an installer clearing old packages from Windows' package cache, or the sample deleting files it made.

##### Weights and thresholds

The score stops at 100. If you disagree with a weight or a threshold, change it in the [`[scoring]`](#configuration) section of the config. Each analysis keeps the weights it was scored with.

#### Calibration

The default weights are tuned on 127 real analyses, which are in the YEMU repo under `tests/corpus`. They're a mix of ordinary installers (Zoom, Firefox, Git, 7-Zip and so on), harmless scripts, imitations of common malware tricks, and 70 runs from the [detection benchmark](#detection-benchmark), which has real malware in it. A test checks that every one still gets the verdict it should.

We left out 10 malware runs because their trace shows nothing. The sample had noticed the VM, or needed something it didn't get, so no weights could have caught it.

Another 40 runs are kept apart in `tests/corpus/heldout` and never used for tuning, so they show how the weights do on files they haven't seen. They get 38 of 40 right: all 20 benign files are clean, and 18 of 20 malware samples are suspicious or malicious. Don't pass that folder to `--search`.

```bash
yemu calibrate export 42 --expect clean --name my-installer   # add an analysis to a corpus
yemu calibrate run                     # score a corpus (default: <data>/corpus) with your [scoring] weights
yemu calibrate run tests/corpus/heldout    # how the weights do on runs they weren't tuned on
yemu calibrate run tests/corpus --search   # try weight sets and show the ones with the fewest wrong verdicts
```

When an update changes the default weights, yours change too, except for the ones you set yourself.

#### Detection benchmark

`yemu benchmark` tells you how often YEMU is right on real files. You give it a list of files and the verdict each one should get. It runs them one at a time and writes a table of the results.

```bash
yemu benchmark set.json                 # results in <data>/benchmark/set/results.md and results.json
yemu benchmark set.json --fresh         # run every file again (default: only those not done yet)
yemu benchmark set.json --rescore       # score the finished runs again with the current weights (runs nothing)
```

The list is a JSON file like the one below. For each file it has the SHA-256, the verdict you expect (one or several of `clean`, `suspicious` and `malicious`) and the family. YEMU looks in `samples_dir` for `<sha256>.zip`, `<sha256>.7z` or `<sha256>`, which is how MalwareBazaar names its downloads, or for the name in `file`. The file that runs must have the SHA-256 you listed.

You can set `vm`, `snapshot` and `wait` for one file or for the whole list, and `password` and `member` for one file. Without `wait`, each file runs for up to 120 seconds, whatever your config says.

```json
{"samples_dir": "samples", "wait": 120,
 "samples": [{"sha256": "<64 hex digits>", "expect": "malicious", "family": "Mirai", "vm": "ubuntu-clean"},
             {"sha256": "<64 hex digits>", "file": "7z2408-x64.exe", "expect": "clean", "family": "benign", "vm": "win11"}]}
```

The results show how much malware was caught, how many benign files were wrongly flagged, which files YEMU got wrong and how long a verdict took on average. Runs that failed or timed out are left out, and tried again next time.

The results also say what they were measured with: the YEMU version, how long files ran, and which of capa, memory forensics, Suricata and Sigma were used or failed. YEMU warns you before it starts if files run for under a minute or one of those is missing, because the numbers would come out too low.

Results are saved after each file, so you can stop a long benchmark and carry on later. After you change `[scoring]`, `--rescore` scores the finished runs again in seconds and marks each verdict that changed.

Don't put lists or results that name real samples in the repository. To try it out safely, use `tests/corpus/benchmark/mock-manifest.json`, which runs harmless scripts on the mock backend.

#### Disk changes

YEMU lists the guest's files before the run and again after it, then compares the two. This catches changes made by processes the trace doesn't follow, such as services and scheduled tasks. On Linux it covers `/`, `/tmp`, `/dev/shm`, `/var/tmp` and `/run/user`. On Windows it covers user profiles, `ProgramData`, `Program Files`, `Windows\Temp` and the scheduled-task folders.

New or changed programs and scripts count as **dropped files**. YEMU copies them to `<data>/captures/<id>-dropped/`, up to 20 per run and 16 MB each. Bigger ones are only listed and hashed. Each copy is scanned with YARA and looked up in the [threat intelligence](#threat-intelligence-abusech) lists, and a match scores like one in the sample itself. If a dropped file is on an abuse.ch list, it counts as known malware even when the sample is signed.

The list of changed files is in the report but isn't scored, since the guest's own changes are in it too. Turn this off with `[analysis].disk_diff = false`.

#### Capabilities (capa)

For Windows and Linux programs, YEMU runs Mandiant's [capa](https://github.com/mandiant/capa). It reads the code and lists what it could do, such as "encode data using XOR" or "inject shellcode", with the matching [MITRE ATT&CK](https://attack.mitre.org) techniques and [MBC](https://github.com/MBCProject/mbc-markdown) behaviours. See the **Capabilities** tab. The HTML, PDF, STIX and MISP exports have it too.

This isn't scored. It says what the code *can* do, and ordinary programs can do many of the same things.

capa needs its [rules](https://github.com/mandiant/capa-rules), which YEMU downloads the first time or when you run `yemu sync-rules`. `yemu doctor` shows whether they're ready. Big programs take minutes, so capa stops after `[analysis].capa_timeout` (300 seconds), and files over 64 MB are skipped. If it was stopped, the **Capabilities** tab says so. Turn it off with `[analysis].capa = false`.

#### Memory forensics (Volatility)

When the sample's time is up, YEMU saves the guest's memory to a file on your computer and reads it with [Volatility 3](https://github.com/volatilityfoundation/volatility3). Malware can lie to tools inside the VM. It's much harder to hide from someone reading the memory from outside.

The **Memory** tab shows:

- Injected code, meaning memory that can run but has no file behind it. It adds 35 points when it's in the sample's own processes and can't be explained by a program that writes code as it runs. On Windows that means only a whole PE file counts. On Linux anything does, except in node, java, dotnet, pwsh and mono.
- Hidden processes, which are in memory but missing from the kernel's list. Rootkits do this. 60 points.
- Hooked system calls, which point outside the kernel (Linux only). 60 points.
- The processes and network sockets in memory, with the sample's marked.

Volatility comes with YEMU and has its own [license](https://www.volatilityfoundation.org/license/vsl-v1.0). To use a different copy, set `[memory].volatility`. It runs in a locked-down process like the other parsers.

A 3 GB Linux dump takes a minute or two to read, and the Windows 11 VM's 6 GB takes about three. It happens while YEMU collects the logs, and stops after `[memory].timeout` (900 seconds).

###### Dumps on disk

A dump is as big as the guest's memory, 3 GB for the Ubuntu VM. YEMU checks that there's room first, and deletes it after reading unless `[memory].keep_dump` is on.

Any dumps that are left, along with the [process dumps](#process-dumps), are deleted after 7 days (`[memory].cleanup_days`). In **Settings → Memory dumps** you can switch that to manual, see how much space they take, or delete them all. On the command line, `yemu cleanup` deletes the old ones and `yemu cleanup --all` deletes everything. A dump written in the last 10 minutes is left alone, since a run may be using it.

###### Symbols

To read a Linux dump, Volatility needs a file that describes that exact kernel. YEMU downloads it once per kernel from [Abyss-W4tcher/volatility3-symbols](https://github.com/Abyss-W4tcher/volatility3-symbols), which covers Ubuntu, Debian, Kali, AlmaLinux and Rocky. For another kernel, make the file with [dwarf2json](https://github.com/volatilityfoundation/dwarf2json) and put it in `<cache>/volatility/linux/`. For Windows, Volatility gets them from Microsoft and YEMU keeps them.

On libvirt, your user must be able to read the dump, which depends on libvirt's settings. Turn all of this off with `[memory].enabled = false`.

#### Process dumps

On Linux guests, YEMU also copies the suspicious parts of the sample's own memory. It looks for memory that can run and is either writable or has no file behind it, which is where unpacked or injected code sits.

It takes at most 32 pieces, 16 MB each and 64 MB in all, and saves them in `<data>/captures/<id>-dumps/`. YARA scans them. The **Memory** tab lists each one with its process, address, size and matches. One that holds code counts as injected code, with the same exceptions as above, unless it's a whole program.

Turn it off with `[memory].process_dumps = false`. For Windows guests, Volatility covers this.

#### Network signatures (Suricata)

If [Suricata](https://suricata.io) is installed, YEMU runs it over the captured traffic with the [ET Open](https://rules.emergingthreats.net) rules. The **Alerts** tab lists what matched.

An alert of severity 1 adds 15 points, once per run (`[scoring].suricata_alert`). ET Open's `INFO`, `POLICY` and `HUNTING` rules don't count, because they also match ordinary traffic such as the guest's own update checks.

You install Suricata yourself. On Ubuntu that's `sudo apt install suricata`. On Windows, use the installer from suricata.io, which needs [Npcap](https://npcap.com). Then run `yemu update suricata` to get the rules. It uses `suricata-update`, which you can install with `pip install suricata-update`. `yemu doctor` shows what was found.

Suricata can't see inside HTTPS. If you use [HTTPS decryption](#https-decryption), YEMU runs it a second time over the decrypted requests and lists those alerts as **decrypted HTTPS**.

It only runs after the sample has finished. Turn it off with `[suricata].enabled = false`.

#### Sigma rules

[Sigma](https://github.com/SigmaHQ/sigma) rules describe suspicious patterns in logs. `yemu update sigma` downloads SigmaHQ's core rules (release `r2026-07-01`) and converts them. About 900 of the 1,400 apply to what YEMU records. After a run, they're checked against the sample's processes, files, registry changes, connections, DNS queries and the fake internet's requests.

The **Sigma** tab lists each rule that matched, with its level, author and an example. One rated high or critical adds 30 points, once however many match (`[scoring].sigma_match`). Lower ones are only shown. In our tests no benign file matched a high or critical rule, on the calibration corpus or the [detection benchmark](#detection-benchmark)'s 55 benign programs.

The rules are under the [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License), which is why the report names their authors. Turn it off with `[sigma].enabled = false`.

#### Malware configurations

Many malware families keep their settings encoded inside the program, like which server to call and which key to use. YEMU can decode them for ten families:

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

YEMU checks the sample, the files it dropped and its [process dumps](#process-dumps). A family only counts when its settings decode. That adds 70 points, and the servers in them go into the network IOCs and the threat-intelligence lookups. See the **Config** tab.

None of 1,089 benign files we tried gave a false result. Of 24 real samples from six of these families, 14 decoded. The other ten were droppers or packed builds, whose settings only appear in memory once they run.

To add a family, write a module in `yemu/core/configs/` with a `RULE` and an `extract(data)` function. The field names follow [MaCo](https://github.com/CybercentreCanada/Maco).

#### Syscall tracing (eBPF)

On Linux, YEMU watches the sample from the kernel with an eBPF program ([bpftrace](https://github.com/bpftrace/bpftrace)). The older way, strace, works like a debugger. Malware can notice that and stop. With eBPF the usual checks (`TracerPid` and `ptrace`) find nothing.

It records the programs that were started, the files that were written, renamed, linked, deleted or had their permissions changed, and the connections and DNS queries. It follows the sample and everything the sample starts.

The guest needs bpftrace 0.20 or newer, an x86-64 kernel with BTF (`/sys/kernel/btf/vmlinux`) and `setpriv`. VMs made since 0.9.19 have all of it. Older ones use strace until you rebuild them, or until you install bpftrace and take the snapshot again.

`[analysis].tracer` is `auto` by default, which uses eBPF where it can and strace elsewhere. `ebpf` does the same and warns you when it has to use strace. `strace` always uses strace.

Two limits to know about. File names and arguments are cut at 200 bytes (strace keeps 256). And if the sample makes system calls faster than the tracer can pass them on, some are lost. The report says how many.

New processes show up in the log while the sample runs. That's a preview, and the full trace is read again at the end. With strace you only see processes at the end.

## Platform support

| Host | CLI (`yemu`) | Real VM analysis | Desktop app |
|---|---|---|---|
| Linux (Ubuntu 22.04+ / Debian 12+) | Yes | Yes: `libvirt` backend (KVM) or `qemu` backend | Yes |
| Windows 10/11 | Yes | Yes: `qemu` backend with WHPX acceleration | Yes |
| Windows through WSL2 | Yes | Yes (needs nested virtualization for KVM speed) | Yes, through WSLg |

YEMU can run VMs in three ways, called backends. By default it uses the first one that works, and `[vm].backend` lets you choose:

| Backend | Hosts | How it works |
|---|---|---|
| `libvirt` | Linux | Uses libvirt with KVM, isolated networks and live memory snapshots. You need libvirt installed, which `scripts/setup_linux.sh` does for you |
| `qemu` | Windows, Linux | Runs QEMU directly, with WHPX, KVM or TCG. On KVM a snapshot also keeps the running guest's memory, so a run starts in seconds. WHPX can't do that, so on Windows the VM boots for every run |
| `mock` | any | Made-up results, so you can look around without a VM |

The VM itself can be Linux or Windows 11. See [Prepare an analysis VM](#preparing-an-analysis-vm).

## Installation

To run real VMs you need QEMU (or libvirt on Linux) and a processor with VT-x or AMD-V turned on in the BIOS. Once YEMU is installed, `yemu doctor` tells you if anything's missing.

### From a release (no Python needed)

Download the latest version from the [download page](https://yemu.armaanguha.com/download/) or from [GitHub Releases](https://github.com/ogshrug/YEMU/releases):

| Package | Contents |
|---|---|
| `YEMU-<version>-windows-x64-setup.exe` | Windows installer. It adds shortcuts, can put `yemu` on your PATH, and doesn't need admin. It also shows [what YEMU downloads](#privacy) and lets you turn each one off. |
| `YEMU-<version>-windows-x64.zip` | Portable Windows build. Unzip it, then run `yemu-gui.exe` or `yemu.exe`. |
| `YEMU-<version>-linux-x86_64.tar.gz` | Linux bundle. Unpack it and run `./install.sh` for yourself, or `sudo ./install.sh --system` for everyone. `--uninstall` removes it and keeps your data. To use libvirt, install that first. |
| `yemu-<version>-py3-none-any.whl` | For pip. Add `[gui]` for the desktop app. YEMU isn't on PyPI, so you install this file (see below). |

##### With pip

You need Python 3.10 or newer. Download the wheel, then install it by its file name:

```bash
python -m venv .venv                                      # then activate it
pip install "./yemu-<version>-py3-none-any.whl[gui]"      # without [gui] for the command line only
```

The [download page](https://yemu.armaanguha.com/download/) has the full command for the latest release.

##### Check the download

Every release has a `SHA256SUMS.txt` to compare your download with. The Windows files aren't code-signed yet, so SmartScreen may warn you the first time. See [Code signing](docs/code-signing.md).

##### Install QEMU

QEMU doesn't come with YEMU. On Windows, install it with winget and turn on **Windows Hypervisor Platform**, or the VM will be slow:

```powershell
winget install SoftwareFreedomConservancy.QEMU
# Admin PowerShell, then reboot:
Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -All
```

On Debian and Ubuntu:

```bash
sudo apt install qemu-system-x86 qemu-utils
```

For the `libvirt` backend, use `scripts/setup_linux.sh` from the source (below). Then run `yemu doctor`, and create a VM: `yemu vm create ubuntu-clean` for Linux samples, `yemu vm create win11-clean --distro windows` for Windows ones (see [Windows 11 guests](#windows-11-guests)).

### Windows (from source)

Get the source first, with `git clone https://github.com/ogshrug/YEMU`, and run these in its folder:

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

In the folder of a `git clone https://github.com/ogshrug/YEMU`:

```bash
bash scripts/setup_linux.sh               # libvirt + desktop app + CLI
bash scripts/setup_linux.sh --qemu-only   # lighter: standalone QEMU backend + CLI
```

The script installs the packages YEMU needs, adds you to the `libvirt` and `kvm` groups, and installs YEMU in `.venv`. Log out and back in afterwards, so the groups take effect.

Inside **WSL2**, the script also:

- Turns on systemd in `/etc/wsl.conf`, because libvirtd needs it.
- Tells you if `/dev/kvm` is missing. To fix that, add the following to `%UserProfile%\.wslconfig` and run `wsl --shutdown`:
  ```ini
  [wsl2]
  nestedVirtualization=true
  ```

WSLg shows the desktop app in a window. You can also run the Windows version instead.

## Where data goes

| What | Linux | Windows |
|---|---|---|
| Database, reports, captures, synced rules, logs | `~/.local/share/yemu/` | `%LOCALAPPDATA%\YEMU\` |
| Log file (rotated, 5 × 5 MB) | `~/.local/share/yemu/logs/yemu.log` | `%LOCALAPPDATA%\YEMU\logs\yemu.log` |
| Config file | `~/.config/yemu/config.toml` | `%LOCALAPPDATA%\YEMU\config.toml` |
| VM disks and base images | `/var/tmp/yemu-$USER/` (QEMU must be able to read it. YEMU refuses the folder if another user owns it) | `%LOCALAPPDATA%\YEMU\vms\` |
| `qemu` backend VMs (config, disk, console log) | `<VM storage>/qemu/<name>/` | same |
| Built-in rules (always loaded) | `yemu/rules/default.yar` inside the program | same |

`yemu paths` shows where everything is on your computer. To keep it all in one folder, set `YEMU_HOME=<dir>`. To move only the VMs, set `YEMU_VM_DIR`.

## Configuration

YEMU works without a config file. To change something, use the app's **Settings** page or edit `config.toml`:

```bash
yemu config --init    # writes a commented config.toml with the defaults
yemu config           # shows the effective settings
yemu paths            # shows where the file is
```

If there's a mistake in the file, such as `timeout = "900"` or `backend = "qemuu"`, YEMU stops and tells you which key is wrong. `yemu paths` and `yemu config --init --force` still work then, so you can find the file or reset it.

Some keys make YEMU less safe. Read [Safety](#safety) before you change `allow_internet`, `relay_proxy`, `isolate_parsers` or `run_as_root`.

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

## Updates

### YARA rules

YEMU gets its rules from [YARA Forge](https://github.com/YARAHQ/yara-forge) by default. YARA Forge collects rules from about 40 repositories, including Florian Roth's signature-base, Elastic and ReversingLabs. It removes duplicates, tests them and publishes a new bundle every week.

| Package | Rules (Sept 2026) | Use it when |
|---|---|---|
| `core` (default) | ~5,100 | You want few false positives |
| `extended` | ~10,700 | You want more hits and can live with some false positives |
| `full` | everything | You're researching or hunting and don't mind noise |

You can use several sources at once. Each `[[rules.sources]]` entry is a YARA Forge package or any GitHub rule repository, and every analysis uses all of them. Add `ref` to stay on one release tag or commit. A rule that uses `include` to read another file is refused.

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

In the app, the same list is under **Settings → Updates**. Older configs with a single source under `[rules]` still work.

The app updates your rules in the background when a set is more than 7 days old. You can also do it yourself:

```bash
yemu sync-rules              # sync every configured source
yemu update rules            # sync if an update is due
yemu update rules --force    # sync now
yemu sync-rules --package extended                                        # one extra set, just this once
yemu sync-rules --repo https://github.com/<owner>/<repo> --branch main   # any GitHub rule repository
```

If one source fails, the others still update. The failed one keeps its old rules, and the command exits with 1.

A full sync removes sets that are no longer in your list, including ones you added with `--package` or `--repo`. It never touches your own rules, which live under **My rules** (the `rules/custom` folder).

On a server, run `yemu update rules` from cron or Task Scheduler.

### Threat intelligence (abuse.ch)

YEMU downloads lists of known-bad addresses and files from [abuse.ch](https://abuse.ch) and checks every analysis against them. The checking happens on your computer, so nothing about your sample is sent anywhere.

It looks up the addresses the sample connected to, everything the fake internet was asked for, and the sample's SHA-256. A match adds to the score and shows up under **Why this verdict**, for example "The sample connected to 50.16.16.211:443, a known QakBot indicator (botnet C2) (Feodo Tracker, last seen 2026-03-12)".

| List | What it holds | Key |
|---|---|---|
| Feodo Tracker | Botnet command-and-control IPs (Emotet, QakBot, ...) | None |
| ThreatFox | IPs, domains, URLs and payload hashes linked to malware | Free abuse.ch Auth-Key |
| URLhaus | URLs serving malware. Only whole URLs match, because many are on shared hosting | Free abuse.ch Auth-Key |

You can get a free key at [auth.abuse.ch](https://auth.abuse.ch). Enter it under **Settings → Threat intelligence**, or set `[intel].auth_key` or `YEMU_ABUSECH_KEY`.

The lists update every 24 hours unless you change that. abuse.ch only covers roughly the last six months. A match tells you something is on a list, which isn't proof, so check the details in the report before you act on it.

```bash
yemu intel update                       # download the lists now
yemu intel status                       # what's downloaded, and when
yemu intel lookup 50.16.16.211 evil.example <sha256>   # check indicators by hand
```

#### Online hash lookups (VirusTotal, MalwareBazaar)

These are off by default. If you turn them on under **Settings → Online hash lookups** (or `[enrichment]`), YEMU sends the sample's SHA-256 to MalwareBazaar, VirusTotal or both while the sample runs. It never uploads the file.

MalwareBazaar uses the same abuse.ch key. Everything on it is malware, so any hit counts.

VirusTotal needs its own API key, in `[enrichment].virustotal_key` or `YEMU_VIRUSTOTAL_KEY`. The sample counts as known malware once 5 engines flag it, which you can change with `virustotal_min_detections`. With fewer than that, the report mentions it but the score doesn't change.

A hit adds 70 points, or 15 if the sample is validly signed, the same as a hash on an abuse.ch list. The report also tells you when a service has never seen the file. If a lookup fails, you get a warning in the log and the analysis carries on.

### YEMU itself

The app checks GitHub for a new release when it starts, at most once a day. When there is one, an **Update to x.y.z** button appears in the sidebar. To turn the check off, go to **Settings → Updates** or set `[updates].check_on_startup = false`.

| How YEMU is installed | What happens |
|---|---|
| Windows installer | **Download and install** gets the new installer, checks it, closes YEMU and starts it. Your data is kept. |
| Portable zip | Downloads and checks the new zip, then opens its folder. Unzip it over your current copy. |
| pip / source | Shows the `pip install --upgrade` command for the new release. |
| Linux bundle | Links to the new tarball. Run `install.sh` again. |

Downloads are checked against the release's signed `SHA256SUMS.txt`, and an older release can't pass itself off as an update.

On the command line, `yemu update` tells you if there's something new and `yemu update app` downloads and checks it. Nothing is downloaded or installed until you ask. The check itself only contacts `api.github.com` and `github.com`.

## Preparing an analysis VM

Samples run in a VM that YEMU puts back to a clean snapshot before each run. YEMU can build that VM for you. If you make your own, it needs **qemu-guest-agent** running and a snapshot called **`clean-baseline`**.

### Automated (recommended, on any host)

```bash
yemu vm create ubuntu-clean               # --distro fedora, --no-desktop, --ram 4096, --cpus 4, --disk 40
yemu vm create win11-clean --distro windows
yemu vm create win11-office --distro windows --presets browser,pdf,archive,office
yemu vm furnish ubuntu-clean              # presets and a lived-in look for a VM built before 0.9.54
yemu vm catalog                           # the base distros
```

You can pick from these. Windows has [its own section](#windows-11-guests).

| `--distro` | Distro | Family | Installs samples of type |
|---|---|---|---|
| `ubuntu` (default) | Ubuntu 26.04 LTS | Debian | `.deb` |
| `fedora` | Fedora 44 | Red Hat | (ELF and scripts) |
| `arch` | Arch Linux | Arch | (ELF and scripts) |
| `opensuse` | openSUSE Tumbleweed | SUSE | (ELF and scripts) |
| `windows` | Windows 11 Enterprise 26H2 (90-day evaluation) | Windows | `.exe`, `.dll`, `.msi`, Office files, scripts, shortcuts, emails |

They all come with an XFCE desktop that signs in as `analyst`, so programs with windows can open them. `--no-desktop` leaves it out, and the VM builds and boots faster.

Memory, CPUs and disk start at the recommended size: 3 GB, 2 CPUs and 20 GB for Linux, and 6 GB, 4 CPUs and 128 GB for Windows. In the app, pick another size from the list, or **Custom** to type your own. The disk only takes up the space the VM really uses.

In the app, **Create VM** does the same as `yemu vm create`:

1. Downloads the distro's cloud image. The next VM reuses it.
2. Creates the `analyst` account, which samples run as. It has no `sudo`, and you can't log in to it over SSH with a password.
3. Boots the VM with internet access to install `qemu-guest-agent`, `strace`, `bpftrace`, `tcpdump`, `yara` and the desktop. If a step fails, YEMU stops and tells you which. The guest's own log is `/var/log/yemu-provision.log`.
4. Installs the software presets and makes the VM [look used](#lived-in-guests).
5. Moves the VM to the isolated network and checks that it can't reach the internet any more. That's `malware-analysis` on libvirt and `restrict=on` on QEMU.
6. Takes the `clean-baseline` snapshot and prints the `analyst` password. Interactive sessions set a new password each time.

#### Lived-in guests

Malware often looks for signs that a person uses the computer. An empty Documents folder, no browser history or a PC called `ubuntu-clean` can be enough to give a VM away. So YEMU makes each new VM look used before it takes the snapshot.

It gets a made-up owner and company, which stay the same for the same VM name. Linux guests get a hostname like `maria-thinkpad`, and Windows guests one like `DESKTOP-XXXXXXX`. Documents, Downloads and the desktop fill up with spreadsheets, letters, invoices and a boarding pass, dated over the last few months and listed in recent files.

The guest's browser also visits a few popular sites while the VM still has internet. Those visits come from your address, like the downloads do. YEMU picks sites that don't redirect to a page for your country, so the history doesn't show where you are.

Common programs are installed as presets. Choose them with `--presets`, `[vm].presets` or the **Software** row in Create VM:

| Preset | Installs | On by default |
|---|---|---|
| `browser` | Firefox | Yes |
| `pdf` | SumatraPDF on Windows, Atril on Linux | Yes |
| `archive` | 7-Zip | Yes |
| `office` | LibreOffice, which also opens Word and Excel files. Microsoft Office needs your own licence | No |

Linux guests get them from their distro's signed packages. Windows guests get the publishers' installers, and each one has to match a known SHA-256. `--presets none` installs nothing.

If you don't want the owner, documents and history, use `--plain` or untick **Make it look used**. To give a VM you already have the full treatment, run `yemu vm furnish <name>`. It goes online for that, then back to the isolated network, where YEMU checks it and takes the snapshot again.

Some samples only act in certain countries. You can set the time zone and language for one run with `yemu analyze --timezone Europe/Berlin --locale de-DE`, or for every run with `[analysis].guest_timezone` and `guest_locale`. On Windows this also adds the keyboard language. On Linux it sets the sample's `LANG`.

### Windows 11 guests

```bash
yemu vm create win11-clean --distro windows --ram 6144 --cpus 4   # --iso <your Windows 11 ISO> to skip the download
yemu vm create win11-25h2 --distro windows --windows-version 25H2 # an older build
```

This downloads the 90-day evaluation of Windows 11 Enterprise, checks it and installs it without asking you anything. It takes 30 to 90 minutes, and `yemu vm start <name> --console` shows how it's going.

You get **26H2** (build 26300, about 8 GB) by default. For an older one, use `--windows-version 25H2` or `24H2` (7 GB and 5 GB), or choose it in the app's **Create VM** window. The download is kept for next time. Each YEMU release has a fixed list of builds, since Microsoft doesn't let scripts look for new ones.

#### What gets installed

Setup skips the TPM, Secure Boot and RAM checks. It makes a local administrator called `analyst` that signs in by itself with a random password, and installs the QEMU guest agent.

The tools YEMU needs go in `C:\yemu-tools`: Process Monitor, Sysmon, YARA and a small Python for the fake internet. Every download has to match a known SHA-256. Microsoft replaces Process Monitor and Sysmon at the same address, so when a new version comes out, creating a Windows VM stops with an error until YEMU is updated for it.

Defender's scanning and Windows Update are turned off. Windows is also set not to stop at the recovery screen after being switched off in the middle of a run.

Then YEMU removes what makes noise in the background. That covers apps like Xbox, Teams and Clipchamp, OneDrive, search indexing, telemetry and Edge's updater. The VM settles sooner and sends less traffic of its own. Edge, PowerShell, .NET and the print spooler stay, because samples expect them. To keep everything, use `--keep-bloat` or untick it in Create VM.

On WHPX, QEMU crashes when Windows restarts itself, so YEMU lets QEMU exit and starts the VM again.

#### When the evaluation expires

You have 90 days from the install. Going back to the snapshot doesn't reset the clock, and once it runs out Windows shuts itself down every hour.

`yemu doctor`, `yemu vm list` and the VMs page warn you when fewer than 14 days are left. Build the VM again then, or install from your own licensed ISO with `--iso`. YEMU doesn't warn about those.

For VMs built before 0.9.72, YEMU counts from the day the VM's folder was made. That only works on the QEMU backend, and on Linux only if the file system keeps that date.

#### How a sample runs

The sample runs on the desktop as `analyst`, with limited rights, while Procmon records. YEMU opens each type with the program Windows would use: `rundll32` for a DLL, and the usual ones for PowerShell, batch, JScript, VBScript, HTA and MSI files.

Only the sample and the processes it started are kept from the Procmon log. YEMU scores autostart keys and folders, Windows tools that malware likes to use (`vssadmin`, `certutil`, `schtasks` and others), access to saved browser passwords and other credentials, and files deleted outside temp folders.

##### The fake internet on Windows

Linux can redirect all traffic to the fake internet, and Windows can't. So YEMU adds the fake addresses to the guest's network card, points DNS at the fake server and listens there. Anything that looks up a name ends up at the fake internet. If you leave `tcp_ports` empty, Windows answers on 43 ports that malware often uses, where Linux answers on all of them.

A Windows guest's clock is often hours off. YEMU measures the difference when the run starts and corrects the recorded times.

#### Sysmon

Sysmon runs next to Procmon and catches things Procmon doesn't: code injected into a process that was already running, access to lsass.exe (where Windows keeps passwords), a program replaced in memory, DNS queries and unsigned modules. These go in the report and count towards the score. Opening lsass.exe is enough on its own.

It's also how the live view knows about new processes, usually within a few seconds. Those live events are only a preview.

A sample with full administrator rights could stop Sysmon or clear an event log. YEMU checks for that at the end and reports it. VMs made before 0.9.40 don't have Sysmon, so YEMU installs it at the start of each run, which takes about 5 seconds.

#### Connections to hard-coded addresses

If a sample connects straight to an IP address, it never asks DNS and the fake internet doesn't hear about it. YEMU finds these attempts in Windows' firewall log, along with the process that made them, and scores each one as a network connection. What happens next depends on `[fakenet].unknown_ips`.

With `ask`, the default, the app shows a window with these choices:

- **Fake answer** lets the fake internet take over that address and port.
- **Real internet via proxy** makes that one connection for real. You only see it if `relay_proxy` is set and the address is public.
- **Let it fail** leaves the connection unanswered. The same happens if you close the window or don't answer within 60 seconds.

The sample keeps trying while you decide, or gives up. The command line can't ask, so there `ask` works like `fail` and prints a hint.

`answer` sends every such connection to the fake internet, and `fail` leaves them all unanswered.

##### If you choose the real internet

The VM stays isolated. YEMU makes that one connection from your computer, through your proxy, and passes the data along. It only connects to addresses and ports you approved in that run, and only public ones, so never your computer or your network. The sample's server will see the proxy's address, so use one you're happy to show it. The report lists every connection made this way and how much was sent.

#### Restarting Windows

Some malware only sets itself to start at the next sign-in, and does nothing until then. To see what happens, use `yemu analyze --reboot`, tick **Restart Windows once** in Settings or set `[analysis].reboot`.

YEMU runs the sample as usual, restarts Windows, waits for `analyst` to be signed in and records for another 120 seconds (`[analysis].reboot_wait`). It looks for the programs and scripts the sample left behind, and for anything it added to autostart.

If one of them starts, the report says **Started again after the reboot** and it weighs heavily in the score. Processes from after the restart have an `r` in front of their number, because Windows uses the numbers again. If the sample restarts Windows itself, YEMU follows that in the same way.

Memory forensics looks at the guest after the restart. The time limit for the run grows to fit the extra wait.

#### Microsoft Defender

Defender is off by default, because it would remove the sample before it runs. To see how a sample behaves with Defender on, turn on **Defender real-time protection** or **Defender scans the sample** in Settings, or pass `--defender on --defender-scan on`. Anything Defender finds is in the report as `Defender: <threat>` and counts towards the score.

Windows' Tamper Protection is on in a new install, and only a person can turn it off. While it's on, real-time protection stays on whatever YEMU asks for, and YEMU warns you about it. To turn real-time protection off for good, open the VM's console, turn off Tamper Protection in Windows Security and take the snapshot again. Scanning can always be switched.

#### Other VM commands

`yemu vm list`, `yemu vm start <name> [--console]`, `yemu vm stop <name>` and `yemu vm delete <name> --yes` work as they do for Linux VMs.

On the QEMU backend, `--console` starts the VM in its own window. If the VM is already running, use **Console** on the app's VMs page.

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
yemu gui              # or the yemu-gui launcher
```

The app looks and works the same on Windows and Linux.

![The Analyze page after a run on an Ubuntu guest, light theme: the sample and VM on the left, the finished stages, the score and the log on the right](docs/screenshots/analyze-light.png)

#### Analyze

Drag a file onto the drop zone, or click it to browse. If it's a zip or 7z, you pick the file inside to run ([Archives](#archives)). You can also paste a link and press **Fetch** ([Analyze a URL](#analyzing-a-url)).

Samples can be up to 1 GB. For a bigger one, press **Freesize** and then pick the file: the limit is skipped until you press it again. To change the limit itself, use **Largest sample** in Settings. On the command line it's `yemu analyze --freesize`.

Then choose the VM and how long the sample may run. Turn on PCAP if you want the network traffic saved, or an [interactive session](#interactive-sessions) if you want to use the VM yourself.

During the run you see which step YEMU is on. Two buttons end it early:

- **Close and report** (orange) stops the sample now, then scores what was recorded.
- **Stop and kill** (red) switches the VM off and throws the run away. You don't get a report.

**Live analysis** fills up while the sample runs, with its processes, connections, file and registry changes, detections and the score so far. File reads are hidden unless you tick **Show reads**. The score can still change at the end, when capa, memory forensics and any lookups are added.

You can't change the sample or the VM until the run is over.

#### History

This is the list of every analysis. You can search it by file name or ID, or filter it by verdict. Press Enter in the search box to look inside every analysis as well, and a **Found** column shows what matched ([Search](#search)).

Double-click a row or press Enter to open the report. **Delete** removes the analyses you selected, along with their reports, captures, screenshots and dropped files.

#### Report

At the top are the score, the verdict and the file's hashes. Below that, **Why this verdict** lists everything that added to the score.

The tabs:

| Tab | What it shows |
|---|---|
| **Overview** | **Why this verdict**, and the process tree: the sample's processes and what each one started |
| **Graph** | Processes, the files they dropped and the hosts they reached, joined by arrows. Click one to see its events |
| **YARA** | Matches, with the matched strings |
| **ATT&CK** | MITRE ATT&CK techniques by tactic. What the sample did is kept apart from what capa says its code could do |
| **Static** | The file's type, architecture, entropy, sections, imports, packer, appended data, signature block and embedded indicators |
| **Capabilities** | What capa found in the code, mapped to MITRE ATT&CK |
| **Behaviour** | A timeline of files, processes, network and, for Windows samples, registry. You can filter it |
| **Files** | What the sample and the disk diff changed |
| **Network** | Network IOCs |
| **Similar** | Earlier analyses that look like this one |
| **Screenshots** | The guest's screen while the sample ran |
| **Raw JSON** | The whole record |

You may also see **Interaction**, **Memory**, **Config**, **Alerts** and **Sigma**, when there's something to show. [How it works](#how-it-works) explains them.

You can export a report as PDF, JSON, HTML, STIX 2.1 or a MISP event.

#### VMs

Your VMs, with their state and snapshots. You can create one here and watch it being built, or start, stop and delete the ones you have. **Console** opens a VM's screen.

The page also warns you when a Windows VM's [90-day evaluation](#when-the-evaluation-expires) is about to run out.

![The VMs page](docs/screenshots/vms.png)

#### YARA rules

The built-in rules, the rule sets you sync and your own rules, in an editor. **Validate** checks that a rule compiles, and so does saving it.

You can only edit your own rules. Built-in ones are part of YEMU, and synced ones are replaced at every update. **Update now** syncs all your sources.

#### Fake internet

Here you decide what the sample gets when it goes online: DNS answers, web pages, which ports reply and what they say. You can answer HTTPS with decryption, or just log the server's name. There are ready-made greetings for SMTP, FTP, POP3, IMAP, SSH and IRC. **Save** checks your settings first.

![The Fake internet page](docs/screenshots/fakenet.png)

#### Settings

Most of what's in the [configuration](#configuration), without editing a file. That includes the default VM, time limits, Microsoft Defender, [what opens each file type](#opening-files-with-your-own-program), the theme, rule sources, updates, threat intelligence and online hash lookups.

It also shows where your data is stored. **Run checks** does the same as `yemu doctor`, and **About** has the version and licences.

#### Shortcuts and themes

| Key | What it does |
|---|---|
| `Ctrl+O` | Opens a sample |
| `Ctrl+F` | Goes to the page's search box |
| `Ctrl+1` to `Ctrl+6` | Switches pages |
| `Enter` in History | Opens the report |
| `Del` in History | Deletes the selected analyses |

The drop zone and the page list work from the keyboard too.

If you quit during an analysis, YEMU asks first and then switches the VM off before it closes. It also asks before you lose changes to a YARA rule.

The theme follows your system unless you pick one in Settings. There are four accent colours: terracotta, deep teal, violet and cyan.

![The Analyze page in each accent colour, in light and dark](docs/screenshots/accents.png)

#### Interactive sessions

Tick **Interactive session** on the Analyze page to use the VM yourself. YEMU records everything it normally would and scores it at the end.

The VM's screen opens inside the YEMU window. The sample is waiting in its folder, and nothing happens until you start it, so run it in a terminal, double-click it or open it with a program. The log shows a new password for the `analyst` account, in case you need it.

Click the screen to send your mouse and keyboard to the VM, and click anywhere else to get them back. **Ctrl+Alt+Del** sends that to the VM, for the Windows sign-in screen. There's no shared clipboard or file transfer.

Don't type real passwords or sign in to real accounts in the VM. The sample can read what you type and see the screen.

There's no time limit. The session runs until you press **Close and report**, which scores what was recorded, or **Stop and kill**, which switches the VM off and keeps nothing. YEMU leaves the mouse alone while you have the VM.

##### What counts towards the score

On **Linux**, YEMU follows every process you start. It scores the ones that run or open the sample, or a file the sample dropped, and everything those start. The rest is in the report as manual activity and isn't scored.

Two things can't be told apart. The list of changed files and the fake internet's log don't say who made a change or a request, so what you do there counts too. This all needs the eBPF tracer. On a guest that only has strace, a session records the disk, the fake internet and the PCAP.

On **Windows**, it works as in a normal run. YEMU scores the processes whose command line names the sample, which includes double-clicking it and **Open with**, and whatever they start.

##### How the screen is connected

YEMU has its own small VNC client. On Linux, QEMU's VNC server is on a unix socket that only you can open. On Windows it's on `127.0.0.1` and needs certificates that are made each time the VM starts, so other programs can't connect.

libvirt VMs made with YEMU 0.9.58 or newer hand the connection to YEMU directly. Older ones that only have SPICE open in `virt-viewer`.

#### Automated interactivity

A lot of malware waits for someone to open the attachment, click the link or press **Next**. In a normal run YEMU does that for you. Set `[analysis].interactivity = false` to turn it off.

##### Before the run

YEMU looks inside the sample for things a person would open:

- attachments and links in an email (`.eml`), and in emails attached to it
- links in a PDF
- external links and remote templates in Word, Excel, PowerPoint and OpenDocument files
- links in QR codes in a picture (needs `zxing-cpp`, which comes with YEMU on Python 3.11 and later)
- the address in an Internet shortcut (`.url`)

Mail filters often rewrite links. YEMU turns those from Microsoft Safe Links, Proofpoint, Google, Barracuda and Facebook back into the original address.

##### During the run

The guest opens what was found, a few seconds apart. An email isn't run, because there's no mail client, but its attachments open in their usual programs. Links that lead to a page open in the browser. Links that lead to a file are saved and opened, marked as downloaded from the internet. A `.ps1` runs as if you'd chosen **Run with PowerShell**.

On Windows, YEMU also clicks through dialogs. It presses buttons like **Next**, **Install**, **I agree**, **Run**, **Yes** and **Enable Content**, and ticks licence boxes. It never presses **Cancel**, **No** or **Delete**.

A few Windows settings change for the run, and go back when the snapshot is reverted:

- Administrator prompts are approved without asking, since YEMU can't click them. A sample that needs administrator rights to start gets them, also with interactivity off.
- Office runs macros, also in files from the internet.
- SmartScreen is off. It can't reach its service from the isolated network and would hold up each program for over a minute. The **Open File - Security Warning** still appears and gets clicked.

On Linux, programs and scripts are run, and documents open with `xdg-open` if the guest has a desktop. Nothing clicks through dialogs there.

##### How it's scored

What YEMU opens counts as part of the sample, and is scored the same way. The clicking itself doesn't show up in the process tree.

On Windows, documents that a browser or viewer shows are opened from the **Downloads** folder instead. Otherwise Edge would be scored as if it were the sample whenever you analyze a PDF. YEMU follows their links itself, and opens anything the browser downloads.

The **Interaction** tab lists the email's subject and sender, the attachments with their SHA-256, the links, and every step YEMU took.

Links go to the fake internet like all other traffic, so they get whatever answer you've set up. A rule in `[[fakenet.http_rules]]` can serve a file. YEMU doesn't solve CAPTCHAs.

#### Opening files with your own program

You can choose which program opens a file type in the guest, under **Open files with** in Settings or in the config. In a normal run, that program is used in place of running the sample (Linux) or of the usual program (Windows).

Each entry has the file type, the guest (`linux` or `windows`), the program and its arguments. `{file}` stands for the sample's path, and goes at the end if you leave it out. If two types fit, the longer one wins, so `.tar.gz` comes before `.gz`.

```toml
[[analysis.openers]]
ext = ".pdf"
os = "linux"
program = "evince"
args = "{file}"
```

The program runs as `analyst` and counts as part of the sample, so what it does is scored.

### Command line (Linux and Windows)

Everything except [interactive sessions](#interactive-sessions) works from a terminal, on Linux and Windows. `yemu <command> --help` lists every option.

#### Analyze

```bash
yemu analyze sample.bin                         # uses the [vm] defaults from the config
yemu analyze sample.bin --vm ubuntu-clean --snapshot clean-baseline --pcap
yemu analyze sample.bin --backend mock --json   # made-up results, printed as JSON
yemu analyze a.exe b.exe c.exe --jobs 2         # two at a time (QEMU: the second runs on a clone)
yemu analyze slow.exe --wait 600                # let one sample run up to 10 minutes
yemu analyze invoice.exe --timezone Europe/Berlin --locale de-DE   # a German office PC for this run
yemu analyze dropper.exe --reboot               # Windows: restart once and watch what starts at logon
yemu analyze sample.exe --defender on --defender-scan on           # Windows: with Microsoft Defender active
yemu analyze sample.exe --internet tor          # the real internet for this run, through your Tor (or proxy, vpn)
yemu analyze sample.zip --member payload.exe    # one file from a zip or 7z
yemu analyze https://example.com/invoice        # fetch a URL and run what it delivers
```

More about these: [Archives](#archives), [Analyze a URL](#analyzing-a-url), [Real internet for one run](#real-internet-for-one-run) and [Windows 11 guests](#windows-11-guests).

##### Exit codes

| Code | Meaning |
|---|---|
| 0 | Done; the verdict is `clean` or `suspicious` |
| 3 | Done; the verdict is `malicious` |
| 4 | The analysis `failed` or hit its `timeout`; the verdict is based on partial results |
| 1 or 2 | It couldn't start (bad sample, no backend, database error) |

#### Reports and search

```bash
yemu reports                                  # recent analyses (--limit, --json)
yemu report 12                                # one analysis and its events, as JSON
yemu export 12 --format html|stix|misp|json|pdf [-o FILE | -o -]   # default: the reports folder
yemu delete 12 13 --yes                       # with their reports, captures, screenshots and dropped files
yemu similar 12 [--limit N] [--json]          # earlier analyses like this one
yemu search evil.example [--limit N] [--json] # every analysis with this domain, hash, IP, path, key, rule...
```

More in [Exports](#exports) and [Search and similar samples](#search).

#### VMs

```bash
yemu vm create ubuntu-clean                   # build an analysis VM
yemu vm furnish ubuntu-clean                  # software presets and a lived-in look for an existing VM
yemu vm catalog                               # the distros `vm create` can build
yemu vm list                                  # VMs and snapshots
yemu vm start <name> [--console]
yemu vm stop <name>
yemu vm delete <name> --yes
```

`yemu vm create` takes `--distro`, `--ram` (MiB), `--cpus`, `--disk` (GiB), `--no-desktop`, `--presets` and `--plain`, and for Windows `--iso`, `--windows-version` and `--keep-bloat`. See [Prepare an analysis VM](#preparing-an-analysis-vm).

#### Rules and updates

```bash
yemu update [check | rules [--force] | app | suricata | sigma]
yemu sync-rules [--package core|extended|full | --repo URL --branch BRANCH] [--ref TAG_OR_SHA]
yemu intel update | status | lookup <indicator>...   # abuse.ch lists, matched locally
```

See [Updates and rules](#updates) and [Threat intelligence](#threat-intelligence-abusech).

#### Host and maintenance

```bash
yemu gui                      # launch the desktop app
yemu doctor                   # check this host's dependencies
yemu paths                    # where YEMU stores data
yemu config [--init]          # show the effective settings, or write a commented config.toml
yemu cleanup                  # delete memory dumps older than [memory].cleanup_days (--older-than DAYS, --all)
yemu calibrate export <id> --expect clean | run [dir] [--search]   # the scoring corpus
yemu benchmark set.json [--out DIR] [--fresh | --rescore]          # detection rate on a labelled set of files
```

See [Calibration](#calibration) and [Detection benchmark](#detection-benchmark) for the last two.

#### Archives

Malware is usually passed around in password-protected archives. Give YEMU the zip or 7z as it is, so you never have to unpack the sample on your own computer.

YEMU tries the usual passwords first: `infected`, `malware` and `virus` (you can change the list in `[analysis].archive_passwords`). If none of them works, the app asks you for one. On the command line, pass it with `--password`.

If there's more than one file inside, you choose which one to run. The app lists them with the largest first, and the command line takes `--member`.

Zip files with WinZip AES encryption work, which is what MalwareBazaar uses. So do 7z files that hide their file names.

##### What happens to the file

Only the file you chose is unpacked, and only when the analysis starts. This happens in the same locked-down process that reads every sample. The file goes in a private folder under `<data>/unpacked/`, can be as big as `max_sample_mb` allows (1 GB by default), and is deleted when the analysis ends. Its name is cleaned up, but the extension stays because Windows needs it.

The report says which archive the sample came from, with the archive's SHA-256.

##### Files that are secretly zips

Office documents, JARs and APKs are zip files too. YEMU leaves those alone and runs them as they are. It only opens a zip whose name ends in `.zip`, and any 7z. To run an archive itself, use `yemu analyze --no-unpack`.

#### Screenshots

YEMU takes a screenshot of the guest every 5 seconds and one more when the sample exits. Ransom notes and fake error messages show up here even when the logs say little. If nothing changed on the screen, the frame isn't kept.

You get at most 30 per run plus the last one, saved as PNGs in `<data>/captures/<id>-screens/`. The HTML export has up to 12 of them. Change the timing with `[analysis].screenshot_interval`, or set it to `0` to turn screenshots off.

![The Screenshots tab of a report: a harmless test script's window on the Ubuntu guest](docs/screenshots/screenshots.png)

#### Analyzing a URL

Give `yemu analyze` a link instead of a file, or paste one under the drop zone on the **Analyze** page and press **Fetch**.

**The download comes from your computer**, so the site sees your address. If you don't want that, set `[url].proxy` or use a VPN. A proxy hides your address from the site, but your computer's DNS still looks up the name. Use a VPN if that has to stay private too.

##### What YEMU does with the link

It follows redirects the way a browser does, including pages that send you on with a refresh or a script, and pages with a download link to something like an `.exe`, `.zip`, `.js` or `.lnk`. It stops after `[url].max_redirects` steps, or 15 minutes.

Whatever is at the end gets analyzed like a file you dropped in. If it's a zip or 7z, you pick the file to run. If the page doesn't lead to a download, YEMU runs the page itself, and the report has its title, password fields and download links.

Links to private or local addresses such as `127.0.0.1` or `192.168.x` are refused, and so are redirects and names that lead to one. That way a link can't be used to reach your computer or your network.

##### In the report

The Static tab shows each step: the address, the HTTP status, the certificate and the page's title. A page with a password field is marked as possible phishing. Every address along the way is checked against the abuse.ch lists.

YEMU deletes the downloaded file when the analysis ends. On the Analyze page it's kept until you choose another sample.

#### Similar samples

The **Similar** tab of a report lists earlier analyses that look like this one, closest first, and says what they have in common. `yemu similar <id>` does the same.

YEMU compares two things. The first is TLSH, a fuzzy hash of the file. A distance up to 30 is very close, and up to 100 is related. It's shown on the Static tab in the `T1...` form that VirusTotal and MalwareBazaar use.

The second is what the analyses share: YARA rules, the domains, URLs and IPs they contacted, addresses embedded in the file, imported functions and dropped files. Things the guest does by itself don't count here, like talking to update and time servers. Neither does anything that most of your analyses have.

TLSH takes about a second per MB, and files over 32 MB don't get one. If you install `py-tlsh` (it needs a C++ compiler), YEMU uses that and it's faster. Analyses from versions without TLSH can still match on what they share.

#### Search

`yemu search <query>` looks through every analysis on your computer. In the app, type in the History page's search box and press Enter.

| Query | Matched as |
|---|---|
| an MD5, SHA-1 or SHA-256 | the sample, the archive it came in, a dropped file or a memory dump, exactly |
| a domain (`evil.example`) | the domain, its subdomains, and URLs on it |
| an IP address | an address contacted or embedded in the file, and URLs on it |
| an ATT&CK ID (`T1547`) | the technique and its sub-techniques, as seen in the run (not capa's possible ones) |
| anything else | part of any value: file paths, registry keys, command lines, URLs, file and process names, and YARA, Sigma and Suricata rule names |

To search one kind of value only, put its name in front: `hash:`, `filename:`, `domain:`, `ip:`, `url:`, `path:`, `registry:`, `cmdline:`, `attack:`, `yara:` or `signature:`. For example, `registry:CurrentVersion\Run` or `yara:UPX`.

Search covers the guest's own traffic too, so some hits may have nothing to do with the sample. The first search after an update can take longer, while YEMU indexes analyses from older versions.

#### HTTPS decryption

The fake internet can answer HTTPS as if it were the real server. You then see the whole request: method, host, path, user agent and the start of the body. The report lists it as `HTTPS GET c2.example/gate.php`, and the full URL is checked against the threat-intelligence lists.

For this, the guest trusts a certificate authority that YEMU makes for that run only. It's gone once the snapshot is reverted, and nothing of it stays on your computer.

Programs that use the system's certificates accept it, including curl, wget, Python's `urllib`, PowerShell, .NET, and Edge and Chrome on Windows. Programs with their own list or a pinned certificate refuse, like Python's `requests`, Node and Java. The report then says `certificate refused` and why.

To only log the server's name, set `[fakenet].tls` to `close` or `hold`, or change it on the **Fake internet** page.

#### Real internet for one run

Some malware does nothing until it can talk to its real servers. For those, you can give a single run the real internet through your own Tor, proxy or VPN:

```bash
yemu analyze sample.exe --vm win11-clean --internet tor
```

In the app, choose it under **Internet** on the Analyze page. YEMU asks you to confirm, and **Stop internet** cuts it off at any time. You choose it again for every run, because it's never saved as a setting. It needs the QEMU backend.

**This is live malware on the real internet.** It can download more malware, send out whatever is in the VM and attack the sites it can reach. The people behind it can see that it ran. The limits below reduce the damage it can do, but they don't make it harmless. Check that the law where you live allows this, and that your Tor, proxy or VPN provider does too.

##### How it works

The analysis VM has one network cable, and it goes to a second, throwaway VM called the gateway. The gateway can't reach the internet either. All it can do is hand each connection to YEMU on your computer. YEMU checks the connection and then makes it through Tor, the proxy or the VPN.

###### Your address stays hidden

Before the run, YEMU checks that the exit works and hides you. For Tor, it asks the Tor Project. For a VPN or proxy, it asks Cloudflare which address the internet sees, and compares that with your normal one. If they're the same, or the exit doesn't work, the sample isn't started.

During the run it checks again every 5 seconds. If the exit fails, or the gateway VM stops, every connection is closed and no new ones are allowed. VPN connections are tied to the VPN's network adapter, so they fail when the VPN drops and never fall back to your normal connection.

###### What it can connect to

Only public addresses. Your computer, your network and private addresses are refused, even when a public-looking name leads to them.

Ports 80 and 443 are open. Mail, Windows file sharing, telnet, remote desktop and VNC are always blocked. For any other port the app asks you, and the command line refuses.

Only TCP gets out. Ping, IPv6 and UDP go nowhere. YEMU does the DNS lookups itself, over HTTPS through the exit.

###### Limits

| Limit | Most allowed |
|---|---|
| Connections per minute | 60 |
| Different addresses | 30 |
| Sent | 20 MB |
| Received | 200 MB |

Go over any of these and the internet is cut for the rest of the run. The report says when that happened.

Some things only slow down: more than 10 connections open at once, or more than 1 MB sent per second. After 120 names looked up in a minute, further lookups get no answer.

Nothing gets out before the sample starts. The guest's own updates and telemetry (Windows Update, Defender, Edge, apt, snap) get no answer, so they don't eat into the limits. You can change that list with `refuse_names`. Anything else Windows or Ubuntu does by itself does count.

##### In the report

You get the exit that was used, every name and connection the sample asked for, whether it was allowed, and how much was sent each way. HTTPS isn't decrypted in these runs.

Expect the sample to start about a minute later than usual, because the gateway has to boot first. It uses 1 GB of memory.

##### Set it up

Set your exits on the **Fake internet** page or in the config. Tor has to be running already. The Tor service listens on port 9050 and Tor Browser on 9150.

Connect a VPN before you start the run. `vpn` is the name of its network adapter. The **Fake internet** page lists the ones that are connected, and so does `--internet vpn` when you haven't set one. The VPN has to carry your internet traffic. Tailscale, for example, only does that with an exit node.

```toml
[internet]
tor_proxy = "socks5://127.0.0.1:9050"
proxy = ""                # socks5://host:port or http://host:port
vpn = ""                  # e.g. "wg0" or "ProTUN" (Proton VPN)
```

#### Parallel analyses

On the QEMU backend, one VM can run several analyses at the same time. The first run uses the VM itself. If you start another while it's busy, YEMU makes a temporary copy called `<vm>.clone<n>` and deletes it when the run ends. The copy is on the isolated network too.

`[analysis].parallel` (1 to 16) sets how many runs of one VM can go at once, and `--jobs` raises it for one command. Each copy needs as much RAM as the VM.

The first copy takes extra disk space, about as much as the VM's disk, because YEMU exports the snapshot once. It does that again only when you retake the snapshot. Copies don't show in `yemu vm list`, and deleting a VM deletes any that were left behind.

libvirt runs one analysis per VM at a time.

#### Exports

Use the **Export** button on a report, or the command line:

```bash
yemu export 12                          # HTML, to the reports folder
yemu export 12 --format stix            # html, stix, misp, json or pdf
yemu export 12 --format misp -o event.json
yemu export 12 --format json -o -       # print it
```

The HTML export is one file. It has no scripts and loads nothing from the internet, so you can attach it to a ticket.

The STIX 2.1 export has the sample, the result and times, everything the sample touched, and a note with the reasons for the verdict. If the verdict isn't clean, it also has indicators for the addresses, names and URLs the sample used, and for the hashes of the sample and the programs it dropped. Export the same analysis twice and you get the same IDs. The output passes the OASIS `stix2-validator --strict`.

The MISP export is an unpublished event that only your organisation can see. Import it with *Add event from JSON* or through the API. It has the sample, the network addresses, dropped programs, YARA rules and the reasons. `to_ids` is set when the verdict isn't clean.

##### What becomes an indicator

Something becomes an indicator only if the sample's own processes used it. Traffic that YEMU saw only in the packet capture is left out, since it can come from the guest's operating system. The fake internet's addresses are left out because they aren't real.

On Windows the fake internet can't always tell which process asked for a name. Those names count when they appear in the sample's command lines. URLs and IPs that are only written in the file are included, but never marked for detection.

#### Anti-evasion

Some malware checks whether it's in a sandbox, and does nothing if it thinks it is. YEMU makes the usual checks harder to pass.

##### The hardware looks like a PC

With the QEMU backend and `[qemu].disguise` on (the default), the VM describes itself as an ordinary office PC. Its firmware, board, processor and memory have normal names, and its serial number stays the same for each VM. It also lists the caches, ports, slots, sensors and fans that a desktop has and QEMU leaves out.

On Windows guests the disk isn't called `QEMU HARDDISK`. If your computer uses WHPX, the guest also sees your own processor's name in place of `QEMU Virtual CPU`.

Some of this only applies to newer VMs. VMs made since 0.9.14 have an Intel network card address. Windows VMs made since 0.9.69 have a 128 GB disk, because samples take anything under 80 GB for a VM. The disk only uses the space the guest writes. Older VMs keep what they have.

##### Someone seems to be using it

The mouse moves while the sample runs, with a click about every 2 seconds and a double-click about every 3. Turn it off with `[analysis].simulate_user`. Dialogs get clicked and links get followed ([Automated interactivity](#automated-interactivity)).

The VM has an owner, dated documents, recent files, browser history and common programs ([Lived-in guests](#lived-in-guests)). You can set a time zone and language for each run.

##### It doesn't look watched

Linux samples are traced from the kernel with eBPF, so the usual debugger checks find nothing ([Syscall tracing](#syscall-tracing-ebpf)).

If a sample sleeps before it acts, give it more time with `--wait` or **Run for**.

##### What a sample can still see

A determined sample can still tell. Linux guests have virtio disks and network cards made by Red Hat. The processor reports a hypervisor, and on WHPX a Windows guest shows `Microsoft Hv`. The tracer is in the process list, the account is called `analyst`, and a Windows guest has only been running for a minute or two.

##### Measured

These numbers are from a Windows 11 guest under WHPX. pafish ran as a sample in a full analysis. al-khaser only writes to its own log, so it was run by hand in the same session, with the simulated user on.

| Tool | Checks | Detected before 0.9.69 | Detected now |
|---|---|---|---|
| [pafish](https://github.com/a0rtega/pafish) 0.6 | about 50 | 6 | 3 |
| [al-khaser](https://github.com/ayoubfaouzi/al-khaser) 1.1.0 (its VM, sandbox, analysis-tool and timing checks) | 286 | 30 | 16 |

What they still find, and why:

| What | pafish | al-khaser | Why it stays |
|---|---|---|---|
| The hypervisor: its name, its timing and Hyper-V's global objects | 2 | 3 | WHPX answers these itself, underneath QEMU |
| Uptime under 12 minutes | 1 | | Windows boots for every run, because WHPX can't save a running guest. On KVM a memory snapshot keeps its uptime |
| The guest agent, the virtio drivers and their PCI vendors | | 8 | YEMU needs the agent to run and watch the sample |
| QEMU's configuration device in the ACPI tables | | 2 | The firmware needs it to boot |
| No thermal zones | | 1 | QEMU can't add them without a custom table |
| Disk size and the DVD drive's name | | 2 | Fixed in Windows VMs made since 0.9.69. The one tested was older |

A `clean` verdict means nothing was seen. It doesn't mean the file is safe, since a sample that spots the VM can simply behave. See [Evasion in the threat model](docs/threat-model.md#residual-risks-what-the-analyst-must-manage).

#### Status

Each analysis ends with a status:

| Status | Meaning |
|---|---|
| `completed` | The run finished |
| `failed` | The VM couldn't be prepared safely, or the run hit an error. The report's banner shows the reason |
| `timeout` | It ran into `[analysis].timeout`. The verdict covers what was recorded until then |
| `interrupted` | YEMU was killed mid-run, or you pressed **Stop and kill** |

## Privacy

YEMU collects nothing about you. There's no account and no telemetry, and it never uploads your samples, reports or results. These are the only things it connects to, and you can turn each one off:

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

The Windows installer shows this list before it installs, with a checkbox for each of the first three. What you choose goes into `install-defaults.toml` next to the program and applies to everyone who uses that install. Your own `config.toml` and **Settings** come first. For a silent install, `/MERGETASKS="!updatecheck,!rulesupdate,!intelupdate"` turns all three off.

## Safety

Read the [threat model](docs/threat-model.md) before you analyze real malware. It says what YEMU protects, and which risks are left for you to manage. To report a vulnerability, see [SECURITY.md](SECURITY.md).

### The network is offline

Before every run, YEMU checks how the VM is connected. If it can reach your network or the internet, the run stops before the sample starts. On libvirt that means a NAT or routed network, or a bridge. On QEMU it means user-mode networking without `restrict=on`.

You can give samples internet access on libvirt by attaching the VM to a NAT network yourself and setting `allow_internet = true` under `[network]`. QEMU's own NAT is always refused, because it can reach your computer too.

```bash
virsh net-dumpxml malware-analysis   # an isolated network has no <forward> element
```

Treat the VM as hostile and never bridge it to your network. YEMU only talks to it through qemu-guest-agent, and you can't log in over SSH with a password.

If you have a VM from the old `prepare_vm.sh` script, build it again with `yemu vm create`. Those used a NAT network and the same password for everyone, `analysis-password`.

### Every run starts clean and has limits

If the snapshot can't be restored, or the VM, the guest agent or the copying fails, the run is marked `failed` and the sample never starts. The VM is always switched off at the end, also after a crash or an interactive session. If you run samples by hand, start from the snapshot every time.

You can change these limits under `[analysis]`:

| Setting | Default | What it does |
|---|---|---|
| `timeout` | 900 s | The analysis stops and the VM is switched off |
| `max_sample_mb` | 1024 | Bigger samples are refused. You can change it in Settings (**Largest sample**), and 0 means no limit. **Freesize** on the Analyze page (or `--freesize`) skips it. YEMU always checks that the VM has room for the sample plus 512 MB. A big sample doesn't count against `parser_memory_mb`, because YARA doesn't load it all into memory |
| `max_events` | 20000 | How many events are stored per analysis |
| `max_pcap_mb` | 200 | Bigger captures aren't copied to your computer |

### What comes back is not trusted

Each run gets its own random folder in the guest (`/tmp/yemu-<random>`). Guest commands are quoted, and file names from the guest have to match a strict pattern. The memory scan inside the guest only looks at the sample's own processes.

File names, command lines and URLs from a sample are always shown as plain text in the app, never as HTML. In a terminal, `yemu` prints control characters as `\x1b` so they can't do anything.

### Downloads are checked

- **YARA rules** come from one exact YARA Forge release or git commit, which YEMU writes down. You can pin it with `[rules].ref`. Downloads and files have a maximum size, archives can't write outside the rules folder, and every rule has to compile without `include`. The new set only replaces the old one when all of that worked.
- **App updates** need a valid signature. YEMU's Ed25519 release key signs each release's `SHA256SUMS.txt`, and the app refuses a download if the signature or the checksum is wrong. Someone who takes over the GitHub page can't swap the installer or pass off an old one as new. Signing for Windows itself is ready and waits for the SignPath Foundation to accept YEMU ([Code signing](docs/code-signing.md)).
- **Programs** like QEMU, Volatility and Suricata are only looked up on your PATH, never in the folder you're in, since that may be where your samples are. `[memory].volatility` and `[suricata].path` take a name on PATH or a full path.

## Development

```bash
pip install -e ".[gui,dev]" ruff mypy
ruff check yemu tests && ruff format --check yemu tests && mypy --platform linux && mypy --platform win32 && pytest -q
python scripts/build.py [--installer]   # wheel, sdist, PyInstaller bundle (+ Windows installer), smoke-tested
```

The tests are in `tests/`. They don't need a real VM, and each one gets its own `YEMU_HOME`, so they never touch your data. CI runs them on Ubuntu and Windows with Python 3.10 and 3.12. Pushing a `vX.Y.Z` tag builds and publishes a release.

[CONTRIBUTING.md](CONTRIBUTING.md) has the guidelines.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `Failed to connect socket to '/var/run/libvirt/libvirt-sock': Permission denied` | Add yourself to the `libvirt` and `kvm` groups and log in again. The app falls back to `qemu:///session` automatically. |
| `virt-copy-in` / libguestfs: `cannot access /boot/vmlinuz` | `sudo chmod +r /boot/vmlinuz-*`. The app already sets `LIBGUESTFS_BACKEND=direct`. |
| "VM not found" | Check `virsh list --all`. The name must match exactly. |
| Guest agent timeout | Check that the agent channel exists in the domain XML and that `systemctl status qemu-guest-agent` shows it running in the guest. |
| `malware-analysis` network missing | The app tries to create it. To create it manually, use `virsh net-define <xml>`, then `virsh net-start malware-analysis` and `virsh net-autostart malware-analysis`. |
| `yemu gui` says PySide6 is missing | `pip install -e ".[gui]"`. On Linux, also install `libegl1 libxkbcommon-x11-0 libxcb-cursor0` (the setup script does this). |
| App shows "Mock Mode" | YEMU found no way to run a VM. `yemu doctor` tells you what's missing. |
| Windows: `doctor` reports `tcg` instead of `whpx` | Turn on **Windows Hypervisor Platform** ([how](#windows-from-source)) and reboot. TCG works, but it's slow. |
| Windows: QEMU exits with `WHPX: Unexpected VP exit code 4` | Don't force a CPU model. Remove `-cpu` from `[qemu].extra_args`. YEMU already uses the default CPU model under WHPX. |
| Windows: a zipped sample fails with `[Errno 22] Invalid argument`, or `yemu benchmark` shows many failed Windows samples | Defender on your computer deleted the sample as soon as YEMU unpacked it. In an administrator PowerShell: `Add-MpPreference -ExclusionPath "$env:LOCALAPPDATA\YEMU\unpacked","$env:LOCALAPPDATA\YEMU\captures"`. Defender then skips those two folders. |
| An analysis shows `failed` | The report's banner and `yemu report <id>` show the reason, for example a missing snapshot or an agent that didn't answer. `yemu.log` has the full trace. |
| Database upgrade | You don't need to do anything. YEMU upgrades an older database when it starts. |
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

YEMU is under the [Apache License 2.0](LICENSE). Copyright 2026 Armaan Guha, see [NOTICE](NOTICE). The app comes with the Inter and JetBrains Mono fonts, which are under the SIL Open Font License 1.1.

The logo is an emu, for the "EMU" in YEMU, and its head is the "Y". Use the files in `docs/brand/` as they are: ink on light backgrounds and sand on dark ones. Please don't recolour or stretch them.

[ROADMAP.md](ROADMAP.md) has what's planned next.
