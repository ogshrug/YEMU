# YEMU roadmap

Planned work, in priority order (sections 1–4 date from 0.6.0; section 5 is the next round, from 0.9.26). Tick items off as they land and move them to the [changelog](CHANGELOG.md).

## 1. Close verification gaps

- [x] **Install the Windows installer** on a clean Windows PC. Done with the 0.9.2 installer on a clean Windows 11 VM: the per-user install as a standard user (Start Menu and desktop shortcuts, the PATH option, `yemu doctor`, first launch) and its uninstall, which keeps the user data, plus the all-users install. First launch showed the window didn't fit a 1024x768 screen; fixed.
- [x] **Test on real Linux.** Done on Ubuntu 24.04 under WSL2 with KVM: `scripts/setup_linux.sh`, building, detonating in, starting, stopping and deleting a libvirt VM, the Qt desktop app, and the tarball's `install.sh`. The fixes are in the CHANGELOG. `scripts/prepare_vm.sh` was not run: it only works through zenity dialogs, and `yemu vm create` does the same job.
- [x] **End-to-end test in CI with a real VM.** `.github/workflows/e2e.yml` runs nightly (and on PRs that touch the backends): it builds an Ubuntu VM with `yemu vm create` on the runner's KVM, with both the qemu and libvirt backends, detonates `tests/e2e/dropper.sh` and checks the report with `tests/e2e/check.py`. About 5 minutes per backend.

## 2. Trust and hardening

- [ ] **Code-sign the Windows builds** (Release workflow ready: SignPath steps, version information on the executables, signature checks; turns on with the repository settings in [docs/code-signing.md](docs/code-signing.md). Waiting on the SignPath Foundation application.) (installer and executables) so SmartScreen and Defender don't warn on first run. No paid certificate is planned; the free option is applying to the SignPath Foundation (open-source signing). Until then the builds stay unsigned, and the signed `SHA256SUMS.txt` is what users and the updater verify.
- [x] **Isolate host-side parsers.** The YARA static scan of the sample, the strace archive, the Procmon log and the PCAP are parsed in a locked-down worker process (`yemu/core/isolate.py`): memory, CPU and file-size limits, no child processes, no new files or sockets on Linux, Low integrity on Windows, JSON results. See [docs/threat-model.md](docs/threat-model.md).
- [x] **Supply-chain checks:** Dependabot (pip and GitHub Actions, weekly), CodeQL code scanning (Python and Actions, on every PR and weekly), a hash-pinned build lockfile (`packaging/build-requirements*.txt`, installed with `--require-hashes`), and a CycloneDX SBOM per platform attached to each release.
- [x] **Branch protection on `main`:** merges need a PR with lint and the four test jobs green; force-pushes and deletion are blocked.
- [x] **Repository hygiene:** `.idea/` is untracked and ignored. The tool that flattened Markdown tables wasn't found (no reformat-on-save in the IDE settings) and hasn't struck since; `tests/test_docs.py` now fails if a table in the docs is broken.

## 3. Better detection

- [x] **Fake network services.** Simulate DNS, HTTP and HTTPS inside the isolated network (INetSim-style) so samples reveal their C2 requests and second-stage downloads instead of just failing to connect.
- [x] **Threat intelligence (abuse.ch).** Feodo Tracker, ThreatFox and URLhaus lists downloaded and matched locally against the sample's connections, the fake internet's DNS, HTTP and TLS logs, and the sample's hash. Scored and shown under "Why this verdict"; `yemu intel update/status/lookup` and a Settings section.
- [x] **Disk diffing.** After each run, compare the guest disk against the `clean-baseline` snapshot to find dropped, modified and deleted files that strace doesn't attribute. (0.9.10: file lists before and after the run, compared in the guest; dropped programs copied out, YARA-scanned and looked up)
- [x] **Static analysis:** (0.9.11: `yemu/core/static_info.py`, in the locked-down worker; scored signals, embedded indicators looked up)
  - [x] PE and ELF parsing: imports, sections, entropy, packer detection
  - [x] string extraction (URLs, IPs, registry keys)
  - [x] capa capability detection, mapped to MITRE ATT&CK techniques (capa and vivisect in the locked-down worker; Capabilities tab, HTML/PDF, STIX attack patterns, MISP galaxy tags; not scored)
- [x] **Anti-evasion.** Make run length configurable per sample, simulate user activity, and reduce obvious VM and strace artefacts. (0.9.14: SMBIOS/ACPI/disk names, Intel MAC for new VMs, mouse movement, `--wait`; 0.9.54: lived-in guests with an owner, documents, history and software presets, and a time zone and locale per run; then the host's CPU name and no hypervisor bit on WHPX, and mouse clicks)
- [x] **Trace without ptrace.** An eBPF monitor for Linux guests, so `TracerPid` doesn't give strace away. (bpftrace program, records converted to strace's format and parsed in the locked-down worker; `[analysis].tracer`, falls back to strace)
- [x] **Scoring calibration.** Build a labelled benign and malicious corpus. Tune the weights in `[scoring]` and `core/heuristics.py` against it, then keep the corpus as a regression test so score changes are measured. (0.9.9: 57 real traces in `tests/corpus`, `yemu calibrate`)
- [x] **Network signatures (Suricata).** ET Open over each run's capture, and over the fake internet's decrypted HTTPS in a pass of its own; shown, not scored yet. (`yemu/core/suricata.py`; Suricata is the user's install, run with the parser worker's limits)
- [x] **Sigma rules.** SigmaHQ's core rules over each run's events, laid out as Sysmon's log sources; shown with name and author, not scored yet. (`yemu/core/sigma.py`, pySigma's SQLite backend, the queries run in the locked-down worker)
- [x] **Malware configurations.** Cobalt Strike, Metasploit stagers, Mirai, XorDDoS and AsyncRAT/DcRat configurations decoded from the sample, dropped files and dumps; C2s join the IOCs. (`yemu/core/configs/`, one module per family, in the locked-down worker)

## 4. Bigger features

- [x] **Windows guest analysis.** Procmon and Sysmon collection, parsed in the worker and reduced to the sample's process tree, and unattended Windows 11 guest provisioning on the QEMU backend. (`yemu/core/windows_guest.py`, `procmon.py`, `sysmon.py`)
- [x] **Restarts on Windows.** `--reboot` restarts a Windows guest after the sample's wait and keeps monitoring through the next logon, so persistence is seen running; a restart the sample causes is followed too. (`yemu/core/reboot.py`)
- [x] **Newest Windows by default.** `--distro windows` installs the newest Windows 11 evaluation YEMU pins (26H2), with `--windows-version` for older builds; the ISOs are SHA-256 pinned. (`VMProvisioner.WINDOWS_ISOS`)
- [ ] **Hyper-V backend (opt-in, Windows hosts).** QEMU stays the default. Hyper-V adds saved-state checkpoints that restore in seconds (QEMU can't save RAM under WHPX) and a stronger boundary than QEMU's emulated devices. YEMU must enforce a Private virtual switch on every run, use PowerShell Direct and `Copy-VMFile` in place of the guest agent, and capture packets with `pktmon`.
- [x] **Parallel analyses.** A job queue plus linked-clone VMs (qcow2 overlays on one baseline), so several samples run at once. (QEMU: clones per slot, `[analysis].parallel`, `yemu analyze --jobs`)
- [x] **Export and sharing.** HTML reports, plus STIX 2.1 and MISP export of IOCs and findings. (0.9.12: `yemu export`, report page Export menu)
- [x] **Optional online enrichment.** VirusTotal and MalwareBazaar hash lookups, off by default, with API keys stored in config. (abuse.ch's network lists are already matched offline, see section 3.) (0.9.20: `[enrichment]`, Settings → Online hash lookups)

## 5. Next round

- [x] **Password-protected archives.** Submit a zip (or 7z) the way malware is usually shared, with the password `infected` tried by default. It's unpacked on the host inside the locked-down parser process, with limits on size, file count and nesting, and you pick which file inside it to run, so a sample never has to be unpacked by hand on the analyst's machine. (zip with ZipCrypto or AES, and 7z, through pyzipper and py7zr; `[analysis].archive_passwords`, `yemu analyze --member/--password/--no-unpack`)
- [x] **Screenshots of the guest.** A frame of the guest's screen every few seconds while the sample runs (QEMU's `screendump`), shown in the report as a filmstrip. Ransom notes, fake error boxes and installer windows show up there even when the logs say little. (QEMU `screendump` and libvirt screenshots; `[analysis].screenshot_interval`, `max_screenshots`; Screenshots tab and HTML export)
- [x] **Decrypt HTTPS in the fake internet.** A per-VM YEMU certificate authority trusted inside the guest lets the fake internet finish TLS handshakes and log the real requests (method, host, path, headers) instead of only the server name. (a CA per run, trusted in the guest's system store, Firefox and the Windows Root store; certificates signed in the guest with the standard library; `[fakenet].tls = "decrypt"`, the default)
- [x] **Search.** One query across every local analysis: hashes, domains, IPs, URLs, paths, registry keys, command lines, ATT&CK IDs and rule names, from the History page or `yemu search`. (`yemu/core/search.py`)
- [x] **Similar samples.** A fuzzy hash (TLSH) for each sample plus shared IOCs and YARA rules, so a report lists earlier analyses that look like it. (TLSH in pure Python, or py-tlsh when installed; shared YARA rules, domains, URLs, IPs, embedded indicators, imports and dropped files, with the guest OS's own traffic left out; Similar tab, `yemu similar`)
- [x] **Analyze a URL.** Open a link in the guest's browser (or fetch it), follow redirects and downloads, and run what it delivers. (fetched on the host, directly or through `[url].proxy`, never from private addresses; redirects, refreshes and the page's download link followed; chain in the report and checked against abuse.ch; `yemu analyze <url>` and the Analyze page)
- [x] **Memory forensics.** Dump the guest's memory at the end of the run and run Volatility 3 on it (processes, injected code, sockets). The largest of these: dumps are gigabytes and Volatility needs symbols per guest kernel. Done: QEMU and libvirt dumps, Volatility in the confined worker, Linux symbols from the Abyss-W4tcher index, a Memory tab and two scored findings.
- [x] **Dump cleanup.** Kept and left-over memory dumps and process dumps are deleted once they're older than `[memory].cleanup_days`, or kept until you delete them: one button in Settings switches automatic and manual. (0.9.50: `memory_forensics.cleanup`, `yemu cleanup`)
- [x] **Detection benchmark on real samples.** `yemu benchmark` runs a labelled manifest (SHA-256, expected verdict, family) and reports accuracy, false positives and negatives, failures, time to verdict and misses by family. First real run (2026-12-21, 67 MalwareBazaar samples and 55 benign programs on Windows 11 and Ubuntu guests): 87.5% of verdicts right, 80.3% of malware detected, 3.7% false positives. Most misses were Vidar, DarkGate and Formbook; these choose the next detection work.
- [x] **Process dumps.** The sample's executable regions that are writable or have no file behind them, copied out of a Linux guest at the end of the run, saved by SHA-256 and YARA-scanned in the worker; scored as injected code. (`yemu/core/process_dumps.py`)

## 6. Live and interactive

Watching a run as it happens, and using the VM while it's recorded.

- [x] **Event bus.** Every finding of a run is published as it happens, numbered per analysis, and the database, the progress log and live views subscribe to it. (`yemu/core/events.py`; the stored events and reports are unchanged)
- [x] **Monitored interactive sessions.** Use the VM yourself while the sample is traced and scored, with Add time and Stop and report. (eBPF follows every new process on Linux; the processes that open the sample or its drops are scored, the rest kept as manual activity; Procmon on Windows)
- [x] **Live events.** Linux eBPF events and Windows Sysmon events read while the run goes on, not only at the end. (`yemu/core/live.py`, `yemu/core/sysmon.py`: a preview on the event bus; the end-of-run parse stays the record)
- [x] **Live analysis page.** The process tree, connections, file and registry changes and the score so far, while the run is active. (0.9.42: `yemu/gui/live_panel.py` on the Analyze page, fed by the event bus)
- [x] **VM screen inside the app.** During an interactive session the VM's screen is drawn on the Analyze page beside the live panels; click into it to use the guest, Ctrl+Alt+Del for Windows. YEMU's own VNC client, no new dependency: a unix socket on Linux, mutual TLS on `127.0.0.1` on Windows, with certificates made for each start of the VM. (`yemu/core/rfb.py`, `yemu/gui/vm_screen.py`)
- [x] **The real internet for one run.** `--internet tor` or `proxy`: the analysis VM is cabled to a gateway VM with no way out, and the host makes each connection through the exit, after checking address, port and limits, with a kill switch. Isolation is tested in CI against a hostile gateway and guest. (`yemu/core/internet.py`, `yemu/core/gateway_vm.py`, `tests/e2e/internet.py`)
- [x] **A VPN as the exit of an internet run.** Connections tied to the VPN's network adapter, so they can't fall back to the normal one.
- [x] **Process graph.** Processes, the files they dropped and the hosts they reached, with spawn, injection, drop, ran and connect edges; click a node to filter the events. (0.9.43: `yemu/core/process_graph.py`, the report's Graph tab)
- [x] **Automated interactivity.** Email attachments, the links in documents (rewritten links unwrapped, QR codes decoded) and what they download are opened in the guest, and installer, UAC, security-warning and macro dialogs are clicked through. (`yemu/core/lures.py` in the worker, `yemu/core/interactivity.py`, `yemu/guest/interact.ps1`; `[analysis].interactivity`)
