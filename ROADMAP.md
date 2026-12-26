# YEMU roadmap

What's planned, and what's done. Sections 1 to 4 were planned at 0.6.0, and section 5 at 0.9.26. The [changelog](CHANGELOG.md) has the details of each release.

## 1. Close verification gaps

- [x] **Install the Windows installer** on a clean Windows PC. Tested with 0.9.2 on a new Windows 11 VM, for one user and for everyone, including the uninstall. The window didn't fit a 1024x768 screen, which is fixed.
- [x] **Test on real Linux.** Tested on Ubuntu 24.04 under WSL2 with KVM: the setup script, a full run on a libvirt VM, the desktop app and the tarball's `install.sh`.
- [x] **End-to-end test in CI with a real VM.** Every night, and on pull requests that touch the backends, CI builds an Ubuntu VM on QEMU and on libvirt, runs `tests/e2e/dropper.sh` in it and checks the report. It takes about 5 minutes per backend (`.github/workflows/e2e.yml`).

## 2. Trust and hardening

- [ ] **Code-sign the Windows builds**, so SmartScreen and Defender don't warn the first time. The release workflow is ready and waits for the SignPath Foundation, which signs open-source projects for free. We don't plan to buy a certificate. Until then, check downloads against the signed `SHA256SUMS.txt`. See [Code signing](docs/code-signing.md).
- [x] **Isolate host-side parsers.** The sample, its logs and the network capture are read in a separate, locked-down process (`yemu/core/isolate.py`). See the [threat model](docs/threat-model.md).
- [x] **Supply-chain checks.** Dependabot and CodeQL run every week, builds only use packages with a known hash, and each release has a list of what's in it (an SBOM).
- [x] **Branch protection on `main`.** Changes need a pull request with lint and all four test jobs passing. Force-pushes and deleting the branch are blocked.
- [x] **Repository hygiene.** `.idea/` is no longer tracked. Something used to flatten the tables in our Markdown files. We never found it, but `tests/test_docs.py` now fails if a table is broken.

## 3. Better detection

- [x] **Fake network services.** The VM gets fake DNS, HTTP and HTTPS, so samples show who they want to talk to.
- [x] **Threat intelligence (abuse.ch).** The Feodo Tracker, ThreatFox and URLhaus lists are downloaded and compared on your computer. Matches are scored.
- [x] **Disk diffing.** YEMU compares the guest's files before and after the run, copies out dropped programs, scans them and looks them up. (0.9.10)
- [x] **Static analysis.** (0.9.11, `yemu/core/static_info.py`)
  - [x] PE and ELF files: imports, sections, entropy and packers
  - [x] URLs, IP addresses and registry keys written in the file
  - [x] capa, which says what the code could do, with MITRE ATT&CK techniques. It isn't scored.
- [x] **Anti-evasion.** The VM looks like an office PC with an owner, documents and history, the mouse moves and clicks, and you can let a sample run for longer. pafish 0.6 still finds 3 signs of a VM and al-khaser 1.1.0 finds 16. The README says why those stay. (0.9.14, 0.9.54 and 0.9.69)
- [x] **Trace without ptrace.** Linux samples are traced from the kernel with eBPF, so they can't spot strace. strace is still used where eBPF doesn't work.
- [x] **Scoring calibration.** The weights are tuned on 127 real runs, and 40 more are kept apart to check them. The tests fail if a verdict changes. (0.9.9 and 0.9.70, `yemu calibrate`)
- [x] **Network signatures (Suricata).** The ET Open rules run over each capture, and over decrypted HTTPS. An alert of severity 1 adds 15 points, once.
- [x] **Sigma rules.** SigmaHQ's core rules run over what the sample did. A match rated high or critical adds 30 points, once.
- [x] **Malware configurations.** YEMU decodes the settings of Cobalt Strike, Metasploit, Mirai, XorDDoS, AsyncRAT and DcRat, njRAT, XWorm, Quasar, Remcos and Snake Keylogger. The servers in them join the IOCs. (`yemu/core/configs/`)

## 4. Bigger features

- [x] **Windows guest analysis.** YEMU installs a Windows 11 VM by itself and records samples in it with Procmon and Sysmon.
- [x] **Restarts on Windows.** `--reboot` restarts Windows during the run and keeps recording, so you see what starts again. It also works when the sample restarts Windows. (`yemu/core/reboot.py`)
- [x] **Newest Windows by default.** `--distro windows` installs 26H2, and `--windows-version` picks an older build.
- [ ] **Hyper-V backend (opt-in, Windows hosts).** QEMU stays the default. Hyper-V can save a running VM and restore it in seconds, which QEMU can't do on Windows, and it's a stronger wall than QEMU's emulated hardware. YEMU would have to check for a Private virtual switch before every run, use PowerShell Direct and `Copy-VMFile` in place of the guest agent, and capture packets with `pktmon`.
- [x] **Parallel analyses.** Several samples can run at once on copies of one QEMU VM (`[analysis].parallel`, `yemu analyze --jobs`).
- [x] **Export and sharing.** HTML, STIX 2.1 and MISP. (0.9.12)
- [x] **Optional online enrichment.** Hash lookups on VirusTotal and MalwareBazaar, off by default. (0.9.20)

## 5. Next round

- [x] **Password-protected archives.** Give YEMU a zip or 7z and pick the file to run. It tries `infected` and other usual passwords, and unpacks the file in the locked-down process.
- [x] **Screenshots of the guest.** One every few seconds, shown in the report.
- [x] **Decrypt HTTPS in the fake internet.** You see the whole request and not only the server's name. Each run gets its own certificate authority.
- [x] **Search.** One search over every analysis on your computer, for hashes, addresses, paths, registry keys, command lines, ATT&CK IDs and rules (`yemu search`).
- [x] **Similar samples.** A report lists earlier analyses that look like it, using a fuzzy hash (TLSH) and what they have in common (`yemu similar`).
- [x] **Analyze a URL.** YEMU follows the link, redirects and downloads, and runs what's at the end. Private addresses are refused.
- [x] **Memory forensics.** YEMU saves the guest's memory at the end of the run and reads it with Volatility 3.
- [x] **Dump cleanup.** Old memory dumps are deleted after a few days, or when you say so. (0.9.50, `yemu cleanup`)
- [x] **Detection benchmark on real samples.** `yemu benchmark` runs a list of files and says how often YEMU was right. The first run, on 2026-12-21, had 67 samples from MalwareBazaar and 55 benign programs. 87.5% of the verdicts were right, 80.3% of the malware was detected and 3.7% of the benign files were wrongly flagged. Those numbers are too low to go by: files only ran for about 5 seconds, and memory forensics and Suricata weren't working. It ran again on 0.9.77, for 2 minutes per file with everything on: 90.8% right, 93.9% of the malware detected and 13.2% of the benign files wrongly flagged (7 of 53). Three runs failed and aren't counted. 0.9.78 fixes the false alarms that run showed, but the whole set hasn't been run on it yet.
- [x] **Process dumps.** Suspicious parts of the sample's memory are copied out of Linux guests and scanned with YARA. (`yemu/core/process_dumps.py`)

## 6. Live and interactive

Watching a run while it happens, and using the VM while YEMU records.

- [x] **Event bus.** Findings are published as they happen, and the database, the log and the live views all listen. (`yemu/core/events.py`)
- [x] **Monitored interactive sessions.** Use the VM yourself while YEMU traces and scores the sample. What you do is kept apart.
- [x] **Live events.** Processes show up in the log while the sample runs. The full log is still read at the end. (`yemu/core/live.py`)
- [x] **Live analysis page.** Processes, connections, file and registry changes and the score so far. (0.9.42)
- [x] **VM screen inside the app.** Use the VM's screen on the Analyze page, with YEMU's own VNC client. (`yemu/gui/vm_screen.py`)
- [x] **The real internet for one run.** Through your own Tor, proxy or VPN and a second VM, with limits and a stop button. CI tests the isolation against a hostile gateway and guest. (`yemu/core/internet.py`, `tests/e2e/internet.py`)
- [x] **A VPN as the exit of an internet run.** Connections are tied to the VPN's adapter, so they can't fall back to your normal one.
- [x] **Process graph.** Processes, the files they dropped and the hosts they reached. Click one to see its events. (0.9.43)
- [x] **Automated interactivity.** YEMU opens attachments and links and clicks through dialogs, like a person would. (`yemu/core/interactivity.py`)
