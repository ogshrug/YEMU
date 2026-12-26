# Changelog

## 0.9.78 (2026-12-26)

- Far fewer false alarms on ordinary Windows apps. With samples running for two minutes, installers had time to open the app they installed, and YEMU flagged Discord, Firefox, VS Code and others for what they did next.
  - A validly signed Windows file isn't flagged just for going online, setting up autostart and updating itself (`[scoring].signed_ordinary_max`). Everything else still counts in full, and the report says who signed the file.
  - A browser using its own profile no longer counts as stealing browser data, and neither does Edge when a sample opens a web page.
  - Windows' own `WalletService.dll` isn't a wallet, and Winsock's list of programs isn't an autostart.
  - An installer that looks for a file, makes it and deletes it again no longer looks like it deleted someone else's file. YEMU kept only the first of those steps. Old packages cleared from Windows' package cache don't count either.
  - A YARA match in a program that the sample's own publisher signed counts as a loose one, and so does a rule for tools that ordinary installers use too.
  - A folder named on a command line no longer counts as a downloaded file that was run.
  - Apps signed under a newer root certificate count as signed. Windows downloads such certificates when it needs them, which the VM can't, so YEMU brings the common ones.
  - A program on a malware list doesn't make its installer malware when the same publisher validly signed both. Criminals ship real tools too.
  - What the Windows Installer service does by itself (hiding its folder, checking certificates online, listing the installed files in the registry) isn't counted against the sample.
  - A validly signed installer that runs a helper script from its temporary folder no longer matches as a Sigma hit.
- Samples over 1 GB are refused by default (there was no limit). Change it in Settings under **Largest sample**, where 0 means no limit. A limit you already set stays as it is.
- **Freesize**, a button on the Analyze page (`yemu analyze --freesize`), takes a sample of any size until you press it again.
- A file inside a zip or 7z can be as big as any other sample. It was limited to 256 MB.
- **Create VM** has dropdowns for memory and CPUs, with **Custom** for any other value, and shows a recommended disk size. New Windows VMs get 6 GB and 4 CPUs unless you choose otherwise (they got 4 GB and 2).
- A run whose behaviour trace could not be read out of the VM counts as failed. It used to count as completed, usually with the verdict clean.
- A Windows program that asks for administrator rights now gets them, as if the person had clicked Yes. Windows refused to start such samples, so YEMU called them clean without having run them.
- Administrator prompts are approved from the moment a sample starts. A sample that asked within the first seconds was left waiting for an answer that never came.
- `.msi` packages really install now. Windows gave up on most of them without administrator rights, and YEMU called them clean. What the Windows Installer service does for a sample is recorded too.
- The report says when Windows Installer gave up on an `.msi` package, because a clean verdict means little then.
- A program the sample drops is followed when Explorer, a scheduled task or a service starts it, not only when the sample does.
- A Linux sample that shuts down or breaks the VM no longer makes the run fail: YEMU uses what it recorded until then.
- A sample Windows can't start (damaged, or made for another processor) counts as failed instead of clean.
- A sample that restarts Windows while YEMU collects the logs, or stops other programs from starting, no longer makes the run fail.
- YEMU tries a few times to reach a VM that stops answering for a moment, instead of failing the run.
- A sample that asks for the same missing files millions of times, as Mirai does, no longer makes the run fail with a trace too big to read. If a trace is still too big, the report says how many events are missing.
- A new built-in YARA rule recognises cryptocurrency mining programs, also when they have no pool to mine for and quit at once. A miner you run on purpose is rated suspicious too.
- New scored behaviour, +45 each:
  - keeps starting copies of itself, as packed malware does to unpack
  - deletes itself on Windows (`cmd /c del`), which was only scored on Linux
  - goes through a list of six or more servers, unless it is validly signed
  - asks several services for its own public address
  - logs in to an IRC server, as bots such as Tsunami do for their orders
  - copies itself somewhere under another name, unless it is validly signed
  - runs a program straight from memory on Linux (+60 when it also poses as a system program)
  - tries four or more autostart places on Linux that it has no rights to
  - goes to Dropbox, Pastebin or a similar site for a file somebody shared there
  - looks for a sandbox and quits within 15 seconds without doing anything (unsigned Windows programs with a window)
- A Linux program in a temporary or home folder that calls itself `/usr/sbin/sshd` or another system program while it runs gets +60, as one posing as a kernel thread already did.
- A Windows file whose signature was made for another file gets +35 (`[scoring].forged_signature`). Malware copies signatures to look trustworthy.

## 0.9.77 (2026-12-25)

- `yemu benchmark` measures YEMU properly. It ran files for as long as the config said, which could be a few seconds, and never captured the network, so Suricata had nothing to read. Files now run for up to 120 seconds unless the list says otherwise, and the network is captured.
- The benchmark's results say which YEMU version, running time and engines they were measured with, and which engines failed. It warns before it starts if an engine is missing or files run for under a minute.
- Fixed: `yemu update suricata` never worked on Windows.
- capa stops after 5 minutes instead of 10 (`[analysis].capa_timeout`), and the report says when it was stopped. Before, the Capabilities tab said that only PE and ELF files are analysed.
- Two behaviours of malware the first benchmark missed are now scored, +45 each: running an AutoIt script the sample brought along (DarkGate), and contacting both Telegram and Steam, where stealers such as Vidar keep their server's address. No benign file in the benchmark did either.
- Dependabot no longer edits the release builds' locked requirements, which it can't do without dropping most of them.

The rest comes from reading through the whole app for code that did nothing, didn't work or was slow.

Fixed:

- Sigma: 73 of the 100 rules about registry values could never match, because the value a program wrote never reached them. "Disable Windows Defender Functionalities Via Registry Keys" is one of them.
- PDF reports listed DNS and web requests as "Connect to unknown:unknown", and called alerts that count toward the score unscored.
- On Windows guests, the files a sample changed were labelled as seen by strace. Process Monitor saw them.
- Searching inside analyses now finds a renamed file by its old name too.
- YARA rules page: the red or green of a validation result stayed when you opened another file.

Faster:

- Windows runs no longer wait 30 seconds for Process Monitor to report that it started, and make fewer trips into the guest.
- The list of a Windows guest's files, made before and after each run, is made about three times as fast.
- Process Monitor's log is read 1.5 to 1.9 times faster, and TLSH is worked out about twice as fast, while the VM runs.
- Suricata, Sigma and the threat lists are checked while capa is still working.
- YEMU notices sooner that a VM has started or stopped, and the `yemu` command starts faster.

Removed:

- The one-page PDF written to the reports folder after every run. Its list of indicators was always empty. **Export PDF** and `yemu export --format pdf` make the full report. The JSON file is still written.
- The second copy of that JSON, in the database (`report_json` in `yemu report`), and unused functions, styles and images across the app.

## 0.9.76 (2026-12-22)

- The README, threat model, roadmap and other documents are rewritten in plainer words.
- Fixed in the README: the order of the VM build steps. Software is installed before the VM goes offline.

## 0.9.75 (2026-12-22)

- Fixed: memory forensics took over 10 minutes in pip and source installs that also had the `jsonschema` package, and could run into its time limit. Volatility then checked the kernel's whole symbol file against a schema, about 3 minutes, again for each of its five checks. YEMU now starts it without that check, as the release builds always did: a 3 GB Linux dump that took 14 minutes takes about a minute and a half.
- Memory forensics is quicker in the release builds too: Volatility's index of the symbol files is made once per run instead of once per check.
- A Volatility check that runs out of time says so, instead of printing its whole command line.
- New screenshots in the README.

## 0.9.74 (2026-12-22)

A security review of the whole app, and a round of interface work.

Security:

- Windows: YEMU could start a program lying in the folder it was run from (a `vol.exe`, `qemu-img.exe` or `taskkill.exe` next to your samples) instead of the real one. Tools are now looked up in PATH folders only, Windows' own tools are started by full path, and parser workers start in an empty private folder.
- Tooltips and path labels drew text from a sample as HTML, so an `<img>` in a file name or URL could make the app load a file or a network share. They are plain text now.
- `yemu` printed file names and command lines as they were, so a sample could send escape codes to your terminal. Control characters are shown as `\x1b` and the like.
- libvirt: the check for networks that reach the internet stops the run when it can't read the VM's interfaces, and refuses interface types it doesn't know. The network is checked again after a snapshot revert, which can bring back older network settings.
- Synced YARA rules can't `include` other files, and a rule set is capped at 256 MB unpacked.
- An older signed release can't be offered as an update.
- Fetching a URL refuses private addresses written as NAT64 or IPv4-compatible IPv6, and stops after 15 minutes.
- Malformed replies from a guest agent, trace lines and fake-internet log lines are skipped or reported instead of ending the run with an error.
- The relay's log message no longer shows the proxy's password, and `config.toml` is saved atomically, readable only by you.
- A VM that didn't power off after a run is now reported. Before, the failure was silent on some backends.
- The release job installs its signing library by hash, before the step that holds the signing key, and only that job can write to the repository.

New:

- Delete analyses, with their reports, captures, screenshots and dropped files: **Delete** on the History page (or `Del`, or a right-click), and `yemu delete <id>... --yes`.
- Quitting during an analysis powers the VM off first. Before, it was left running with the sample in it.
- Quitting with unsaved changes to a YARA rule asks first.
- `Ctrl+F` goes to the page's search box; `Enter` opens the selected report; the page list and the drop zone work from the keyboard.

Changed:

- The sample and environment can't be changed during a run. Before, choosing another sample deleted a fetched one that was still in use.
- History says so when nothing matches a search or filter.
- A result from the mock backend says that nothing was executed.

Fixed:

- Windows: memory forensics failed with "No module named 'volatility3'" when Volatility was installed with `pip install --user` (or by a pip without administrator rights).
- With a report open, clicking its page in the sidebar did nothing.
- **Ctrl+Alt+Del** showed in runs that weren't interactive sessions.
- Disabled buttons had icons too pale to see.
- The backend's status dot kept its old colour after a theme change.

## 0.9.73 (2026-12-22)

- Real-internet runs, reviewed by trying to break their rules. Three fixes:
  - If the gateway VM stops mid-run, the internet is cut, and YEMU stops connecting to the gateway's port on this computer. Before, it kept connecting and would have handed the run's token to whatever took the port next.
  - Which addresses count as private no longer depends on the Python version. On 3.10, Python's own check called 192.0.0.0/24 (IETF protocol assignments) public, so a connection there could get out; YEMU now lists the special-purpose ranges itself.
  - A proxy exit is checked like a VPN: if the internet sees this computer's own address through it (a proxy on this computer with no way out of its own), the run doesn't start.
- New tests for each attack tried: every spelling of a private address, IPv6, DNS outside the exit, odd ports and junk from a hostile gateway, a gateway that dies, and a proxy that doesn't hide this computer. `tests/e2e/internet.py` (a real Ubuntu VM on QEMU/WHPX) and `tests/e2e/vpn.py` (WireGuard, as root) pass.

## 0.9.72 (2026-12-22)

- A warning before a Windows VM's 90-day evaluation runs out: `yemu doctor`, `yemu vm list` and the VMs page say so when fewer than 14 days are left, and once it has ended (Windows then shuts itself down every hour). YEMU now records when it builds each VM, and whether from the evaluation; VMs built before count from the day their folder was made.

## 0.9.71 (2026-12-22)

- The orchestrator's stages moved to their own modules in `yemu/core/stages/` (Linux tracing, the fake and real internet, Windows, memory, collection, scoring), so `orchestrator.py` holds the pipeline itself: 718 lines, down from 1,828. Nothing changes in what a run does.

## 0.9.70 (2026-12-22)

- The calibration corpus has 167 real traces, up from 57: 70 real malware and benign runs from the detection benchmark join the 57 cases the weights are tuned on, and 40 more are held out (`tests/corpus/heldout`), never tuned on, to measure the weights on runs they weren't fitted to (38 of 40 right, no false positives). `yemu calibrate run tests/corpus/heldout` shows it.

## 0.9.69 (2026-12-22)

- Harder to tell from a PC. Measured on a Windows 11 guest, pafish 0.6 now detects 3 checks (was 6) and al-khaser 1.1.0 detects 16 (was 30); the README says why each remaining one stays.
  - The simulated user clicks about every 2 seconds and double-clicks about every 3, where samples that wait a few seconds for a click saw none.
  - Dialogs are clicked with the pointer on the button, as a person's is.
  - Disguised VMs describe the hardware of a desktop PC: caches, port connectors, slots, voltage, temperature and current probes, fans and onboard devices. The processor and memory no longer say QEMU.
  - New Windows VMs get a 128 GB disk (thin: it takes only the space the guest writes) and an ordinary DVD drive name.
- Fixed: a failed guest agent call could be reported with an empty reason ("guest agent failed: "); it now names the error, a timeout for example.

## 0.9.68 (2026-12-22)

- Fixed: History could show an out-of-date list. When two reloads overlapped (a run ending while you open the page), the older one could come back last and replace the newer list, or empty the results of a search inside the analyses.
- Fixed: the app sometimes handled a background task's result in the middle of the code that started it, when the task had already finished by the time it was handed over. Results now always arrive afterwards. This made the end-to-end GUI test fail now and then under load.

## 0.9.67 (2026-12-22)

- Malware configurations for five more families, the ones the detection benchmark caught but YEMU couldn't describe: njRAT, XWorm, Quasar (1.4 and later), Remcos (including LZNT1-compressed settings) and Snake Keylogger (SMTP, FTP and Telegram exfiltration settings). Their C2 addresses join the IOCs, as before.
- Fixed: the AsyncRAT extractor never ran on AsyncRAT 0.5.8 builds, because its YARA rule looked for "Input can not be null." and those builds say "input". On Linux it never decoded any AsyncRAT or DcRat configuration either: it loaded its cipher after the parser worker had locked itself down, which Linux refuses.

## 0.9.66 (2026-12-22)

- Sigma and Suricata now count toward the score, once per run: a Sigma rule rated high or critical +30 (`[scoring].sigma_match`), a Suricata alert of severity 1 outside ET Open's INFO, POLICY and HUNTING rules +15 (`[scoring].suricata_alert`). Both show under "Why this verdict". Weights you changed are kept (`weights_version` 3). In the detection benchmark this turned one missed Formbook into suspicious and changed nothing else.
- `yemu benchmark --rescore`: score a finished benchmark again with the current weights, without running anything.
- Calibration cases now record the Sigma rules and Suricata alerts that matched, and are scored with them.

## 0.9.65 (2026-12-22)

- `yemu benchmark <manifest.json>`: runs a labelled set of files (SHA-256, expected verdict, family) through the full pipeline in turn and writes a table: verdict accuracy, detection and false-positive rates, the false positives and negatives, failed runs, average time to verdict and misses by family. Results are saved after each file, so a long run can be stopped and resumed. Files are checked against their SHA-256 before they run.

## 0.9.64 (2026-12-20)

- **Close and report** (orange) and **Stop and kill** (red) on the Analyze page, for every run: end the sample's time now and score what was recorded, or power the VM off and discard the run.
- Interactive sessions no longer end on a timer: they last until you press Close and report or Stop and kill. **Add time** is gone.
- **Open files with**, in Settings or `[[analysis.openers]]`: choose the program that opens a file type in Linux or Windows guests, with `{file}` for the sample.
- Fixed: analyzing a URL refused most websites, because any IPv6 address in their DNS answer was taken for a private one.
- Fixed: `yemu analyze` failed with "No such file" on a zip or 7z given by a relative path.
- Fixed: searching for a file name like `invoice.pdf` or `run.sh` found nothing, because it was read as a domain.
- Fixed: QEMU VMs left their first-boot disc (cloud-init seed or Windows answer file, which holds the password) in the VM folder for good, even after the VM was deleted. It's now removed once the VM is set up, and with the VM.
- Security: the `analyst` password of new Linux VMs is no longer written in the cloud-init seed ISO, which the hypervisor's user can read; it's set through the guest agent instead.
- CI: workflows run with a read-only token, and the signing action is pinned to a commit.

## 0.9.63 (2026-12-18)

- Security: a file a sample dropped is saved on the host under its hash, which the VM reports. A sample with root in the VM could report a path instead and make YEMU write outside its folder. Only 64 hex digits are accepted now.
- Security: the `analyst` account that samples run as had passwordless `sudo`, so a sample could take root in the VM. New VMs no longer get it, and each run takes it away on older VMs before the sample arrives.
- Fixed: on KVM (Linux hosts), or TCG with a memory snapshot, a run with the real internet started on the previous sample's disk, because the snapshot's memory can't be used on the gateway's network and the disk wasn't reverted on its own. Windows hosts with WHPX weren't affected.
- Fixed: when a run with the real internet failed or timed out early, the sample stayed online while the run was scored, and what it sent wasn't recorded. It's now cut off and recorded first.
- Fixed: analyzing a URL crashed on a link or redirect with a broken address, non-English letters or a space. These are now handled the way a browser does.
- Fixed: JSON, STIX and MISP exports labelled local times as UTC, so they were off by your time zone.
- Fixed: HTML, STIX and MISP exports failed on file names that weren't valid UTF-8.
- Fixed: the DNS table's address column title on the Fake internet page was cut off.

## 0.9.62 (2026-12-15)

- `yemu analyze --internet vpn`, or **Real internet through my VPN** on the Analyze page: the real internet for one run through your VPN. Every connection is tied to the VPN's network adapter (`[internet].vpn`, or the Fake internet page), so it fails when the VPN drops and never uses your normal connection. A VPN that shows your own address is refused before the sample starts.
- Fixed: in a run with the real internet, Defender's definition update in a Windows VM could use up the whole 200 MB, and the sample was then cut off. It now gets no answer, like the system's other updates.
- Fixed: on Windows, a network capture over the size limit stayed on the disk, with an error about the file being in use.

## 0.9.61 (2026-12-15)

- Fixed: on the Analyze page, a finished run squashed the progress steps until they couldn't be read and hid **Show reads**, at the window's normal size. The steps are now in two columns, and the right side scrolls when it doesn't fit.
- New screenshots in the README; most were from 0.9.23.

## 0.9.60 (2026-12-15)

- Fixed: memory forensics could take a leftover process record without a name for a process hidden by a rootkit, which made a harmless Linux script malicious (+60). Such records are still listed in the report but no longer scored.

## 0.9.59 (2026-12-15)

- The real internet for one run: `yemu analyze --internet tor` (or `proxy`), or **Internet** on the Analyze page, lets a sample reach its real servers through your own Tor or proxy (`[internet]` in the config; QEMU backend). The analysis VM is cabled to a throwaway gateway VM that has no way out, and YEMU on the host makes each connection after checking it: public addresses only, ports 80 and 443 (the app asks about most others; mail, file sharing and remote desktop are always refused), limits on requests, addresses and data, and a kill switch that closes everything when the exit stops working. Off by default, asked for each run, and never through your own address.
- Fixed: a Windows sample that downloaded a file with `curl -o`, `bitsadmin` or `certutil` was also reported as having run it, which added points to its score.
- Fixed: on Windows guests, YEMU's own `icacls` command was reported as something the sample ran.
- Fixed: the real-internet relay for Windows guests accepted multicast addresses as public ones. It now takes public IPv4 addresses only.
- Docs: the README said a VM that can reach the network only gets a warning; the run has long been stopped instead.

## 0.9.58 (2026-12-15)

- Interactive sessions show the VM's screen inside the YEMU window, beside the live panels: click into it to use the guest (Linux or Windows), with a Ctrl+Alt+Del button. It's YEMU's own small VNC client (raw and CopyRect only, every rectangle bounds-checked, no clipboard or file transfer), so nothing new to install. QEMU's VNC server is now on a unix socket (Linux) or behind mutual TLS with certificates made for each start (Windows), where it used to accept any local connection; new libvirt VMs get a VNC display with no listener, which libvirt connects YEMU to. **Console** on the VMs page opens the same screen for a VM running without a window. On Windows hosts outside VNC viewers can no longer connect. An outside viewer is still used when the backend has no VNC display.
- Fixed: in an interactive session on a Linux guest, programs you opened yourself (a terminal, a browser) could add to the score through the memory check. They are still shown, not scored.
- Fixed: Settings showed no size for the memory dumps on disk if one was being deleted while they were counted.
- Fixed: about 1 in 270 new Windows VMs failed to install, when the random password happened to contain `--`.

## 0.9.57 (2026-12-15)

- Windows guests on WHPX are harder to tell from a real PC: with `[qemu].disguise` on (the default), the processor reports the host's own vendor and model name instead of `QEMU Virtual CPU`, and the hypervisor bit is off.
- The simulated user (`[analysis].simulate_user`) now also clicks and double-clicks now and then, only in the middle of the screen, on the QEMU backend. With lived-in guests, pafish 0.6 detects a Windows 11 guest with 5 checks, down from 9.

## 0.9.56 (2026-12-13)

- Search across every analysis: `yemu search <query>`, or Enter in the History page's search box, finds the analyses holding a hash (the sample, its archive, dropped files, memory dumps), a domain (with subdomains and URLs), an IP, a URL, a file path, a registry key, a command line, an ATT&CK technique (with its sub-techniques) or a YARA, Sigma or Suricata rule; a `kind:` prefix picks the kind. The values are indexed when an analysis is saved (DB schema 4); older analyses are indexed on the first search.

## 0.9.55 (2026-12-13)

- Windows guests can be restarted mid-run to see persistence work: `yemu analyze --reboot` (or **Restart Windows once** in Settings, `[analysis].reboot`) restarts Windows after the sample's wait, starts monitoring again after the logon and watches `[analysis].reboot_wait` seconds (default 120). Procmon's second log follows what the sample left behind (the programs and scripts it wrote, and the ones its autostart values name), so a Run-key program Explorer starts is the sample's again, and anything that starts after the restart is a strong finding. A restart the sample causes itself is followed too, and on WHPX the packet capture carries on across QEMU's restart.
- Fixed: on Windows guests, a process that got the PID of one of the sample's exited processes was counted as the sample's (Procmon's log was followed by PID without noticing the exit), which could add YEMU's own guest-agent commands to the report.

## 0.9.54 (2026-12-13)

- Lived-in guests: new VMs no longer look freshly installed. Before the snapshot, each gets a made-up owner (account name and, on Windows, registered owner and organization; on Linux, a hostname like `maria-thinkpad` instead of the VM's name), dated documents in Documents, Downloads and the desktop, a recent-files list and browser history. Software presets are installed too: Firefox, a PDF reader and 7-Zip by default, and LibreOffice with `--presets ...,office`. Windows installers are pinned by SHA-256 and Linux guests use their distro's packages. `--plain` skips the lived-in look, the Create VM dialog has the same choices, and `yemu vm furnish <name>` furnishes a VM you already have and takes its snapshot again. Each run can also set the guest's time zone and locale (`yemu analyze --timezone Europe/Berlin --locale de-DE`, or `[analysis].guest_timezone` / `guest_locale`).
- Fixed: on Windows 11 24H2 and later, PowerShell's own probe files in `C:\Windows\SystemTemp` (`__PSScriptPolicyTest_*`) counted as the user's deleted files, so a benign PowerShell sample could be scored as destroying data. That folder is now treated like the other temp folders.

## 0.9.53 (2026-12-13)

- `yemu vm create <name> --distro windows` installs the newest Windows 11 Enterprise evaluation, 26H2 (build 26300), instead of 24H2; `--windows-version 25H2` or `24H2` (and a Version choice in the Create VM dialog) installs an older one. The ISOs are now pinned by SHA-256 like the other guest downloads, and `scripts/setup_windows.ps1 -Distro windows` builds a Windows guest.
- Fixed: creating a Windows VM failed in every release since Microsoft replaced Process Monitor with 4.21 (the pinned download no longer matched). YEMU now pins 4.21 (checked: signed by Microsoft).
- Fixed: on Windows 11 26H2, Defender refused to start the guest setup and the per-run Defender switch, because their command lines change Defender's settings. Both now run from a script file in the guest.

## 0.9.52 (2026-12-13)

- Automated interactivity: an automatic run now does what the person a sample is aimed at would. An email's attachments are opened, the links in it and in its PDFs and Office files are followed (Safe Links, URLDefense, Google, Barracuda and Facebook redirects are unwrapped; QR codes in pictures are read), and what they download is saved with the mark of the web and opened. On Windows guests, installer and security dialogs are clicked through, an administrator's elevation goes through without a prompt, and Office runs macros. The stages join the sample's process tree and are scored with it; the report's new Interaction tab lists them. `[analysis].interactivity = false` turns it off. QR codes need zxing-cpp (Apache-2.0), installed with YEMU on Python 3.11 and later.

## 0.9.51 (2026-12-13)

- Malware configuration extraction for Cobalt Strike, Metasploit stagers, Mirai, XorDDoS and AsyncRAT/DcRat: C2 addresses, keys and campaign IDs decoded from the sample, its dropped files and its memory dumps, in the locked-down worker. The report's Config tab and the HTML and PDF reports show them, the C2s join the network IOCs, and a decoded configuration adds `malware_config` (+70).

## 0.9.50 (2026-12-13)

- Memory dumps clean up after themselves: dumps you keep, and any an interrupted run or an older YEMU left (0.9.33-0.9.45 leaked one per run on Windows hosts), are deleted once they're older than 7 days, and so are process dumps (`<id>-dumps`), at start-up and before each analysis. Settings has a Memory dumps card: one button switches automatic cleanup on or off (manual), plus the age, the space dumps use, and Delete all dumps now. `yemu cleanup` does the same from the command line. New settings: `[memory].cleanup` (`auto` or `manual`) and `[memory].cleanup_days`.

## 0.9.49 (2026-12-13)

- Process dumps (Linux guests): at the end of the run YEMU copies the executable regions of the sample's processes that are writable or have no file behind them (injected or unpacked code) out of the guest, with size caps, saves them by SHA-256 and YARA-scans them in the locked-down worker. The Memory tab and the HTML and PDF reports list them; code there counts as injected code, as Volatility's malfind does. `[memory].process_dumps` turns it off.

## 0.9.48 (2026-12-13)

- Sigma: `yemu update sigma` downloads SigmaHQ's core rules (pinned, SHA-256 checked) and converts them with pySigma into SQLite queries, which run over each run's events in the locked-down worker. The report's Sigma tab and the HTML and PDF reports list each match with the rule's name, level and author. Matches aren't scored yet. `yemu doctor` shows the rules.

## 0.9.47 (2026-12-13)

- Suricata: when it's installed, YEMU runs it over each run's capture with the ET Open rules (`yemu update suricata` fetches them through `suricata-update`), and the report's Alerts tab and the HTML and PDF reports list what fired. Alerts aren't scored yet. HTTPS is encrypted in the capture, so the fake internet's decrypted requests are checked in a second pass and listed apart. It runs with the parser worker's limits; `yemu doctor` shows it. The Linux CI job installs Suricata and checks that a known alert fires and a benign capture raises none.

## 0.9.46 (2026-12-13)

- Fixed: on Windows hosts, the guest memory dump wasn't deleted after Volatility read it. QEMU creates the dump read-only, and the cleanup skipped what it couldn't delete, so each run with memory forensics (on by default since 0.9.33) left the guest's RAM, 3 to 6 GB, in `<data>/captures/<id>-memory`. Dumps are deleted now. To free the space from earlier runs, delete those folders (clear the read-only attribute first, e.g. `attrib -r` on the `memory.elf` inside).

## 0.9.45 (2026-12-13)

- Every behaviour finding now carries its MITRE ATT&CK technique IDs, or an explicit none. The report has an ATT&CK tab, grouped by tactic, that keeps techniques seen in the run apart from those capa says the code could use. The HTML and PDF reports have the same table. STIX attack patterns cover both, with `x_yemu_evidence` (`observed`, `possible`), and MISP events get `yemu:attack-observed` / `yemu:attack-possible` tags as well as the galaxy tags.

## 0.9.44 (2026-12-13)

- Fixed: the Windows installer, portable zip and Linux tarball of 0.9.40-0.9.43 left out Sysmon's configuration (`yemu/guest/sysmon.xml`). From those builds, Windows guests got no Sysmon; pip and source installs were fine. A test now checks that the bundle carries every guest file.

## 0.9.43 (2026-12-13)

- The report has a process graph: processes, the files they dropped and the hosts they reached, with arrows for spawn, injection, file drop, running a dropped file, and connections. Click a node to see that process's events, or the events that mention that file or host. Graphs over 400 nodes say how many aren't drawn.

## 0.9.42 (2026-12-13)

- The Analyze page shows the running analysis live: process tree, network connections, file and registry changes, detections and the score so far. Reads are hidden unless **Show reads** is ticked. Guest text is shown as plain text, and each table shows at most 5,000 rows.

## 0.9.41 (2026-12-13)

- Fast start on KVM: the baseline snapshot now keeps the running guest's memory (QEMU's `savevm`), and a run restores it (`-loadvm`) instead of booting, then sets the guest's clock. WHPX can't save a running guest, so Windows hosts keep the cold boot. `[qemu].memory_snapshots = false` turns it off. VMs made before this keep booting until they're made again. libvirt already restored a running snapshot; its guest clock is now set after the revert too.
- Each run reports how long after submission the sample started, and when the VM was ready.
- The guest agent is asked every second while a VM boots, instead of every 5 s.
- The e2e job compares a run from the memory snapshot with a cold boot on KVM.

## 0.9.40 (2026-12-13)

- Windows guests run Sysmon alongside Process Monitor. The progress log shows the sample's processes live, usually within a few seconds. The report and the score gain what Procmon doesn't see: threads started in processes that were running before the sample (injection), lsass.exe opened (decisive on its own), process images replaced in memory, DNS queries, and unsigned modules loaded. Procmon stays the record for processes, files and the registry, so existing verdicts don't change.
- Sysmon stopped, or an event log cleared, during a run is reported as a finding.
- Sysmon is a pinned, SHA-256-checked download like Process Monitor. New Windows VMs get it when they're made; older ones get it at the start of each run.
- Guest commands finish sooner: YEMU checks whether a command is done after 50 ms, then less and less often, instead of once a second. Most of them took a second or more; now many take well under one.
- Tests can't reach the network: any real HTTP request fails the test.
- Removed the unused `BehaviourMonitor.parse_procmon_csv` stub.

## 0.9.39 (2026-12-13)

- Live events from Linux guests traced with eBPF: about once a second YEMU reads what the trace gained and shows each new process in the progress log as it starts (`Live: curl started (PID 1234): ...`), within a second or two. They're published on the event bus as `live` events for live views. They're a preview: not stored, scored or reported. The full trace is still parsed at the end, and that's what the report and score use, so they're unchanged. strace guests stay end-of-run only.
- The chunks are parsed by one long-lived worker per run, with the parser worker's limits and lockdown. If it crashes, a new one starts, up to three times; after that the live view stops and the run goes on.

## 0.9.38 (2026-12-13)

- An interactive session is now an analysis: you use the VM while YEMU records it as usual (fake internet, tracer, screenshots, memory dump, collection) and scores it. You start the sample yourself. Before, the console opened with nothing traced and no score.
- The Analyze page shows the time left, **Add time** (two more minutes) and **Stop and report**. `[analysis].timeout` stays the ceiling. The mouse isn't moved for you during a session.
- On Linux the eBPF tracer follows every process started during the session. Scored: the processes that run or open the sample, or a file it dropped, and what they start. Your other activity is kept in the report as manual activity, unscored. On Windows, the processes whose command line names the sample, as in an automatic run.
- The VM is powered off when the session ends, like after any run.
- The session's one-time password for the guest account is set through the guest agent (`guest-set-user-password`), not a command line, and the log file keeps `(shown in the app)` in its place. Before, it was written to `yemu.log`.
- On Windows hosts the VM's console window is QEMU's SDL window instead of its GTK one. With the GTK window, an interactive session's Ubuntu guest froze about a minute after boot under WHPX, in each of three runs; with SDL it didn't.

## 0.9.37 (2026-12-13)

- Every finding of a run (processes, files, registry, network, YARA, progress stages, screenshots) is now published on an event bus as it happens, numbered per analysis. The database, the CLI's output and the app's log subscribe to it; a live view will come next. What's stored, the reports and the scores are unchanged.

## 0.9.36 (2026-12-13)

- Volatility 3 now comes with YEMU: the Windows installer, the portable zip and the Linux bundle include it, and it's a regular dependency of the Python package (`yemu[memory]` still works but adds nothing). Its license (VSL 1.0) ships with it; see NOTICE.

## 0.9.35 (2026-12-12)

- A parser worker that runs past its time limit is now stopped with every process it started, and its timeout error is reported. On Windows, in a pip or source install (where a venv's `python.exe` is a launcher for the real interpreter), only the launcher was killed: the worker kept running and holding its files, and deleting its temp folder then failed with a `PermissionError` that hid the timeout.
- Tests: the capa worker test analyses a 129-byte ELF instead of the Python executable, which on Linux (an 8 MB binary) took capa over 10 minutes. It now takes seconds on both systems.

## 0.9.34 (2026-12-12)

### Memory forensics
- At the end of each run YEMU writes the guest's RAM to a file and reads it with Volatility 3: code injected into processes (executable memory no file backs), processes hidden from the kernel's list, system calls hooked outside the kernel (Linux), and the network sockets and processes in memory. The report has a new **Memory** tab, and the HTML and PDF reports a Memory section.
- Injected code in the sample's own processes scores +35 (on Windows only a region holding a whole PE file, since .NET's JIT makes the rest in every PowerShell run), a hidden process or hooked system call +60 (`[scoring].memory_injection`, `memory_rootkit`).
- Volatility is optional and not bundled (it has its own license): `pip install volatility3` or `pip install "yemu[memory]"`, or set `[memory].volatility`. `yemu doctor` shows whether it's found.
- It runs on the host while the run collects its logs, each check in a separate process under the parser worker's limits (Low integrity on Windows, no network on Linux).
- Linux kernel symbols are downloaded once per kernel from the Abyss-W4tcher/volatility3-symbols index; Windows symbols come from Microsoft's symbol server.
- The dump is deleted once read, unless `[memory].keep_dump = true`. New `[memory]` settings: `enabled`, `volatility`, `timeout`, `keep_dump`, `symbols_index`.

## 0.9.33 (2026-12-12)

### Changed
- The question about a hard-coded address (`[fakenet].unknown_ips = "ask"`) is now a pop-up window that shows whichever page of the desktop app is open, with a countdown to the 60 seconds after which the connection is left to fail. Closing it lets the connection fail.

### Fixed
- Windows guests: the fake internet's and Procmon's times were the guest's clock, which can be hours off (Windows reads the hardware clock as local time), so they sorted wrongly against the firewall records. YEMU now measures how far the guest's clock is off when the run starts and corrects them.

## 0.9.32 (2026-12-12)

### Analyze a URL
- `yemu analyze https://...` and the new URL field on the Analyze page fetch a URL and analyze what it delivers. YEMU follows HTTP redirects, the `Refresh` header, and on a page a meta refresh, a script that sets `location`, or a download link. A zip or 7z it delivers is opened as usual; a page that leads to no download is analyzed itself.
- The fetch runs from this computer, or through the new `[url].proxy` (SOCKS5 or HTTP). Every step's address is checked first: URLs and redirects to private or local addresses are refused, so a URL can't reach the host or its network.
- The report shows where the sample came from in its header, and every step (address, status, how it was reached, certificate, page title) on the Static tab and in the HTML and PDF reports. A page with a password field is noted as a possible phishing page. Every URL, domain and address in the chain is checked against the abuse.ch lists.
- The downloaded copy is deleted after the analysis; anything left over is removed after a day.
- New `[url]` settings: `proxy`, `user_agent`, `max_redirects`, `max_mb`, `timeout`, `follow_downloads`.

### Changed
- The Analyze page's sample and options column scrolls when the window is short, instead of squeezing its fields.

## 0.9.31 (2026-12-12)

### Similar samples
- Each report has a new **Similar** tab, and `yemu similar <id>` lists the same on the command line: earlier analyses that look like this one, closest first, with the reasons.
- The file's TLSH (the fuzzy hash VirusTotal and MalwareBazaar show) is computed for every sample and shown on the Static tab. A distance up to 30 is very close, up to 100 related. It's a pure-Python port checked against Trend Micro's own code; the `py-tlsh` module is used instead when installed, for speed.
- Analyses also match on what they share: YARA rules, domains, URLs and IP addresses contacted, indicators embedded in the file, the set of imported functions, and dropped files. PCAP-only indicators, the guest OSes' update and time servers, and values most of your analyses have don't count.
- When an analysis ends, the log names the closest earlier one.
- Database schema version 3 (a `tlsh` column and a `features` table). Older analyses are indexed the first time a report is compared with them.

## 0.9.30 (2026-12-12)

### HTTPS decryption in the fake internet
- The fake internet now decrypts HTTPS: it finishes the TLS handshake as the server the sample asked for, and logs the request inside (method, host, path, user agent, the start of the body) like plain HTTP. The report shows these as `HTTPS GET host/path`, URL indicators get `https://`, and the threat-intelligence lists are checked against them.
- Each run gets its own certificate authority, made on the host and kept nowhere. Before the sample starts, the guest trusts it: in the system store (Debian/Ubuntu, Fedora, Arch and openSUSE), through Firefox's enterprise policy, and on Windows in the machine's Root store. The snapshot revert removes it.
- The fake internet makes a certificate for each server name it's asked for, signed with that CA (in the guest, with Python's standard library only).
- Programs with their own CA list or a pinned certificate refuse it; the report then says `certificate refused` with the reason.
- `[fakenet].tls` has the new value `decrypt`, now the default. `close` and `hold` still log only the server name.

## 0.9.29 (2026-12-12)

### Screenshots of the guest
- YEMU takes a screenshot of the guest's screen every `[analysis].screenshot_interval` seconds (5; 0 turns it off) while the sample runs, plus one when it's done, up to `[analysis].max_screenshots` (30). A frame that matches the one before is dropped, so an idle screen costs nothing.
- The report's new Screenshots tab plays them as a filmstrip: pick a frame to see it large, with how long after the sample started it was taken. The tab only shows when a run has screenshots.
- The HTML report embeds up to 12 of them; the PNGs are kept in the run's captures folder (`<id>-screens`).
- QEMU takes them over QMP and libvirt through its screenshot stream, both as PNG.

### Fixed
- A stat card's accent colour (red for YARA hits) is only used for a value above zero, so "YARA hits 0" is no longer shown in red.

## 0.9.28 (2026-12-12)

### Password-protected archives
- Give YEMU a zip or 7z as malware is usually shared, and it opens it for you. The passwords in the new `[analysis].archive_passwords` (`infected`, `malware`, `virus`) are tried in order; if none fits, the Analyze page asks for the password, and `yemu analyze` takes `--password`.
- Zip (ZipCrypto and WinZip AES, as MalwareBazaar uses) and 7z (also with encrypted file names) work, through the new dependencies pyzipper and py7zr.
- The Analyze page lists the files inside, largest first, and you pick the one to run. On the command line, `--member` picks it when the archive holds more than one file, and `--no-unpack` runs the archive itself.
- Listing and unpacking run in the locked-down parser process. Only the chosen file is unpacked, when the analysis starts: into a private folder under the data directory, with a safe name and a 256 MB cap, and it's deleted when the analysis ends.
- The report says where the sample came from ("Unpacked from: run.exe from sample.zip (zip, SHA-256 ...)"): in the header, the Static tab, and the HTML and PDF reports.
- Office documents, JARs and APKs are zips too, so a zip is only unpacked when its name ends in `.zip`.

## 0.9.27 (2026-12-12)

### Documentation
- README: the module table now covers Windows guests, the fake internet and relay, threat intelligence and hash lookups, and the locked-down parser. The Report and Settings pages are described as they are now (Why this verdict, Capabilities tab, Defender, threat intelligence, hash lookups). The Safety section no longer points at the removed `prepare_vm.sh`. The project layout lists `guest/`, the GUI assets and the Fake internet page.
- ROADMAP: a new section 5 with the next round: password-protected archives, guest screenshots, HTTPS decryption in the fake internet, similar samples, URL analysis and memory forensics.
- CONTRIBUTING: type-check for both Linux and Windows, as CI does.

## 0.9.26 (2026-12-11)

### Layout and polish (every page checked in light, dark and at the smallest window size)
- Settings no longer scrolls sideways in a small window: below about 1150 px the cards stack in one column, and the Updates and Threat intelligence cards stack their own two columns. Long paths under Data locations shrink, cut in the middle, with the full path in a tooltip.
- Table headers line up with their cells (Qt centred them), and table cells have a little padding from the border.
- Long paths and command lines in the report's Behaviour and Files tables are cut in the middle instead of wrapping into a fixed-height row (which left just "C:..."); hover for the whole text.
- Trees (report YARA, Static, process tree, rule files) get the same comfortable row height as the tables.
- Radio buttons (Fake internet → TCP and TLS) are styled like the checkboxes; unchecked ones were nearly invisible in dark mode.
- The report's SHA-256 is never clipped under the copy button, and report tabs no longer draw a double frame.
- YARA rules: Enter opens the selected rule file; the splitter between the list and the editor is no longer a solid bar.
- Smaller fixes: "VM storage" and "Built-in rules" labels, a clearer entropy line ("high: probably compressed or encrypted" only when it is), and the update dialog no longer says "Released ." when GitHub gives no date.

## 0.9.25 (2026-12-11)

### README and polish
- The README opens with the YEMU logo (ink or sand to match GitHub's theme) and has new screenshots: a real run on the Analyze page in both themes, a Windows 11 report, the four accent colours, and the Fake internet and VMs pages.
- Tables and trees are white on the sand cards in light mode, like the inputs.
- The VMs table fills the width again, and the banner no longer shows `restrict=on` in a tiny font.

## 0.9.24 (2026-12-11)

### The emu logo
- YEMU has a logo: an emu whose head is the Y. The sidebar shows it next to the wordmark, in ink on light themes and sand on dark ones.
- **Settings → About** shows the stacked logo, the version, the licences and a link to the project.
- The window and taskbar icon is the app icon in the active accent colour, and changes with it. The `.exe`, installer, Start menu and Linux menu icons use the neutral ink icon.
- HTML exports have the logo at the top, the brand colours, and hashes in a monospace font (still one file that loads nothing). PDF tables use the same colours.

## 0.9.23 (2026-12-11)

### New look
- The desktop app uses the YEMU brand palette: ink and sand neutrals, light and dark, with a choice of four accent colours (terracotta, the default, deep teal, violet and cyan) under **Settings → Appearance** or `[ui] accent`. The accent switches live.
- Where an accent is too dark or too light to read as text or a focus ring on the current background, YEMU uses a tint of it that passes WCAG contrast; buttons keep the exact brand colour with its own text colour.
- Inter for the interface and JetBrains Mono for logs, YARA rules, hashes and rule names, both bundled (SIL Open Font License, see NOTICE).
- Inputs and buttons are white on the sand cards in light mode, so empty fields stay visible. The drop-zone icon now follows theme changes.

## 0.9.22 (2026-12-11)

### Privacy page in the installer
- The Windows installer shows what YEMU downloads (it collects nothing about you) and has a checkbox each for the update check, rule downloads and abuse.ch lists, all on by default. The choices are written to `install-defaults.toml` next to the program as starting values for every user; each user's `config.toml` and Settings still override them, and `yemu config --init` keeps them. Silent installs: `/MERGETASKS="!updatecheck,!rulesupdate,!intelupdate"`.
- New README section **Privacy**: every connection YEMU makes, its default, and how to turn it off.
- The Linux bundle's `install.sh --uninstall` (add `--system` for the all-users install) removes the program, commands and menu entry, and keeps your data.

## 0.9.21 (2026-12-10)

### Hardening
- Every message box shows its text as plain text. Qt renders text that looks like HTML as rich text, and these carry error messages, file names and guest output.
- The Windows guest tools (virtio-win, Process Monitor, YARA, the Visual C++ runtime, embeddable Python) are pinned to one version and SHA-256. A download or cached copy that doesn't match is refused or downloaded again. virtio-win and the Visual C++ runtime now come from versioned URLs. A weekly workflow checks that the pins still match upstream.

## 0.9.20 (2026-12-10)

### Online hash lookups (VirusTotal, MalwareBazaar)
- New, off by default: look the sample's SHA-256 up on MalwareBazaar (with the abuse.ch Auth-Key) and VirusTotal (with its own API key). Only the hash is sent, never the file. Settings has a new **Online hash lookups** card, and the config a new `[enrichment]` section.
- A hit scores like a hash on an abuse.ch list and is explained under "Why this verdict". VirusTotal counts once `virustotal_min_detections` engines (5 by default) flag the sample. The lookups run while the VM does, and a failed one is a warning, never a failed analysis. The API key is masked wherever the config is printed.

## 0.9.19 (2026-12-10)

### Syscall tracing with eBPF (Linux guests)
- Linux samples are traced with a bpftrace program instead of strace, so there's no ptrace for the sample to find (`TracerPid` is 0). It follows the sample and everything it starts, from the kernel.
- Its records are turned into strace's format on the host and parsed by the same code, in the locked-down parser worker, so reports, scoring and exports don't change. Every field from the guest is checked; file names with quotes or newlines can't forge records.
- New setting `[analysis].tracer` (`auto`, `ebpf`, `strace`). `auto` falls back to strace where the guest has no bpftrace 0.20+, BTF or `setpriv`. New VMs get `bpftrace`.
- Samples are started through full paths to `setpriv` and `env`, so no PATH search shows up as failed execs.

## 0.9.18 (2026-12-10)

### Capabilities (capa) and MITRE ATT&CK
- For PE and ELF samples YEMU runs Mandiant's capa: what the code can do, mapped to MITRE ATT&CK techniques and MBC behaviours. New **Capabilities** tab, a section in the HTML and PDF reports, STIX `attack-pattern` objects and MISP ATT&CK galaxy tags.
- capa and vivisect run in the locked-down parser worker. The worker reads the sample before it locks down and vivisect loads it from memory, so on Linux it still opens no new file. It runs while the VM does and isn't scored.
- The capa rules are downloaded for the installed capa version, size-capped, only `.yml` files, staged and swapped in; `yemu sync-rules` fetches them too, and `yemu doctor` reports them.
- New settings: `[analysis].capa`, `capa_timeout` and `capa_memory_mb`. New dependency: `flare-capa`.
- The release build's smoke test runs capa in the frozen worker.

## 0.9.17 (2026-12-10)

### Code signing (ready, not on yet)
- The release workflow can sign the Windows executables and installer through the SignPath Foundation: it signs `yemu.exe` and `yemu-gui.exe`, rebuilds the zip and installer around them, signs the installer and checks every signature. It turns on once the repository has the SignPath settings; see [docs/code-signing.md](docs/code-signing.md).
- `yemu.exe` and `yemu-gui.exe` now carry version information (product YEMU and the release version), and the installer names its product and version. Every release build checks this.
- `scripts/build.py --repackage` rebuilds the zip (and with `--installer`, the installer) from an existing `dist/YEMU`.

## 0.9.16 (2026-12-10)

### Build
- Dependabot now updates `pyproject.toml` only. From `packaging/` it can't see the project's dependencies and regenerated the release lock file without them (#34, closed). The lock file is refreshed with the `uv` commands in `packaging/build-requirements.in`, and a test fails if it misses any dependency.

## 0.9.15 (2026-12-10)

### Security and reliability fixes (from an audit of the whole app)
- The real-internet relay no longer writes the proxy's user name and password into connection records, analysis events, reports, exports or the log: it shows `socks5://***@host:port`.
- A sample can no longer stop the relay by sending an overlong line, and the relay logs at most 2000 connections per run.
- Manual sessions never run on a parallel-run clone. The clone was removed as soon as the session started, with the analyst still in it; now a busy VM is reported as busy.
- On Linux, the shared VM folder `/var/tmp/yemu-$USER` must be owned by you (otherwise YEMU stops and says so) and is kept at mode 711, so other users can't plant or change VM disks or read cloud-init seeds.
- `yemu config` masks the abuse.ch Auth-Key and any proxy password.

## 0.9.14 (2026-12-10)

### Anti-evasion
- QEMU guests see an ordinary PC instead of QEMU: SMBIOS firmware, system, board and chassis strings with a per-VM serial, ACPI OEM ids that aren't `BOCHS`, and (Windows) a disk that isn't `QEMU HARDDISK`. New VMs get an Intel network card address; existing VMs keep theirs, because a Linux guest's network configuration is tied to it. `[qemu].disguise = false` turns it off.
- The mouse moves while the sample runs (`[analysis].simulate_user`), for samples that wait for a user.
- Run length per sample: `yemu analyze --wait SECONDS`, and **Run for** on the Analyze page.
- Verified on the real VMs: the Linux guest's `/sys/class/dmi` and the Windows guest's `Win32_ComputerSystem`, `Win32_BIOS` and `Win32_DiskDrive` report the Dell names, and analyses on both still complete.

## 0.9.13 (2026-12-10)

### Parallel analyses
- A VM that's busy with an analysis can run more at once on the QEMU backend: each extra run gets a throwaway clone (a qcow2 overlay on a read-only export of the snapshot, restricted network, its own ports), deleted afterwards. `[analysis].parallel` (default 1, up to 16) sets how many; runs from other `yemu` processes and the desktop app share the slots.
- `yemu analyze a b c --jobs N` analyses several samples, N at a time, and prints each verdict. The exit code is the worst one (1 couldn't start, 4 failed, 3 malicious).
- Analyses are recorded under the VM's own name, not the clone's. Clones are hidden from `yemu vm list`, and deleting a VM removes clones a killed run left behind.
- Verified on WHPX: two analyses of `ubuntu-clean` overlapped (one on the VM, one on `ubuntu-clean.clone1`) and both finished in 48 seconds, including the one-time snapshot export.

## 0.9.12 (2026-12-10)

### Export
- `yemu export <id> --format html|stix|misp|json|pdf`, and an Export menu on the report page.
- HTML: one self-contained file with no scripts (a strict Content-Security-Policy).
- STIX 2.1: sample, malware-analysis, a note with the reasons, and indicators when the verdict isn't clean. Reproducible ids; passes `stix2-validator --strict` on real Linux and Windows runs.
- MISP event: a file object, network attributes (`to_ids` when the verdict isn't clean), dropped programs, YARA rules and reasons. Loads in PyMISP.
- Only the sample's own indicators are exported as indicators; guest OS traffic and the fake internet's addresses are left out.

## 0.9.11 (2026-12-10)

### Static analysis
- YEMU parses ELF and PE files in the locked-down worker, using only the standard library and checking every bound: type and architecture, entropy, sections (size, entropy, executable), imported libraries and functions, packer (UPX, high entropy), appended data, .NET, Authenticode block, compile time, static or dynamic linking, stripped symbols, and URLs, public IP addresses and registry keys written in the file. The sample's type is stored with it instead of "unknown".
- Signs benign software rarely shows score +15 each, at most two: an ELF without section headers, a UPX-packed ELF, a PE entry point outside every section, and imports for writing into and starting code in another process. Packed PE files and files with few imports are shown but not scored, because signed installers (the Firefox stub, Rufus) look like that. None of the 22 real installers and tools in the corpus has a scored signal.
- Embedded URLs, domains and IPs are looked up in the threat-intelligence lists. What the sample did with an address (connected to it) is reported ahead of merely containing it.
- The report has a Static tab, and the PDF a File section.

### Fixes
- Mock runs no longer warn "Disk diff failed": the mock backend now returns a disk diff.

## 0.9.10 (2026-12-10)

### Disk changes
- YEMU lists the guest's files before the sample runs and again afterwards, then compares the lists in the guest. It finds files created, modified or deleted by anything during the run, including services, scheduled tasks and BITS that the trace doesn't follow. Linux covers `/` plus the tmpfs folders (`/tmp`, `/dev/shm`, `/var/tmp`, `/run/user`). Windows covers the user profiles, ProgramData, Program Files, Windows Temp and the scheduled-task folders. This replaces the old after-the-run `find -cnewer` list, which couldn't see deletions.
- Dropped programs and scripts (ELF, PE, `#!`, or Windows executable and script extensions) are hashed and copied to `<data>/captures/<id>-dropped/<sha256>` (20 per run, 16 MB each). They're YARA-scanned in the locked-down parser and looked up in the threat-intelligence lists; matches score like the sample's own. A dropped file on a list counts as known malware even when the sample is validly signed.
- The report shows the changed files and the dropped ones. `[analysis].disk_diff = false` turns it off.
- Verified on the real VMs: a Linux dropper's hidden `/tmp/.stage2` and a Windows loader's `C:\Users\Public\x.dll` were found, copied out and scanned. The whole comparison takes about 2 seconds.

## 0.9.9 (2026-12-10)

### Scoring
- Calibrated against a corpus of 57 real traces recorded on the Linux and Windows VMs (`tests/corpus`): real installers and tools (Zoom, Firefox, Git, 7-Zip, Notepad++, PuTTY, WinMerge, Rufus, Sysinternals, rustup, Docker, nvm, uv, Deno, Oh My Zsh, Debian packages), benign scripts, and imitations of common malware techniques. All 57 get their expected verdict, and a test keeps it that way. Before, 13 benign programs were suspicious or worse and 7 malware imitations weren't malicious.
- Behaviour chains: combinations benign software rarely shows score +45 each (downloaded and ran a file, ran a hidden file, deleted itself, downloaded then set up autostart, hid an autostart file, piped a download into a shell, wiped shell history, uploaded a hidden file it made, ran a script from a URL). Decisive ones score +60 (reverse shell, credentials read then sent, SSH key planted, mass deletion, files replaced by encrypted copies, running under a kernel thread's name). Windows has the same chains: BITS and certutil downloads, `rundll32` and `regsvr32` on downloaded or hidden files, Squiblydoo, hidden Startup scripts, browser data read then sent.
- New weights: public connection 30 to 15, persistence 10 to 20, intel network hit 40 to 60. YARA scores by the square of the surest rule's confidence, up to +80: a confident malware-family rule (rated 90) gives +65, and YEMU's loose built-in heuristics count for less (Anti_Debug: +7). Weights left at the old defaults move to the new ones; weights you changed are kept (`[scoring].weights_version`).
- A sample whose hash is on an abuse.ch list but which is validly signed (Authenticode, checked in the clean Windows guest before it runs) is reported but scores +15, not +70. ThreatFox lists the real, signed PuTTY because ClickFix campaigns ship it.
- `yemu calibrate export <id> --expect ...` adds an analysis to a corpus; `yemu calibrate run [dir] [--search]` scores it and searches for better weights.

### Fixes
- The YARA CLI prints numeric meta as `score =25`, which was read as unrated (75), so YEMU's loose built-in rules counted fully: this is why the Zoom installer was suspicious. Built-in rules' matches in memory are no longer scored either; they fire on many installers' unpacked code.
- No longer counted against a sample: `sudo` and `unix_chkpwd` reading `/etc/shadow` to check a password, the apt cache, `apt` and `dpkg` hooks starting services, QEMU's site-local IPv6 DNS (`fec0::3`), deleting files in folders the sample made, `chmod`, YEMU's own launcher, and persistence counted a second time as a suspicious action.
- On a Windows host, Linux guest paths were normalised with Windows rules, so a relative path (`./.bot`) didn't match its file.
- Procmon attribute changes (`SetBasicInformationFile`) are parsed, so a file hidden from .NET or PowerShell is seen, not only one hidden with `attrib +h`.

## 0.9.8 (2026-12-10)

### Changes
- No sample size limit by default (`[analysis].max_sample_mb = 0`; set a number to keep one). YEMU checks that the VM has room for the sample plus 512 MB before copying it, and stops with a clear message if not. Settings shows "No limit".
- The static YARA scan maps the sample instead of reading it into memory, so a sample of any size scans within the parser's memory limit.

## 0.9.7 (2026-12-10)

### Fixes
- Threat intelligence uses far less memory and no longer stalls the app: status checks (Settings page, startup) read a small metadata file instead of the lists (about 40 MB with an Auth-Key), and matching reads one list at a time and keeps only the hits (about 150 MB held before, none now). Lists downloaded by 0.9.6 are fetched again once. `yemu intel lookup` reads the lists once for all values. Verified with a live key: ThreatFox (158,000 indicators) and URLhaus (117,000 URLs) download and match.

## 0.9.6 (2026-12-10)

### New
- Threat intelligence from abuse.ch: Feodo Tracker (botnet C2 IPs, no key needed), ThreatFox (IPs, domains, URLs and payload hashes) and URLhaus (malware URLs) are downloaded and matched on your computer; nothing from an analysis is sent out. YEMU checks the addresses the sample connected to, the fake internet's DNS names, HTTP URLs and TLS names, and the sample's own SHA-256. Matches appear under "Why this verdict" and score +40 (network) or +70 (the sample itself is listed). ThreatFox and URLhaus need a free abuse.ch Auth-Key: **Settings → Threat intelligence**, `[intel].auth_key` or `YEMU_ABUSECH_KEY`. New commands: `yemu intel update`, `yemu intel status`, `yemu intel lookup`.

## 0.9.5 (2026-12-10)

### Security
- Parsers of untrusted data run in a separate, locked-down process: the YARA static scan of the sample (libyara's PE, ELF and .NET modules parse the sample itself), the strace archive, the Procmon log and the packet capture. The worker opens its files, then limits itself before reading any untrusted data: memory, CPU time and file size, and no child processes; on Linux also no new privileges, no new files or sockets, and never root; on Windows a job object and Low integrity, so it can't write to the user's files. Results come back as JSON. New `[analysis]` settings: `isolate_parsers` (default `true`), `parser_timeout` and `parser_memory_mb`. A parse adds about 0.3 s.

### Supply chain
- Release builds install every dependency and build tool from a hash-pinned lock (`packaging/build-requirements*.txt`, `pip --require-hashes`), build the wheel without fetching a fresh setuptools, and attach a CycloneDX SBOM for each platform (`YEMU-<version>-<platform>.cdx.json`).
- Dependabot proposes weekly updates for Python dependencies and GitHub Actions; CodeQL scans the Python code and the workflows on every pull request and weekly.
- A test checks that the Markdown tables in the docs are intact.

## 0.9.4 (2026-12-10)

### Changes
- The Linux bundle supports the libvirt backend. It carries the libvirt Python bindings and uses the system's libvirt client library, so it matches the installed libvirtd; without libvirt installed it uses the qemu backend as before, and `yemu doctor` says what to install. Each release now installs the tarball on a newer Ubuntu and runs a real libvirt detonation with it before publishing.
- Removed `scripts/prepare_vm.sh`, the old zenity-dialog version of VM preparation. `yemu vm create` and the desktop app's VMs page do the same job on both backends.

## 0.9.3 (2026-12-09)

### Fixes
- The window fits small screens. Its fixed 1040x680 minimum ran past the right edge and under the taskbar on a 1024x768 display. The interactive-session checkbox label is shorter and no longer cut off.

### Testing
- New nightly `e2e` workflow: on a GitHub runner's KVM it builds a real Ubuntu VM with `yemu vm create`, once with the qemu backend and once with libvirt, detonates a harmless test dropper and checks the report (status, verdict, YARA hit, persistence, network and syscall findings).
- The Windows installer was tested on a clean Windows 11 VM: per-user install as a standard user, shortcuts, PATH, first launch and uninstall, plus the all-users install.

## 0.9.2 (2026-12-09)

### Fixes
- Windows: the desktop app no longer flashes a console window each time it runs a tool (`qemu-img` on every revert and VMs page refresh, `taskkill`, the accelerator check, the cloud-init ISO builder).
- The VMs page's Name and State columns fit their text again. 0.9.1 cut them off (`lv-…`, `stopp…`) after the page started reloading VM states each time it is shown.
- libvirt (verified on Ubuntu 24.04 under WSL2, for the first time since the 0.6 refactor):
  - Files now come out of the guest through the guest agent. `virt-copy-out` read the disk of a running VM, and failed outright where libguestfs has no appliance: strace logs, packet captures and fake internet logs were all lost, so samples scored clean. A test dropper went from clean (10) to suspicious (65).
  - Guest agent calls go through libvirt directly instead of starting `virsh` for every command and every file chunk.
  - VMs can be deleted (VMs page and `yemu vm delete`): the domain, its snapshots and the disks YEMU made for it; base images and other disks are kept.
  - Starting a VM first starts its networks, which don't come back on their own after a libvirtd restart. A network blocked by a leftover bridge says how to remove it.
  - WSL2: `scripts/setup_linux.sh` adds a libvirtd start hook that clears YEMU's stale bridges. When WSL stops an idle distro, libvirt's state goes but its bridges stay, and libvirt then refused to start YEMU's networks.
  - Building a VM no longer reports "VM not found" as an error, and libvirt's own errors are no longer printed raw to the terminal.
- The Linux tarball's `install.sh` is executable again (`./install.sh` failed with "Permission denied").
- `yemu doctor` no longer prints the WSL systemd hint when systemd is running, and explains that the Linux bundle uses the qemu backend (libvirt needs a source install).

## 0.9.1 (2026-12-08)

### Fixes
- A VM whose QEMU answered slowly (a busy host, the Console window) was taken for stopped: YEMU forgot it while it kept running, could no longer stop it, and the next start failed on the locked disk. It is now only forgotten once its QEMU process has exited.
- `yemu vm delete .` or `..` no longer deletes every QEMU VM, or the whole VM folder with the cached images. VM names are checked everywhere (letters, digits, `.`, `_`, `-`; not starting with `.` or `-`), and `yemu vm create` refuses a bad name before downloading anything.
- `yemu vm delete` of a VM that doesn't exist now fails instead of printing "deleted"; the VMs page says so too, and shows why a delete failed.
- PDF export no longer fails on runs with a large YARA match or a long event: the events table leaves YARA matches to their own section and shortens long descriptions.
- The VMs page re-reads VM states each time it is shown and when an analysis finishes. It showed a VM left running by an interactive analysis as stopped, with Stop greyed out, until you pressed Refresh.
- Reports show what a sample sent over raw TCP to the fake internet (a bot's greeting to its C2, as text); it was recorded but never shown.
- A connection you let through to the real internet is shown as such, with the bytes each way, instead of "failed: relayed".
- Defender detections name the file plainly (`C:\...`), not in Defender's raw `file:_C:\...` form.
- Opening a sample with Ctrl+O selects Analyze in the sidebar as well.
- Reports list each YARA rule once, with every process it matched in, and the YARA hits count matches the score (distinct rules).
- Loading a report clears the previous report's Files table first.
- `yemu analyze <folder>` says the path is a folder; `yemu config --init` exits 1 when the file already exists.
- Filters use Qt 6.10's filter-change API where available (no deprecation warnings on newer PySide6).

## 0.9.0 (2026-12-06)

### Upgrading
- Samples now run as the unprivileged `analyst` account. Set `[analysis].run_as_root = true` for the old behaviour.
- Analyses refuse a VM whose network reaches the host or the internet. QEMU's NAT network is always refused (it reaches the host's own loopback services); libvirt NAT needs `[network].allow_internet = true`.
- App updates must carry a signed `SHA256SUMS.txt.sig`; unsigned releases are no longer installed.

### Windows guests
- `yemu vm create <name> --distro windows` (or Prepare New VM) installs Windows 11 Enterprise evaluation unattended on the qemu backend, with the guest agent, Procmon, YARA and the Visual C++ runtime; `--iso` installs from your own ISO.
- Samples run as `analyst` with a limited token in the desktop session while Procmon records; executables, DLLs, PowerShell, batch, script, HTA and MSI files each open with their usual host. The log is cut down to the sample's process tree.
- Windows scoring: autostart registry keys and folders, LOLBins, browser and credential stores, deletions outside temp folders. Registry events appear in reports.
- The fake internet works on Windows guests: YEMU adds the fake addresses to the guest's network card, points its DNS at the fake server (Python's embeddable build, installed by provisioning) and listens there. With `tcp_ports` empty it answers 43 ports malware commonly uses. Procmon now records numeric addresses, so the sample's connections to the fake internet are scored.
- Provisioning removes Windows bloat (consumer apps, telemetry, background services and maintenance tasks, OneDrive) so the VM settles faster and makes less traffic of its own. `--keep-bloat` or the Create VM checkbox skips it.
- The process tree shows each Windows process with its own command line (it showed the last child's), and a stalled process lookup no longer drops the memory scan's matches.
- Procmon's start no longer hangs when its `/WaitForIdle` never returns; YEMU checks that its driver loaded instead.
- Hard-coded addresses: the firewall audit records every connection attempt the sample makes, including failed ones, and each is scored. `[fakenet].unknown_ips` decides what happens to them: `ask` puts a question on the Analyze page (Fake answer / Real internet via proxy / Let it fail; no answer in 60 s fails it), `answer` takes them with the fake internet, `fail` leaves them.
- Real internet on request: with `[fakenet].relay_proxy` set (`socks5://`, `http://` or `direct`), an approved connection leaves through that proxy from the host, while the VM stays isolated. Only approved, public addresses are relayed, and each relayed connection is in the report. qemu backend only.
- Defender can be switched per analysis: `[analysis].windows_defender` (real-time protection) and `windows_defender_scan` (may scan and quarantine the sample), on the Settings page or `yemu analyze --defender on --defender-scan on`. Both are off by default as before. Defender's detections are added to the report and the score as `Defender: <threat>`. YEMU warns when Tamper Protection keeps real-time protection on.
- The guest agent connection is kept open and reused. QEMU's Windows build never closes a client that hung up, so after enough operations the agent stopped answering mid-run.
- WHPX: Windows guests get an x86-64-v2 CPU model with XSAVE/AVX/AES and the in-kernel irqchip, and are started again when they reboot, since QEMU's WHPX support crashes on a guest reset. A VM powered off mid-run no longer stops at the recovery screen.

### Fake internet
- Linux guests answer the sample's DNS and TCP inside the VM (`[network].fake_internet`, on by default) and log the domains, HTTP requests, TLS server names and raw connections it tried.
- Everything it answers is configurable under `[fakenet]` and on the new **Fake internet** page: answer address or NXDOMAIN, wildcard DNS overrides, which ports to answer, default HTTP response and host/path rules, TLS close or hold, per-port banners, timeouts and log limits.

### Analysis
- The memory scan runs after the execution window, on the processes still alive, and reports YARA's errors.
- YARA points scale with each rule's `score` meta; compiled rules are cached between runs.
- QEMU writes the PCAP on the host side of the NIC, where the guest can't touch it. Files copied out of the guest are size-capped.
- Guest commands that time out are errors instead of empty output, one analysis per VM at a time (an OS file lock), and cancelled runs are stored as `interrupted`.
- strace uses epoch timestamps, so runs that cross midnight keep their order.

## 0.8.0 (2026-11-02)

### Upgrading from 0.7
- `[analysis].execution_wait` now means the longest a sample may run, and the default is 60 s. A config saved by an older version keeps its value (often 5 s), which stops most samples before they finish. Raise it under Settings → "Run sample for up to".
- VMs built before 0.8.0 keep working, but they're server images without a desktop and log in as `ubuntu`. Build a new one with `yemu vm create <name> --distro <ubuntu|fedora|arch|opensuse>` to get the XFCE desktop and the `analyst` account, then delete the old one.
- Debian 12 is no longer offered for new VMs. Existing Debian VMs still work.

### Analysis
- `.deb` packages are installed with `dpkg` under strace, so their maintainer scripts are traced, and then every program the package puts in a `bin/` folder is started (up to 10). Before, a package was run as if it were a binary, failed with "Exec format error", and was reported as `clean`.
- A sample that never ran (the guest refused to execute it) now ends as `failed` with the reason, not as `clean`.
- The copy of the sample inside the VM is checked against its SHA-256 before it runs.
- File activity has paths and kinds: writes, creates, renames, deletes, `mkdir`, `chmod` and links, with failed calls marked. Writes are reported once per file instead of once per `write()` call.
- DNS lookups made by the sample's own processes are decoded from strace, so each looked-up domain is tied to the process that asked. IPv6 connects are recorded.
- A filesystem diff lists every file created or changed on the guest disk during the run. It's shown in the report but never scored, because it also includes the guest OS's own activity.
- The raw strace logs are kept next to the PCAP (`captures/<id>-strace.tgz`). They come out of the guest as one archive instead of through `cat`, which overflowed the guest agent on large runs and broke every later agent call.
- When there are more events than `[analysis].max_events`, failed calls and plain file reads are dropped first, so processes and network activity late in a run are no longer cut off.
- Failed file calls and dpkg's own temporary files no longer count as "Deleted …" findings.
- `[analysis].execution_wait` is now the longest a sample may run (default 60 s, was 5 s). Logs are collected as soon as everything the sample started has exited. A saved config keeps its old value, so raise it in Settings if it's still 5.
- Starting the sample no longer holds the guest agent until the sample finishes. That stalled the run and logged "timed out in guest".

### Report
- A new Files tab lists what the sample changed (from strace) and what changed on disk, with a filter for each. The "File operations" card now counts files changed.
- The Network tab lists each indicator once, with every source that saw it and the processes behind it. Indicators the sample's own processes produced come first; PCAP-only rows can be the guest OS's own traffic.

### Analysis VMs
- `yemu vm create --distro` and the New VM dialog offer one base distro per Linux family, the most popular of each: Ubuntu 26.04 LTS (Debian family), Fedora 44 (Red Hat), Arch Linux and openSUSE Tumbleweed. Debian 12 is no longer offered. `yemu vm catalog` lists them.
- New VMs get an XFCE desktop that logs in by itself as `analyst` (one account on every distro); `--no-desktop` skips it. The default memory is now 3 GB.
- Guest setup runs as one logged script (`/var/log/yemu-provision.log`). A failed step stops `vm create` with the step and the end of the log, instead of a guest agent timeout. Installs may take up to two hours.
- With a desktop running, the programs a `.deb` installs start in the analyst's session, so GUI apps (and apps like VS Code that refuse to run as root) really run. A `.deb` sent to a VM without `dpkg` now fails with a clear message.
- SELinux is set to permissive on catalog VMs (Fedora, openSUSE). Enforcing, it confines the guest agent, which then can't read the setup log, trace the sample or read `/proc`. On openSUSE, the guest agent's default block on running commands is lifted.
- `vm create` stops after 15 minutes, with a clear message, if the guest agent answers but refuses to run commands.
- QEMU VMs get a USB tablet, so the mouse lines up in the VM window.
- Deleting a file the sample's own processes created during the run (locks, journals, caches) is no longer a finding; deleting a file that was there before still is.
- For `.deb` packages, shells started by install scripts and launchers are not findings on their own; what those shells run still is.
- Chromium and Electron helper processes, which re-exec `/proc/self/exe`, keep their program's name instead of showing as `exe`.

### Interactive sessions
- On the qemu backend, an interactive session (and `yemu vm start --console`, and Console on the VMs page) opens the VM in a QEMU window, so no VNC viewer is needed.
- Each interactive session sets a fresh password for the `analyst` user (`ubuntu` on VMs built before the catalog) and shows it in the log, along with where the sample is in the guest.

### Performance
- Switching between light and dark is about five times faster (a ~430 ms freeze is now ~90 ms). The stylesheet is set on the main window instead of the whole application, and the style is only reset when it isn't Fusion already.
- Saving settings without changing the theme no longer restyles the window.

## 0.7.5 (2026-10-16)

### Performance
- The YARA rules are compiled once per analysis instead of three times. Files are only checked one by one when the full set fails to compile.
- Strace and PCAP parsing, scoring, sample hashing and rule loading run in worker threads, so they no longer stall the app while an analysis runs, and the analysis timeout fires on time. Captures are read packet by packet instead of all at once.
- Large reports open without freezing the window. The Raw JSON tab is filled when it's first opened and leaves out the `behaviour` list, which repeats `events` (Export JSON still includes it).

## 0.7.1 (2026-10-16)

### Look and feel
- A new "Lab bench" theme for the desktop app: warm paper and graphite neutrals with a petrol-teal accent, in light and dark. The accent never overlaps the green, amber and red verdict colours.
- Every colour in the app now comes from the theme: stage tracker, run and VM states, the drop zone, verdict badges, the YARA editor highlighting and the backend status dot all follow light and dark.
- One corner radius scale, visible keyboard focus on inputs, buttons, tables and checkboxes, and the selected page in the sidebar is marked with an accent bar. The sidebar shield and page icons follow a live theme switch.

### YARA rules
- Several rule sources at once: `[rules].sources` is a list of `[[rules.sources]]` tables (YARA Forge packages and GitHub repositories), each synced into its own rule set and all loaded for every analysis.
- Configs with the old single `source`/`package`/`repo_url`/`branch`/`ref` keys under `[rules]` are converted on load, and the next save writes the new format.
- One failing source no longer blocks the rest: its previous set stays in place, and `yemu sync-rules` / `yemu update rules` report it and exit with 1. A full sync removes YEMU-managed sets that are no longer configured.
- `yemu sync-rules --package`/`--repo` syncs one extra set; `--branch` or `--ref` on their own are now an error. `yemu update check` lists every source with its synced version.
- **Settings → Updates** has a source list with **Add source** and **Remove**; the YARA rules page shows each source's synced version and date.

### Reliability
- A `config.toml` that can't be parsed, or has a value of the wrong type (`timeout = "900"`, `true` for a number) or an unknown choice (`backend`, `accel`, `theme`, rule `source`), is reported as a config error instead of being silently replaced by defaults. The CLI prints one `Config error:` line and exits 2 (`yemu paths` and `yemu config --init` still work); the desktop app shows the error and exits without touching the file.
- CLI crashes print one `Error:` line pointing at `yemu.log`, which has the traceback (`-v` also prints it). Ctrl+C prints `Interrupted.` and exits 130.
- Unexpected errors in the desktop app are logged and shown in a dialog instead of disappearing.
- Analyses left `running` by a YEMU that was closed or killed mid-run are marked `interrupted` when the database is next opened.
- The Analyze page says why a sample can't be used (a folder, a missing file, a file over the size limit, or a file that can't be read) and keeps Start disabled.
- A failure to close the database on exit is logged.

## 0.7.0 (2026-09-29)

### YARA rules
- The default rule source is now **YARA Forge core**, a curated weekly bundle of about 5,100 rules from around 40 maintained repositories. The previous default, `Yara-Rules/rules`, hadn't changed since 2022. `extended` and `full` packages are available, and any GitHub rule repository can still be used.
- Rules update automatically in the background (every 7 days by default, configurable). New commands: `yemu update rules [--force]`. `yemu sync-rules --package`.
- A successful sync replaces earlier YEMU-downloaded rule sets, so switching sources doesn't leave stale rules loaded. Hand-written rules are kept.
- Synced rule sets are read-only in the editor. Very large bundles show a summary instead of freezing the UI.

### App updates
- The desktop app checks GitHub for new YEMU releases at startup (at most daily, can be turned off). The update offer matches how YEMU was installed: installer, portable zip, pip or Linux bundle.
- Downloads are verified against the release's `SHA256SUMS.txt` before anything is installed.
- New commands: `yemu update` and `yemu update app`. A new **Settings → Updates** section, and a **Check for updates now** button.

## 0.6.1 (2026-09-24)

- Licensed under the Apache License 2.0. `LICENSE` and `NOTICE` are included in the Python packages, the Windows installer (shown as the license page) and the portable and Linux bundles.
- Added `ROADMAP.md` with the planned work after 0.6.0.

No functional changes since 0.6.0.

## 0.6.0 (2026-09-24)

The production-readiness release: YEMU runs natively on Windows and Linux, has a new desktop app, and ships as installable packages.

### Platforms and packaging
- Native Windows support through a standalone QEMU backend with WHPX acceleration. It also works on Linux with KVM and falls back to TCG emulation.
- A Windows installer (per-user or all-users, optional PATH entry), a portable Windows zip, a Linux bundle tarball with `install.sh`, and a Python wheel and sdist.
- A release workflow that builds everything and publishes a GitHub release on `v*` tags.
- Setup scripts for Windows (`scripts/setup_windows.ps1`) and Linux or WSL2 (`scripts/setup_linux.sh`).

### Desktop app
- Rewritten in PySide6 (Qt). The pages are Analyze (drag and drop, live stage tracker), History, Report (score gauge, "Why this verdict", process tree, YARA, behaviour timeline, network IOCs, PDF/JSON export), VMs, YARA rules (highlighting editor, validation, sync) and Settings.
- Light and dark themes, and a new app icon.

### Command line
- `yemu analyze | reports | report | vm create/start/stop/delete/list | sync-rules | paths | config | doctor | gui`.
- Exit codes for pipelines: 3 means malicious, 4 means the analysis failed or timed out.

### Analysis and scoring
- The in-guest memory scan now targets the sample's own processes by PID. Before, it scanned all of `/proc` and always timed out.
- Behaviour heuristics now explain their findings: sensitive-file reads, persistence writes, downloader and shell execs, deletions, and connections to public IPs. Only activity from the sample's own process tree is scored. **Scores differ from 0.4 and earlier.**
- Every analysis records a status (`completed`, `failed`, `timeout` or `manual`) and the error, if any.

### Security
- The analysis network is isolated by default. NAT is used only while provisioning.
- A sample is never run on a VM whose snapshot revert failed.
- Every analysis has a hard time limit, size limits and a guaranteed power-off.
- Guest paths are random per run and shell-quoted, and data coming back from the guest is validated.
- YARA rule sync is pinned to a commit and size-capped. It is protected against zip-slip (a path-traversal bug existed before this release) and swaps rule sets atomically.
- Each VM gets a random guest password, and SSH password login is disabled.
- Added a threat model and a security policy.

### Reliability
- Versioned SQLite migrations. Databases created by older versions are upgraded automatically.
- A single event loop owns the database connection, which fixes intermittent cross-thread failures.
- Fixed a scoring crash that meant successful runs never saved a verdict.
- The built-in YARA rules are now always loaded.
- A rotating log file at `<data>/logs/yemu.log`.
- Per-user data, config and cache folders on each OS, plus a TOML config file.

### Development
- Code moved into the `yemu` package, with a `pyproject.toml` and a VM backend interface.
- ruff and mypy, and CI on Ubuntu and Windows with Python 3.10 and 3.12. The GUI is tested off-screen.

## 0.1.0 – 0.4.x

Pre-release development of the original GTK4, Linux-only sandbox.
