# YEMU threat model

YEMU runs untrusted code on purpose. This document covers:

- what YEMU protects
- who and what it defends against
- where the trust boundaries are
- which mitigations exist
- which risks remain for the analyst to manage

## What YEMU protects

| Asset | Why it matters |
|---|---|
| **The host** (the analyst's workstation) | A guest escape or a host-side parser bug would give the sample the analyst's machine. |
| **The analyst's network and the internet** | A detonated sample must not spread, attack other hosts, or reach its operators. Reaching them would reveal the analysis and could trigger real-world harm. |
| **Integrity of results** | A sample should not be able to forge or hide its own behaviour in the report, or poison later analyses. |
| **Secrets on the host** | Credentials, SSH keys and other data must never be copied into a guest. |

## Adversaries

1. **The sample.** It runs as the unprivileged `analyst` account where the VM has one (`[analysis].run_as_root` turns that off), but it may escalate to root. A `.deb` sample's install scripts always run as root. Assume it is hostile, VM-aware, and actively trying to escape or tamper.
2. **Content the sample controls** that flows back to the host: strace logs, file names, YARA output, `/proc` data and the network capture.
3. **Rule sources.** A compromised or malicious YARA repository could ship crafted archives or rules.
4. **Local configuration mistakes**, for example a VM attached to a NAT or bridged network.

Out of scope: a malicious local user with access to the host account, and supply-chain compromise of QEMU, libvirt, Python or PyPI dependencies. Keep those updated.

## Trust boundaries and data flows

```
 host (trusted)                                 guest (hostile)
 ─────────────────────────────────────────────  ─────────────────────────────
 YEMU  ──QMP (unix socket; 127.0.0.1 on Windows)► QEMU process
       ──QGA over virtio-serial───────────────► qemu-guest-agent (root in guest)
             · guest-file-write: sample, rules  ─►
             · guest-exec: fixed, quoted cmds   ─►
             ◄─ command output (strace logs, YARA output, /proc data)
             ◄─ guest-file-read: strace logs (size-capped)
 QEMU filter-dump on the host ──► capture.pcap (QEMU backend; guest tcpdump on libvirt)
 locked-down parser process (scapy, libyara, tar/zip) ◄── parse everything above; report writers get its JSON
```

## Mitigations in place

| Risk | Mitigation |
|---|---|
| Sample reaches the network | The analysis network is isolated by default: libvirt network with no `<forward>`, or QEMU user-mode with `restrict=on`. NAT is used only while provisioning, before any sample exists. Every run checks the VM's interfaces and **aborts** if any is internet- or LAN-facing. QEMU's NAT is refused even with `allow_internet`, because it also reaches the host's loopback. On Linux and macOS, QMP and the guest agent listen on unix sockets in a private folder, not on TCP. |
| Leftovers from an earlier sample | The VM is reverted to `clean-baseline` before every run. **If the revert fails, the analysis aborts before the sample executes.** |
| Runaway analysis | Hard `[analysis].timeout`. The VM is always powered off in a `finally` block. There are also caps on sample size, stored events and PCAP size. |
| Command injection through guest data | Guest paths are random per run and `shlex`-quoted. Guest file listings are only accepted if they match `strace.<pid>`, and the eBPF trace is one JSON record per line, each checked field by field. Memory-scan PIDs must be numeric. No guest-supplied string is ever interpolated into a host command. |
| Host-side parser bugs | The sample (YARA static scan: libyara's PE, ELF and .NET modules; YEMU's static analysis; capa and vivisect, which disassemble it), the strace or eBPF trace archive, the Procmon and Sysmon logs and the packet capture are parsed in a separate worker process (`yemu/core/isolate.py`). It opens its input and output first, then locks itself down before reading any untrusted byte: memory, CPU-time and file-size limits and no child processes; on Linux also no new privileges, no new files or sockets (the open-file limit is set to the lowest free descriptor) and never root (it drops to `nobody`); on Windows a job object and Low integrity, so it can't write to the user's files. Results come back as JSON, never pickle, and YEMU stops the worker at `[analysis].parser_timeout`. The live view (`yemu/core/live.py`) feeds the growing eBPF trace or Sysmon log to one long-lived worker with the same limits and lockdown, one JSON line per chunk; a worker that hangs on a chunk for 30 s is killed and replaced (three times at most), and what it returns is only shown, never stored or scored. A parser bug therefore yields wrong results for that run, not the analyst's machine. |
| Archive bombs and hostile archives | Zip and 7z samples are listed and unpacked in the same locked-down parser process (pyzipper, py7zr). Only the one file the analyst picks is written, into a file opened before the lockdown, under a random private folder, with a name reduced to safe characters (no folders, so no path traversal), and it stops at 256 MB; the worker's memory limit bounds a decompressor that asks for a huge dictionary. At most 10,000 entries are listed. The file is deleted when the analysis ends. |
| Memory dumps (Volatility) | The guest's RAM is the sample's to shape, and Volatility parses it. Volatility runs as a separate program started by the same worker, which limits and lowers itself first and passes it on: memory and CPU limits, no new privileges, Low integrity on Windows (it can write only to its own folder, labelled Low), and on Linux a network namespace of its own when unprivileged user namespaces allow it (Linux symbols are fetched before it starts; Windows dumps need Microsoft's symbol server, so there it keeps the network). Unlike the Python parsers it can open files, since it reads the dump and its symbols by path, and on Linux it keeps YEMU's user (don't run YEMU as root). Its output comes back as JSON and is reduced to a summary. The dump is written by QEMU or libvirt, never by the guest, and deleted once read. Symbol files are downloaded only from GitHub (the Abyss-W4tcher index and its release assets), with size limits. |
| URL analysis | The host fetches the URL, so the site sees the host's address unless `[url].proxy` is set. Every step's address is checked before connecting (all addresses a name resolves to must be public), so a URL or redirect can't reach the host's loopback, LAN or cloud metadata service. The body is capped (`max_mb`), written to its own folder under the data directory with a safe name, never opened or run on the host, and deleted after the run. Pages are parsed with the standard library's HTML parser for links only. |
| Memory snapshots (fast start) | On KVM the baseline keeps the guest's RAM, taken after the VM was moved to the isolated network and checked, so no run starts from a state that was ever online with the sample. The network comes from QEMU's command line, not from the saved state, so a restored guest still gets `restrict=on`. The disk and RAM are restored together (`-loadvm`) before every run. If QEMU refuses the saved state, the disk is reverted offline and the VM boots instead. The guest clock is set from the host after a restore, so certificates and timestamps are current. |
| HTTPS decryption | Each run gets a new CA, made on the host and never stored there. Only that run's guest trusts it, and the snapshot revert takes it away again. Its private key goes into the guest (the fake internet signs each server certificate there), so a sample that reads it learns nothing beyond its own run. The certificate for a server name is made only for names that look like DNS names, otherwise for the address. |
| Hostile screenshots | Frames are drawn on the host by the hypervisor (QEMU's `screendump`; libvirt's PPM, converted to PNG by YEMU, at most 8192×8192). The guest chooses the pixels, never the file's structure, so the PNG decoders in the desktop app and the browser only ever see files YEMU or QEMU wrote. Frame names are checked against a fixed pattern before a report opens them, and a run keeps at most `max_screenshots` + 1. |
| Host disk filled by the guest | Every file pulled from the guest stops at a byte limit (strace archive, PCAP). Events are capped, and guest command output is bounded by the agent's timeouts. |
| Tampered monitoring | Samples run unprivileged, so they can't kill the tracer (bpftrace or strace) or edit its logs (the work folder stays root's). On QEMU, the PCAP is written by QEMU on the host side of the NIC. One analysis per VM at a time (an OS file lock), so runs can't revert each other's disk. |
| Malicious rule archive | GitHub URLs only. The commit is pinned or resolved and recorded. Downloads and individual files are size-capped. Zip-slip paths are rejected. Every rule must compile. The new set is staged and swapped in atomically. |
| Poisoned or leaked threat intelligence | abuse.ch lists are downloaded in bulk and matched locally, so no indicator from an analysis is sent out. Downloads are HTTPS, size-capped and parsed as JSON or CSV data only. A bad list can cause wrong verdicts, not run code. The Auth-Key travels in the download URL (abuse.ch's scheme), so YEMU never logs or shows those URLs. |
| Hash lookups reveal what you analyse | Off by default. Turned on, only the sample's SHA-256 goes to MalwareBazaar or VirusTotal, never the file; a hash of a targeted sample can still tell its author it was found, so leave them off for sensitive cases. Answers are untrusted: each field is type-checked and cut to 120 characters, and a failed lookup is only a warning. The VirusTotal key is masked when the config is printed. |
| Tampered updates | App updates are downloaded only when the user confirms, and are verified against the release's `SHA256SUMS.txt`, whose Ed25519 signature must match the release key built into YEMU. Rule updates go through the same pinned, size-capped and zip-slip-safe sync as manual syncs. |
| Guest credentials | Each VM gets a random console password, and SSH password login is off. YEMU only talks to the guest through the agent. |
| Tampered guest tools | virtio-win, Process Monitor, Sysmon, YARA, the Visual C++ runtime and embeddable Python are pinned to one version and SHA-256, checked after every download and on every cached copy, before they go into a guest. |
| Forged report content | Reports escape guest strings (the PDF uses ReportLab's `escape`). The GUI renders guest data as plain text, never HTML, and so do its message boxes (Qt would otherwise render text that looks like HTML). The Analyze page's live view gets guest events while the run goes on. It shows them as plain-text rows with no links or tooltips, with control and text-direction characters replaced and each value cut to 300 characters. It draws them in batches from a queue, with at most 5,000 rows per table, so a flood of events can't freeze the app. The process graph draws its labels as plain-text graphics items, with control characters removed and each label cut short, and it draws at most 400 nodes. Scoring only counts behaviour attributed to the sample's own process tree. |

## Residual risks (what the analyst must manage)

- **Hypervisor escapes.** QEMU, KVM, WHPX, virtio devices, the slirp user-mode network stack and qemu-guest-agent all have had CVEs. Keep QEMU and the host OS patched. For hostile samples, use a **dedicated analysis machine** that holds no sensitive data.
- **Host-side parsers.** The parser worker (see above) can still read files the user can read, and on Windows it can still open network connections; a bug exploited there could leak data, but not modify the host or persist. Some parsing stays in YEMU's own process because it's plain Python over text and can't run native code: the in-guest YARA output, the fake internet's JSON log and the report writers (ReportLab). `[analysis].isolate_parsers = false` turns the worker off, for debugging only. Run YEMU as an unprivileged user, never as root or Administrator.
- **Evasion.** Samples can detect VMs, the tracer (bpftrace or strace in the process list; strace's ptrace where eBPF can't run), or the fake internet (every name resolves to one address, HTTP answers are empty, and HTTPS certificates come from a CA that isn't a public one), and then behave benignly. The fake internet runs as root inside the guest, so a sample that escalates can also forge its log. A `clean` verdict means "nothing observed", not "safe".
- **Windows guests.** The sample runs with `analyst`'s limited token, and the work folder and Procmon's log are writable only by SYSTEM and Administrators. But `analyst` is an administrator (it has to be, for autologon and the install), so a UAC bypass gives the sample a full token: it can then stop Procmon or Sysmon, which leaves gaps rather than forged events. YEMU checks at the end of the run whether Sysmon is still running and whether an event log was cleared, and reports either as a finding; a sample that stops Procmon only leaves a shorter log. The Sysmon events' XML is parsed in the locked-down worker, and a chunk with a DTD is refused. Defender is turned off in the guest, and the CSV parser on the host reads text the sample can influence (process names, paths, registry data). The fake internet runs as SYSTEM in the guest on Python's embeddable build, so a sample with a full token can stop it or tamper with its log, like on Linux.
- **Real-internet relay (Windows, opt-in).** When `[fakenet].relay_proxy` is set and the analyst approves a connection, real traffic from the sample reaches its server. That server sees the proxy's address and may change its behaviour, serve a next stage, or note that the sample was analysed. The guest has no route out: QEMU forwards a host loopback port *into* the guest, and the host is the one that connects outward. The guest only names the address in a header line, and the host checks it against the addresses the analyst approved during that run. It refuses anything that isn't a public address, so a compromised guest can't use the relay to reach the host, the LAN or an address nobody approved. A sample with a full token can still send any data it likes over an approved connection.
- **Interactive sessions.** In a session you work inside the VM the sample runs in. Don't type real credentials or open real accounts there: the sample can read what you type and see the screen. Its view of you is the console window only; clipboard sharing and file transfer aren't set up. The scoring trusts the tracer's process tree to tell the sample's processes from yours, so a sample that escalates to root can make its activity look like yours (unscored) or yours like its own.
- **Guest agent trust.** Output from the guest (strace logs, YARA hits in memory) is produced inside a compromised machine and can be forged by a sample that escalates to root. Treat it as evidence, not proof.
- **Update trust.** A compromised GitHub account alone can't ship an update, but a stolen release signing key (the `YEMU_SIGNING_KEY` Actions secret) could. Windows binaries aren't Authenticode-signed yet (see the roadmap). The same applies to third-party rule sources such as YARA Forge: a malicious rule can cause false verdicts or slow scans, but it can't execute code on the host.
- **Mistakes in `allow_internet`.** Setting `[network].allow_internet = true` lets samples run on a libvirt NAT or bridged network, which deliberately exposes live infrastructure to them.
- **Shared resources.** Don't add shared folders, clipboard sharing, USB passthrough or port forwards to analysis VMs. YEMU doesn't configure any, but manual changes in virt-manager could add them.

## Responsible use

YEMU is for analysing malware you are authorised to handle: your own incident response, research samples, or CTF material. Don't use it to develop, test or tune malware against detection. Follow your organisation's handling policy and the laws that apply to you. Keep samples in password-protected archives outside the analysis environment.
