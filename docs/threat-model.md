# YEMU threat model

YEMU runs untrusted code on purpose. This page says what it protects, who it protects against and how, and which risks are left for you to manage.

## What YEMU protects

| What | Why it matters |
|---|---|
| **Your computer** | If a sample escapes the VM, or finds a bug in the code that reads its results, it has your computer. |
| **Your network and the internet** | A sample must not spread, attack others or reach the people behind it. That would do real harm, and tell them someone is looking. |
| **The results** | A sample shouldn't be able to fake or hide what it did, or affect later analyses. |
| **Your secrets** | Passwords, SSH keys and other private data must never end up in the VM. |

## Adversaries

1. **The sample.** Assume it's hostile, knows about VMs and is trying to get out. It runs as `analyst`, which has limited rights, if the VM has that account and you didn't set `[analysis].run_as_root`. It may still become root. The install scripts of a `.deb` always run as root.
2. **Everything the sample can write to** that YEMU reads afterwards: trace logs, file names, YARA output, `/proc` data and the network capture.
3. **Rule sources.** A YARA repository that was taken over could send harmful archives or rules.
4. **Mistakes in your setup**, like a VM attached to a NAT or bridged network.

YEMU doesn't protect against someone who already has access to your account, or against a compromised QEMU, libvirt, Python or PyPI package. Keep those updated.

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

### The network

The analysis network is isolated: a libvirt network without `<forward>`, or QEMU's user-mode network with `restrict=on`. Before every run YEMU checks the VM's interfaces, and **stops** if one can reach your network or the internet. QEMU's NAT is refused even with `allow_internet`, because it can also reach programs on your own computer.

A VM is only online while YEMU builds or furnishes it, which is before any sample is in it. Its browser then visits a fixed list of popular sites to get a history. If furnishing fails, the VM goes back to the isolated network and its snapshot.

When Windows restarts during a run, it comes back on the same isolated network. On WHPX that means YEMU starts QEMU again with the same settings.

On Linux and macOS, YEMU talks to QEMU and the guest agent over unix sockets in a private folder, so there's no open port.

### Clean starts and limits

The VM goes back to `clean-baseline` before every run. **If that fails, the run stops before the sample starts.** Only one analysis can use a VM at a time, so two runs can't revert each other's disk.

A run ends after `[analysis].timeout`, and the VM is always switched off. The size of the sample, the number of stored events and the size of the capture are limited too. Every file copied from the guest stops at a maximum size, so a sample can't fill your disk.

On KVM the snapshot also holds the guest's memory. It's taken after the VM was moved to the isolated network and checked. The network settings come from QEMU's command line and not from the snapshot, so a restored VM still has `restrict=on`. Disk and memory are restored together. If QEMU refuses, the disk is reverted and the VM boots instead. YEMU then sets the guest's clock.

### Commands and file names from the guest

Every run uses random paths in the guest, and all of them are quoted. YEMU only accepts trace files named `strace.<pid>`. eBPF records are JSON lines, and each field is checked. Process IDs have to be numbers. Text from the guest never becomes part of a command on your computer.

### Reading the sample and its logs

This is the riskiest work, so it happens in a separate, locked-down process (`yemu/core/isolate.py`). It handles the YARA scan, static analysis, capa, the traces, the Procmon and Sysmon logs and the packet capture.

The process opens its input and output, then gives up its rights before it reads anything untrusted. It has limits on memory, processor time and file size, and can't start other programs. On Linux it also can't open new files or connections, can't gain rights, and never runs as root. On Windows it runs at Low integrity, so it can't change your files. It answers in JSON and is stopped after `[analysis].parser_timeout`. A bug in a parser can give you wrong results for that run, but it can't take over your computer from there.

The live view uses one such process for the whole run. If it hangs for 30 seconds it's replaced, up to three times. What it returns is shown, but never stored or scored.

### Archives

Zip and 7z files are listed and unpacked in the same kind of process. Only the file you picked is written, into a random private folder, with a cleaned-up name and no folders. It can be as big as the sample limit allows (1 GB by default), and memory is limited, so an archive bomb doesn't get far. With no limit, or with **Freesize** on, unpacking stops when 2 GB of disk space is left. At most 10,000 entries are listed. The file is deleted when the analysis ends.

### Suricata

Suricata reads hostile packets in native code. You install it yourself, and YEMU runs it with limited memory and processor time, no way to gain rights, Low integrity on Windows, and no network on Linux. It can only write to its log folder.

Its output is read in the locked-down process. Alert fields are treated as text and cut to 300 characters, with at most 1,000 alerts per pass. The pass over decrypted HTTPS reads a capture YEMU makes from the fake internet's log.

The rules come from ET Open, through `suricata-update`. ET Open has no versions, so YEMU writes down the SHA-256 of what was installed. Alerts add to the score, so a sample that triggers them on purpose only makes itself look worse.

### Sigma

The rules come from one fixed SigmaHQ release, and its SHA-256 is checked. Nothing in the zip is written to disk except the converted queries, and names with `..` or a leading `/` are skipped.

The queries run in the locked-down process, in a database that only exists in memory. Values from the sample are never put into the SQL itself. They're cut to 2,000 characters, and at most 200 matches are kept. As with Suricata, a sample can only raise its own score.

### Process dumps

The sample controls its own memory, so the list of memory regions is checked line by line and anything unexpected is dropped. Copies are limited to 16 MB each and 64 MB per run. They're saved under their SHA-256, scanned in the locked-down process and never run.

### Malware configurations

Decoding a configuration means working with bytes the attacker chose. It happens in the locked-down process, on files of at most 64 MB, with fixed limits: 128 settings, 50 servers and 12 possible AES keys. A broken configuration is dropped. Values are treated as text and cut to 300 characters. Ports have to be real ports, and only proper host names and IPv4 addresses join the IOCs.

### Memory dumps

Volatility reads the guest's memory, which the sample also controls. It's started by the locked-down process and has the same limits on memory, processor time and rights. On Windows it can only write to its own folder.

It's less locked down than the other parsers in two ways. It can open files, because it needs the dump and its symbols. And on Windows it keeps the network, because it gets symbols from Microsoft. On Linux it has no network when your system allows unprivileged user namespaces, and the symbols are downloaded before it starts. It runs as your own user there, so don't run YEMU as root.

QEMU or libvirt writes the dump, never the guest, and it's deleted after reading. Linux symbols are only downloaded from GitHub, with a size limit.

### URLs

Your computer fetches the URL, so the site sees your address unless you set `[url].proxy`. The name is looked up with your computer's DNS, even with a proxy.

At every step, all addresses the name leads to must be public. That stops a link or redirect from reaching your computer, your network or a cloud server's metadata service. IPv6 addresses with an IPv4 one inside (NAT64) are judged by the one inside.

A fetch ends after 15 minutes or at `max_mb`. The file gets a safe name in its own folder, is never opened on your computer, and is deleted after the run. Pages are only searched for links.

### HTTPS decryption

Each run gets a new certificate authority. Only that run's guest trusts it, and it's gone after the snapshot is reverted. Its private key is in the guest, so a sample could read it, but it's useless for any other run. Certificates are only made for names that look like DNS names, or else for the address.

### Screenshots

The hypervisor draws the picture on your computer. The guest decides what's in it, but not how the file is built. libvirt's pictures are converted by YEMU and can be 8192×8192 at most. File names are checked before a report opens them, and a run keeps `max_screenshots` plus one.

### Tampering with the recording

Samples run without admin rights, so they can't stop the Linux tracer or change its logs. On the QEMU backend the packet capture is made outside the VM.

### YARA rules

Rules only come from GitHub, from one exact commit that's written down. Files and downloads have a maximum size, and a set can be 256 MB unpacked. Archives can't write outside their folder. Every rule has to compile, and `include` is off so a rule can't read other files. The new set replaces the old one only when everything worked.

### Threat intelligence

The abuse.ch lists are downloaded whole and compared on your computer, so nothing about your analysis is sent out. They're treated as data, with a size limit. A bad list can cause a wrong verdict but can't run code. Your Auth-Key is part of the download address, so YEMU never logs or shows those addresses.

Hash lookups are off by default. When you turn them on, only the sample's SHA-256 goes to MalwareBazaar or VirusTotal, never the file. In a targeted attack even that can tell the author they were found, so leave lookups off for sensitive cases. The answers are checked and cut to 120 characters, and a failed lookup is only a warning. Your VirusTotal key is hidden when you print the config.

### Updates

YEMU downloads an app update only when you say so. The release's `SHA256SUMS.txt` must have a valid Ed25519 signature from the release key built into YEMU, and the file must match it. It must also be the version that was offered, so an older signed release can't be passed off as new.

The release job checks its signing library by hash before the step that has the key. Only that job can write to the repository.

### Programs next to a sample

Windows looks for programs in the current folder first, which may be where your samples are. YEMU only uses programs from your PATH, starts Windows' own tools by their full path, and runs its parsers in an empty private folder (`yemu/core/programs.py`).

### Text in the terminal

On a terminal, `yemu` prints control characters and characters that change the text direction as `\x1b` and the like. A file name can't move the cursor, change earlier output or reach your clipboard. Output to a file or pipe isn't changed.

### Tools and passwords in the guest

Every VM gets a random password, and you can't log in over SSH with it. YEMU only uses the guest agent.

Everything installed in a Windows guest is one fixed version with a known SHA-256: the Windows ISOs, virtio-win, Process Monitor, Sysmon, YARA, the Visual C++ runtime, Python, Firefox, SumatraPDF, 7-Zip and LibreOffice. The hash is checked after every download, and again when a saved copy is used.

### What you see in a report

Text from the guest is always shown as plain text in the app, never as HTML, also in tooltips and message boxes. The PDF escapes it.

The live view removes control characters and cuts each value to 300 characters. It shows at most 5,000 rows per table, so a flood of events can't freeze the app. The graph draws at most 400 nodes. Only what the sample's own processes did is scored.

## Residual risks (what the analyst must manage)

### Hypervisor escapes

QEMU, KVM, WHPX, the virtio devices, QEMU's network code and the guest agent have all had security holes. Keep QEMU and your system updated. For hostile samples, use a **separate computer** without anything sensitive on it.

### Parsers on your computer

The locked-down process can still read the files you can read, and on Windows it can still open connections. A bug there could leak data, but it couldn't change your computer or stay on it.

Some reading happens in YEMU itself, because it's plain Python working on text: the YARA output from the guest, the fake internet's log and the report writers. `[analysis].isolate_parsers = false` turns the separate process off and is only meant for debugging. Never run YEMU as root or Administrator.

### Evasion

A sample can notice the VM, the tracer or the fake internet, and then do nothing. The fake internet is easy to spot: every name leads to the same address, pages are empty, and the HTTPS certificates don't come from a public authority. It runs as root in the guest, so a sample that becomes root can change its log.

`clean` means YEMU saw nothing. It doesn't mean the file is safe.

### Windows guests

The sample starts with limited rights, and only SYSTEM and administrators can write to the work folder and Procmon's log. But a program that asks for administrator rights gets them, as if the person had clicked Yes, and `analyst` is an administrator, since Windows needs that to sign in by itself. A sample that asks for full rights, or gets around UAC, can write there and can stop Procmon or Sysmon. That leaves gaps in the record.

At the end YEMU checks whether Sysmon still runs and whether an event log was cleared, and reports either. A sample that only stops Procmon leaves a shorter log and nothing else.

Defender is off in the guest. The fake internet runs as SYSTEM, so a sample with full rights can stop it or change its log. Text like process names, paths and registry data comes from the sample, and the logs are read in the locked-down process. Sysmon events that contain a DTD are refused.

### Runs with the real internet

This is off unless you ask for it, for one run at a time. With `--internet`, live malware reaches its real servers. It can download its next stage, send out what's in the VM, attack sites over allowed web connections, and show the people behind it that it ran. YEMU makes that harder. It can't make it safe.

**The gateway.** The analysis VM has one network card, connected to a second, throwaway VM. That VM can't connect out either, because its other card is on QEMU's `restrict=on` network. All it can do is ask YEMU for a connection. A sample that takes it over can do no more than that.

**The connection.** YEMU reads one short line per request. It allows only public IPv4 addresses and checked ports, applies the limits, and connects through your Tor, proxy or VPN. A `direct` exit is refused. VPN connections are tied to the VPN's network adapter, so they fail when it drops and don't take another way. Network cards and virtual switches are refused as a VPN. For a VPN or proxy, YEMU compares the address the internet sees with your own and refuses it if they're the same. DNS answers with private addresses are dropped, and YEMU connects to the address it checked.

**If something stops.** If YEMU is killed, the sample is cut off at once, and the gateway switches itself off three minutes later. If the gateway's QEMU stops, YEMU cuts the run and stops using its port, because another program could take that port over. The run's token is never sent there.

**How it's tested.** CI attacks this for real, with a root shell in the gateway and in the guest (`tests/e2e/internet.py`), and by removing a WireGuard tunnel in the middle of a run (`tests/e2e/vpn.py`). A review in December 2026 tried private addresses in every spelling, IPv6, DNS outside the exit, odd ports, junk from a hostile gateway, a VPN that drops, a gateway that dies, and connections to the gateway itself. Each of these has a test in `tests/test_internet.py`.

**What's left:**

- An escape from QEMU, now with two VMs to escape from.
- A Tor exit, proxy or VPN that logs or changes the traffic.
- An exit that leads into your own network, which YEMU can't see.
- Programs that run as you on this computer. They can reach the cable between the VMs and the gateway's port, although each run has its own token.

### The real-internet relay

This is for Windows guests, and also off by default. If you set `[fakenet].relay_proxy` and approve a connection, real traffic from the sample reaches its server. The server sees the proxy's address. It may act differently, send a next stage or notice that the sample was analyzed.

The guest itself still has no way out. Your computer makes the connection, and only to public addresses you approved in that run, so a hostile guest can't use it to reach anything else. Over an approved connection, a sample with full rights can send whatever it likes.

### Automated interactivity

Emails, PDFs, Office files and pictures are taken apart on your computer, in the locked-down process. Only links and attachments are taken out, and nothing is run there. The limits are fixed:

| What | Limit |
|---|---|
| Emails inside emails | 3 levels |
| Attachments | 20, 64 MB in all |
| Links | 20 |
| Unpacked data per PDF | 32 MB |
| Each part of an Office file | 8 MB |
| Each picture | 40 megapixels |

File names keep only safe characters. Links have to start with `http://` or `https://`, and only the guest opens them, on the isolated network.

During the run, UAC prompts are off for the administrator account, Office runs macros and SmartScreen is off. All three come back with the snapshot. The part that clicks runs with full rights so it can press an installer's buttons, but files are opened separately, with the rights a double-click gives. It only presses buttons on its list, and never in File Explorer, the taskbar, the Start menu, browsers or Procmon. The sample can change the guest's log of what was clicked, so YEMU shows it but never acts on it.

### Interactive sessions

You're working in the same VM as the sample. It can read what you type and see the screen, so don't enter real passwords or open real accounts. There's no shared clipboard or file transfer.

The screen comes from YEMU's own small VNC client. It checks every size against the screen, up to 8192 pixels a side, and ignores clipboard text from the guest. On Linux, QEMU's VNC server is on a unix socket in a folder only you can open. On Windows it's on `127.0.0.1` and needs a certificate that's made each time the VM starts. Other accounts on the computer can't connect. A program running as you could, because it can read those files. With libvirt there's no server at all, and YEMU gets the connection directly.

YEMU relies on the process tree to tell the sample's processes from yours. A sample that becomes root can make its work look like yours, which isn't scored, or yours look like its own.

### The guest agent

Everything the guest reports comes from a computer the sample may control. If the sample became root, it could have faked it. Treat it as evidence and not as proof.

### Trust in updates

Someone who takes over the GitHub account can't ship an update with that alone. Someone who steals the release key (the `YEMU_SIGNING_KEY` secret) can. The Windows files aren't code-signed yet, see the roadmap.

The same goes for rule sources like YARA Forge. A bad rule can cause wrong verdicts or slow scans, but it can't run code on your computer.

### Allowing the internet by mistake

`[network].allow_internet = true` lets samples run on a libvirt NAT or bridged network. They can then attack real systems.

### Benchmarks

`yemu benchmark` runs every file on its list without asking, so only list files you're ready to run. Each one is checked against its SHA-256 first, unpacked in the locked-down process and deleted afterwards. The list and `results.json` name real samples and their verdicts. They stay in your data folder unless you move them. Keep the samples in their password-protected archives.

### Shared resources

Don't add shared folders, a shared clipboard, USB devices or port forwards to an analysis VM. YEMU never does, but you could by accident in virt-manager.

## Responsible use

Use YEMU for malware you're allowed to handle, such as your own incidents, research samples or CTF files. Don't use it to build malware or to test whether malware gets past detection. Follow your organisation's rules and the law where you live, and keep samples in password-protected archives outside the analysis VM.
