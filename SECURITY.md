# Security policy

## Reporting a vulnerability

Please report security problems privately. Use **Report a vulnerability** on the repository's *Security* tab, or email **armaanguha@gmail.com**. Don't open a public issue.

Tell us:

- the YEMU version (`yemu --version`)
- your operating system
- the VM backend (`yemu doctor` shows it)
- how to reproduce it

If a sample can get from the guest to the host, describe how. Don't send live malware.

You should hear back within a few days. Fixes come out as a new release, and the changelog credits you unless you'd rather not be named.

## Supported versions

Only the latest release gets security fixes.

## Scope

We want to know about anything that lets a sample in an analysis VM affect the host, reach the network when it shouldn't, or change other analyses. Problems with downloading rules or making reports count too.

The [threat model](docs/threat-model.md) says what YEMU does and doesn't protect against. Report bugs in QEMU, KVM, WHPX or libvirt to those projects.
