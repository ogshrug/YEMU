# Code signing

The Windows programs (`yemu.exe`, `yemu-gui.exe`) and the installer are **not signed yet**, so SmartScreen and Defender may warn you the first time. For now, check your download against the release's `SHA256SUMS.txt`, which is signed with YEMU's release key. YEMU does this itself when it updates.

The release workflow is ready to sign with the [SignPath Foundation](https://signpath.org), which signs open-source projects for free. It starts by itself once the repository has the settings below. Until then, releases are built without it.

## What gets signed

Only YEMU's own files are signed: the two programs, and the installer. Python, Qt and other libraries keep the signature they came with, if any. `.github/workflows/release.yml` does it in this order:

1. Builds the bundle, zip and installer (`scripts/build.py --installer`).
2. Uploads `yemu.exe` and `yemu-gui.exe`, has them signed (artifact configuration `executables`) and puts them back.
3. Builds the zip and installer again with the signed programs (`scripts/build.py --repackage --installer`).
4. Uploads the installer, has it signed (artifact configuration `installer`) and puts it back.
5. Checks every signature with `Get-AuthenticodeSignature`. The build fails if one isn't valid.

Steps 2 and 4 wait until someone approves the request in SignPath, for up to five hours each. The Foundation wants a person to approve every release.

It also wants version information on signed files, so every build checks that both programs have the product name YEMU and the right version.

## Setting it up (owner)

1. Apply at <https://signpath.org/apply>. You need an OSI license (YEMU has Apache-2.0) and multi-factor authentication on GitHub and SignPath for everyone on the team. They don't accept **hacking tools**. YEMU is a defensive tool that analyzes malware in an isolated VM, so describe it that way. The Foundation decides.
2. In SignPath, create a project for this repository and link the trusted build system **GitHub.com** to it. You can also install the [SignPath GitHub App](https://github.com/apps/signpath) on the repository.
3. Add two artifact configurations, and paste in these files:
   - slug `executables`: [`packaging/signpath/executables.xml`](../packaging/signpath/executables.xml)
   - slug `installer`: [`packaging/signpath/installer.xml`](../packaging/signpath/installer.xml)
4. Create a signing policy (the Foundation's release-signing policy) and a CI user who can submit to it.
5. In the GitHub repository settings, add:
   - the secret `SIGNPATH_API_TOKEN`, which is the CI user's API token
   - the variables `SIGNPATH_ORGANIZATION_ID`, `SIGNPATH_PROJECT_SLUG` and `SIGNPATH_POLICY_SLUG`
6. The Foundation's privacy rule is already covered. The installer shows what YEMU downloads (`packaging/windows/privacy.txt`) and lets you turn off each download that's on by default. See Privacy in the README.
7. Once YEMU is approved, put the policy below in the README and on the release pages. The Foundation requires it.

## Code signing policy (to publish once approved)

> Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by
> [SignPath Foundation](https://signpath.org).
>
> - Committers and reviewers: [Armaan Guha](https://github.com/ogshrug)
> - Approvers: [Armaan Guha](https://github.com/ogshrug)
>
> Privacy: YEMU only connects to other systems for the features below, and each can be turned off.
>
> | Connection | What for | Turn off |
> |---|---|---|
> | GitHub (api.github.com) | checking for a newer YEMU release | `[updates].check_on_startup = false`, or `YEMU_NO_UPDATE_CHECK=1` |
> | GitHub (YARA Forge, rule repositories) | downloading YARA rules | `[rules].auto_update = false` |
> | abuse.ch | downloading lists of known-bad addresses and hashes, matched on your machine | `[intel].enabled = false` |
> | MalwareBazaar (mb-api.abuse.ch), VirusTotal | looking up the sample's SHA-256 (never the file); **off by default** | leave `[enrichment].malwarebazaar` and `virustotal` false (the default) |
> | A proxy you choose | the real-internet relay, only for connections you approve during an analysis | leave `[fakenet].relay_proxy` empty (the default) |
>
> Nothing from an analysis (samples, reports, hashes) is sent anywhere, unless you turn on the online hash lookups, which send the sample's SHA-256 only.
