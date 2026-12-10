# Code signing

The Windows executables (`yemu.exe`, `yemu-gui.exe`) and the installer are **not signed yet**, so SmartScreen and
Defender may warn the first time they run. Until they are, verify downloads against the release's
`SHA256SUMS.txt`, which is signed with YEMU's release key (the built-in updater does this for you).

The release workflow is ready to sign through the [SignPath Foundation](https://signpath.org), which signs
open-source projects for free. Signing turns on by itself once the repository has the settings below; until then
the release builds exactly as before.

## What gets signed

Only YEMU's own files: the two executables, then the installer built around them. Bundled third-party files
(Python, Qt, libraries) keep their own signatures or none. The steps in `.github/workflows/release.yml`:

1. Build the bundle, zip and installer (`scripts/build.py --installer`).
2. Upload `yemu.exe` and `yemu-gui.exe`, sign them (artifact configuration `executables`), and put them back.
3. Rebuild the zip and installer around the signed executables (`scripts/build.py --repackage --installer`).
4. Upload the installer, sign it (artifact configuration `installer`), and put it back.
5. Check every signature with `Get-AuthenticodeSignature`; the build fails if any isn't valid.

Every release waits in step 2 and step 4 until an approver approves the signing request in SignPath (the
Foundation requires a manual approval for each release). The workflow waits up to five hours for each.

Every build also checks that both executables carry version information (product name YEMU and the release's
version), which the Foundation requires on signed files.

## Setting it up (owner)

1. Apply at <https://signpath.org/apply>. Their conditions include an OSI license (YEMU is Apache-2.0),
   multi-factor authentication on GitHub and SignPath for every team member, and **no hacking tools**. YEMU
   analyses malware in an isolated VM and is a defensive tool, but the Foundation decides; describe it that way.
2. In SignPath: create a project for this repository, link the predefined trusted build system **GitHub.com**
   to it, and optionally install the [SignPath GitHub App](https://github.com/apps/signpath) on the repository.
3. Add two artifact configurations, pasting the files in this repository:
   - slug `executables`: [`packaging/signpath/executables.xml`](../packaging/signpath/executables.xml)
   - slug `installer`: [`packaging/signpath/installer.xml`](../packaging/signpath/installer.xml)
4. Create a signing policy (the Foundation's release-signing policy) and a CI user with submitter rights on it.
5. In the GitHub repository settings, add:
   - secret `SIGNPATH_API_TOKEN`: the CI user's API token;
   - variables `SIGNPATH_ORGANIZATION_ID`, `SIGNPATH_PROJECT_SLUG` and `SIGNPATH_POLICY_SLUG`.
6. The installer already meets the Foundation's privacy condition: it shows what YEMU downloads (`packaging/windows/privacy.txt`) and has a checkbox to turn off each default download (see the README's Privacy section).
7. Once approved, publish the code signing policy below on the project's home page (the README) and release
   pages, as the Foundation requires.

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
