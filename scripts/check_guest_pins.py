"""Downloads every guest tool YEMU pins and checks it still matches (run weekly by .github/workflows/pins.yml).
Exits 1 and names the file when one has changed upstream, so the pin can be updated before a user hits it.
The Windows evaluation ISOs (5 to 8 GB each) are only checked to still be there at their pinned size."""

import hashlib
import sys

import requests

from yemu.core.vm_provisioner import VMProvisioner


def sha256(url):
    digest = hashlib.sha256()
    with requests.get(url, stream=True, timeout=(15, 300)) as r:
        r.raise_for_status()
        for chunk in r.iter_content(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def main():
    failed = 0
    for url, pinned in VMProvisioner.PINNED.items():
        try:
            got = sha256(url)
        except requests.RequestException as e:
            print(f"FAIL {url}: {e}")
            failed += 1
            continue
        if got == pinned:
            print(f"ok   {url}")
        else:
            print(f"FAIL {url}: SHA-256 is now {got}, pinned {pinned}")
            failed += 1
    for version, iso in VMProvisioner.WINDOWS_ISOS.items():
        try:
            r = requests.head(iso.url, allow_redirects=True, timeout=(15, 60))
            size = int(r.headers.get("content-length", 0))
        except (requests.RequestException, ValueError) as e:
            print(f"FAIL Windows {version}: {e}")
            failed += 1
            continue
        if r.status_code == 200 and size == iso.size:
            print(f"ok   Windows {version}")
        else:
            print(f"FAIL Windows {version}: HTTP {r.status_code}, {size} bytes (pinned {iso.size})")
            failed += 1
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
