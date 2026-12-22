import hashlib
import logging
import os
import secrets
import subprocess
import tempfile
from typing import NamedTuple

import requests
import yaml

from yemu import paths
from yemu.core import programs
from yemu.core.qemu_tools import NO_WINDOW
from yemu.core.vm_catalog import ANALYST, CATALOG, provision_script


class DownloadError(Exception):
    """A download that does not match its pinned SHA-256."""


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class WindowsIso(NamedTuple):
    url: str
    sha256: str
    size: int


class WindowsPreset(NamedTuple):
    url: str
    sha256: str
    filename: str
    command: str


class VMProvisioner:
    DISTROS = {
        "ubuntu": "https://releases.ubuntu.com/24.04/ubuntu-24.04.1-live-server-amd64.iso",
        "mint": "https://mirrors.layeronline.com/linuxmint/stable/22/linuxmint-22-cinnamon-64bit.iso",
        "alpine": "https://dl-cdn.alpinelinux.org/alpine/v3.20/releases/x86_64/alpine-virt-3.20.3-x86_64.iso",
    }
    # Windows 11 Enterprise 90-day evaluations (one edition, so no product key or image choice), newest first: the
    # first is what `--distro windows` installs. Microsoft's download host, pinned by SHA-256 and size; the
    # Evaluation Center refuses scripts, so a new version is added here (scripts/check_guest_pins.py checks the
    # links still work).
    WINDOWS_ISOS = {
        "26H2": WindowsIso(
            "https://software-static.download.prss.microsoft.com/dbazure/26300.9457.260913-1737.26h2_ge_release_svc_refresh_CLIENTENTERPRISEEVAL_OEMRET_x64FRE_en-us.iso",
            "bc3f24086ebadc94489066b5ad78089e2cf5c3491e90e790bb81a2b199c10e38",
            8225329152,
        ),
        "25H2": WindowsIso(
            "https://software-static.download.prss.microsoft.com/dbazure/888969d5-f34g-4e03-ac9d-1f9786c66749/"
            "26200.6584.250915-1905.25h2_ge_release_svc_refresh_CLIENTENTERPRISEEVAL_OEMRET_x64FRE_en-us.iso",
            "a61adeab895ef5a4db436e0a7011c92a2ff17bb0357f58b13bbc4062e535e7b9",
            7092807680,
        ),
        "24H2": WindowsIso(
            "https://software-static.download.prss.microsoft.com/dbazure/888969d5-f34g-4e03-ac9d-1f9786c66749/"
            "26100.1742.240906-0331.ge_release_svc_refresh_CLIENTENTERPRISEEVAL_OEMRET_x64FRE_en-us.iso",
            "755a90d43e826a74b9e1932a34788b898e028272439b777e5593dee8d53622ae",
            5387960320,
        ),
    }
    WINDOWS_LATEST = next(iter(WINDOWS_ISOS))

    CLOUD_IMAGES = {key: d.image_url for key, d in CATALOG.items()}

    VIRTIO_WIN_URL = (
        "https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/archive-virtio/"
        "virtio-win-0.1.302-1/virtio-win-0.1.302.iso"
    )
    # Sysinternals only publishes the latest Process Monitor, under one URL
    PROCMON_URL = "https://download.sysinternals.com/files/ProcessMonitor.zip"
    # Sysmon too (Windows 11's built-in Sysmon feature came after the evaluation image's build)
    SYSMON_URL = "https://download.sysinternals.com/files/Sysmon.zip"
    PYTHON_EMBED_URL = "https://www.python.org/ftp/python/3.13.9/python-3.13.9-embed-amd64.zip"
    # Microsoft's permanent link for one build (aka.ms/vs/17/release/vc_redist.x64.exe moves with each release)
    VC_REDIST_URL = (
        "https://download.visualstudio.microsoft.com/download/pr/3d45ef10-4d79-4d96-ba6f-3b0615ee9602/"
        "CC0FF0EB1DC3F5188AE6300FAEF32BF5BEEBA4BDD6E8E445A9184072096B713B/VC_redist.x64.exe"
    )
    # the guest's yara must load rules compiled by the host's yara-python, so the versions match
    YARA_WIN_URL = "https://github.com/VirusTotal/yara/releases/download/v4.5.4/yara-v4.5.4-2355-win64.zip"
    # software presets for Windows guests (yemu vm create --presets); all open source, installed silently.
    # command: Start-Process's arguments, {path} being the installer in the guest
    WINDOWS_PRESETS = {
        "browser": WindowsPreset(
            "https://archive.mozilla.org/pub/firefox/releases/153.9.0esr/win64/en-US/Firefox%20Setup%20153.9.0esr.msi",
            "95c86460805b0e65246c4942ba69d311f781934e8e5f1d288903b1f264c6b9d5",
            "firefox-153.9.0esr.msi",
            "msiexec.exe -ArgumentList '/i','{path}','/qn','/norestart'",
        ),
        "pdf": WindowsPreset(
            "https://files.sumatrapdfreader.org/software/sumatrapdf/rel/3.6.1/SumatraPDF-3.6.1-64-install.exe",
            "1eee71cccd2ea6e94d5bcea54ee2f759844da3e1a0ee2f6045035b1d17b94381",
            "sumatrapdf-3.6.1-install.exe",
            "'{path}' -ArgumentList '-install','-s','-all-users'",
        ),
        "archive": WindowsPreset(
            "https://github.com/ip7z/7zip/releases/download/26.06/7z2606-x64.exe",
            "9b697f65ecc2d9b0152f5ee96d72dde522a7827690349d9307935dacf40f42ec",
            "7z2606-x64.exe",
            "'{path}' -ArgumentList '/S'",
        ),
        "office": WindowsPreset(
            "https://downloadarchive.documentfoundation.org/libreoffice/old/26.8.3.1/win/x86_64/"
            "LibreOffice_26.8.3.1_Win_x86-64.msi",
            "0e6918c273eabbdbbd800ee0dacbbf130a14c13c2e4cec861b06dd59e015bf94",
            "libreoffice-26.8.3.1.msi",
            # REGISTER_ALL_MSO_TYPES: Word and Excel files open in LibreOffice, so a lure document opens
            "msiexec.exe -ArgumentList '/i','{path}','/qn','/norestart','ALLUSERS=1','CREATEDESKTOPLINK=0',"
            "'REGISTER_ALL_MSO_TYPES=1','ISCHECKFORPRODUCTUPDATES=0','QUICKSTART=0','RebootYesNo=No'",
        ),
    }
    # SHA-256 of every tool that runs in a Windows guest, checked before it is used (scripts/check_guest_pins.py
    # checks them weekly). Microsoft replaces ProcessMonitor.zip in place, so a new Process Monitor is refused
    # until YEMU pins it.
    PINNED = {
        VIRTIO_WIN_URL: "303f7ae40dad495d6ae474fdc571df58958a4dbc5c37a522d80f9a203867949d",
        PROCMON_URL: "f4156a80f127f65d40decdcedc7c50720f7bdbc9f81dce34e3a2f8d9737b561f",
        SYSMON_URL: "87b176c29e4be8a943136d5eec5ff1a2bc0089778722597b6d67caf1317dd2e1",
        PYTHON_EMBED_URL: "91d828c2da3a029b41699e918674a0cb379c02cf20dab9c501306885f837402a",
        VC_REDIST_URL: "cc0ff0eb1dc3f5188ae6300faef32bf5beeba4bdd6e8e445a9184072096b713b",
        YARA_WIN_URL: "1981616eddb144d37a5e2b1f27ad80ca436af4bb0c04ed58e959f5fcd045cc00",
        **{p.url: p.sha256 for p in WINDOWS_PRESETS.values()},
    }

    def __init__(self, download_dir=None):
        download_dir = str(download_dir or paths.images_dir())
        self.download_dir = download_dir
        self.logger = logging.getLogger(__name__)
        # Per-provisioner random guest password instead of a hard-coded one
        self.guest_password = secrets.token_urlsafe(12)

    def download_file(self, url, filename=None, progress_callback=None, sha256=None):
        if not filename:
            filename = os.path.basename(url)
        target_path = os.path.join(self.download_dir, filename)
        pinned = sha256 or self.PINNED.get(url)

        if os.path.exists(target_path):
            if not pinned or _sha256(target_path) == pinned:
                self.logger.info(f"File {filename} already exists.")
                return target_path
            self.logger.info(f"The cached {filename} is not the pinned version; downloading it again.")

        # Download to .part and rename, so an interrupted download is never mistaken for a complete one
        part_path = target_path + ".part"
        self.logger.info(f"Downloading {url} to {target_path}...")
        try:
            with requests.get(url, stream=True, timeout=30) as response:
                response.raise_for_status()
                total = int(response.headers.get("content-length", 0))
                done = 0
                digest = hashlib.sha256()
                with open(part_path, 'wb') as f:
                    for chunk in response.iter_content(chunk_size=1024 * 1024):
                        f.write(chunk)
                        digest.update(chunk)
                        done += len(chunk)
                        if progress_callback:
                            progress_callback(done, total)
            if pinned and digest.hexdigest() != pinned:
                raise DownloadError(
                    f"{filename} from {url} is not the file YEMU expects (SHA-256 {digest.hexdigest()}, expected "
                    f"{pinned}). It may have been updated upstream: a newer YEMU will pin the new version."
                )
            os.replace(part_path, target_path)
            self.logger.info(f"Downloaded {target_path}")
        except Exception as e:
            self.logger.error(f"Download failed: {e}")
            try:
                os.remove(part_path)
            except OSError:
                pass
            raise
        return target_path

    def download_iso(self, distro_name):
        if distro_name not in self.DISTROS:
            raise ValueError(f"Unknown distro: {distro_name}")
        return self.download_file(self.DISTROS[distro_name])

    def download_windows(self, version=None, progress_callback=None):
        """The Windows 11 evaluation ISO for version (24H2, 25H2...; None: the newest YEMU knows), SHA-256 checked."""
        version = (version or self.WINDOWS_LATEST).upper()
        if version not in self.WINDOWS_ISOS:
            raise ValueError(f"Unknown Windows version {version}: choose from {', '.join(self.WINDOWS_ISOS)}")
        iso = self.WINDOWS_ISOS[version]
        name = f"win11-enterprise-eval-{version.lower()}.iso"
        return self.download_file(iso.url, name, progress_callback, sha256=iso.sha256)

    def download_cloud_image(self, distro_name):
        if distro_name not in self.CLOUD_IMAGES:
            raise ValueError(f"Unknown cloud image distro: {distro_name}")
        return self.download_file(self.CLOUD_IMAGES[distro_name])

    def download_virtio_win(self):
        return self.download_file(self.VIRTIO_WIN_URL, "virtio-win.iso")

    def download_procmon(self):
        return self.download_file(self.PROCMON_URL, "ProcessMonitor.zip")

    def download_sysmon(self):
        return self.download_file(self.SYSMON_URL, "Sysmon.zip")

    def download_yara_windows(self):
        return self.download_file(self.YARA_WIN_URL, "yara-v4.5.4-win64.zip")

    def download_vc_redist(self):
        """Microsoft's Visual C++ runtime installer; yara64.exe won't start without it."""
        return self.download_file(self.VC_REDIST_URL, "vc_redist.x64.exe")

    def download_python_embed(self):
        """Python's embeddable build (stdlib only, no installer), for the fake internet in Windows guests."""
        return self.download_file(self.PYTHON_EMBED_URL, "python-embed.zip")

    def download_preset(self, name):
        """A Windows software preset's installer (WINDOWS_PRESETS), checked against its pin."""
        preset = self.WINDOWS_PRESETS[name]
        return self.download_file(preset.url, preset.filename)

    @staticmethod
    def _find_mkisofs():
        for exe in ["genisoimage", "mkisofs", "xorrisofs"]:
            path = programs.which(exe)
            if path:
                return path
        return None

    def _build_iso(self, files, volume_id, out_path):
        """
        Write a small Joliet + Rock Ridge ISO holding `files` ({name: bytes}).
        Uses genisoimage/mkisofs when installed, otherwise pure-Python pycdlib (Windows).
        """
        if os.path.exists(out_path):
            os.remove(out_path)
        mkisofs = self._find_mkisofs()
        if mkisofs:
            with tempfile.TemporaryDirectory() as tmpdir:
                file_paths = []
                for name, data in files.items():
                    fp = os.path.join(tmpdir, name)
                    with open(fp, "wb") as f:
                        f.write(data)
                    file_paths.append(fp)
                cmd = [mkisofs, "-output", out_path, "-volid", volume_id, "-joliet", "-rock", *file_paths]
                result = subprocess.run(cmd, check=False, capture_output=True, **NO_WINDOW)
                if result.returncode != 0:
                    stderr = result.stderr.decode(errors="replace")
                    raise RuntimeError(f"{os.path.basename(mkisofs)} failed (exit {result.returncode}): {stderr}")
        else:
            try:
                import pycdlib
            except ImportError:
                raise RuntimeError("No ISO tool found: install genisoimage (Linux) or `pip install pycdlib`") from None
            import io

            iso = pycdlib.PyCdlib()
            iso.new(interchange_level=3, joliet=3, rock_ridge="1.09", vol_ident=volume_id)
            for idx, (name, data) in enumerate(files.items()):
                iso9660_name = f"/F{idx}.;1"
                iso.add_fp(io.BytesIO(data), len(data), iso9660_name, rr_name=name, joliet_path=f"/{name}")
            iso.write(out_path)
            iso.close()
        if os.name != "nt":
            os.chmod(out_path, 0o644)
        return out_path

    def create_cloud_init_iso(self, vm_name, user_data_content):
        files = {
            "user-data": ("#cloud-config\n" + user_data_content).encode(),
            "meta-data": f"instance-id: {vm_name}\nlocal-hostname: {vm_name}\n".encode(),
        }
        out_path = os.path.join(str(paths.vm_storage_dir()), f"{vm_name}-cloud-init.iso")
        return self._build_iso(files, "cidata", out_path)

    def create_windows_auto_iso(self, vm_name, virtio_disk=False):
        files = {"Autounattend.xml": self.generate_autounattend_xml(virtio_disk).encode()}
        out_path = os.path.join(str(paths.vm_storage_dir()), f"{vm_name}-windows-auto.iso")
        return self._build_iso(files, "OEMDRIVERS", out_path)

    def get_default_user_data(self, distro="ubuntu", desktop=True):
        # everything is installed now, on the NAT network: the analysis network has no internet access
        config = {
            "users": [
                "default",
                {
                    "name": ANALYST,
                    "gecos": "YEMU analyst",
                    "shell": "/bin/bash",
                    # no sudo: samples run as this account. Its password is set through the guest agent once
                    # the guest is up (provisioning), so the seed ISO, readable by libvirt's qemu, holds none.
                    "lock_passwd": False,
                },
            ],
            "ssh_pwauth": False,
            "write_files": [
                {
                    "path": "/usr/local/sbin/yemu-provision",
                    "permissions": "0755",
                    "content": provision_script(CATALOG[distro], desktop),
                },
            ],
            "runcmd": [["/usr/local/sbin/yemu-provision"]],
        }
        return yaml.dump(config, sort_keys=False)

    def generate_autounattend_xml(self, virtio_disk=False):
        """virtio_disk: the VM's disk is virtio (libvirt), so Setup needs the virtio-win storage driver; it looks
        for it on every CD drive letter, since the order of the drives isn't fixed."""
        drivers = ""
        if virtio_disk:
            paths_xml = "".join(
                f"""
                <PathAndCredentials wcm:action="add">
                    <Path>{letter}:\\amd64\\w11</Path>
                </PathAndCredentials>"""
                for letter in "DEFG"
            )
            drivers = f"""
            <DriverPaths>{paths_xml}
            </DriverPaths>"""
        template = (paths.PACKAGE_DIR / "guest" / "autounattend.xml").read_text(encoding="utf-8")
        return template.replace("{password}", self.guest_password).replace("{driver_paths}", drivers)

    @classmethod
    def render_libvirt_xml(cls, spec):
        return cls.get_libvirt_xml(
            spec.name,
            spec.ram_mb,
            spec.cpus,
            disk_path=spec.disk_path,
            iso_path=spec.iso_path,
            cloud_init_path=spec.cloud_init_path,
            virtio_win_path=spec.virtio_win_path,
            windows_auto_path=spec.windows_auto_path,
            network_name=spec.network,
            os_type=spec.os_type,
        )

    @staticmethod
    def get_libvirt_xml(
        vm_name,
        ram_mb=2048,
        cpu_count=2,
        disk_path=None,
        iso_path=None,
        cloud_init_path=None,
        virtio_win_path=None,
        windows_auto_path=None,
        network_name="malware-analysis",
        os_type="linux",
    ):
        allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")
        if not vm_name or any(c not in allowed for c in vm_name):
            raise ValueError("vm_name contains invalid characters")

        devices_xml = f"""
            <disk type='file' device='disk'>
              <driver name='qemu' type='qcow2'/>
              <source file='{disk_path}'/>
              <target dev='vda' bus='virtio'/>
            </disk>
        """

        cdroms = []
        if iso_path:
            cdroms.append(iso_path)
        if cloud_init_path:
            cdroms.append(cloud_init_path)
        if virtio_win_path:
            cdroms.append(virtio_win_path)
        if windows_auto_path:
            cdroms.append(windows_auto_path)

        for i, path in enumerate(cdroms):
            dev = f"sd{chr(ord('a') + i)}"
            devices_xml += f"""
            <disk type='file' device='cdrom'>
              <driver name='qemu' type='raw'/>
              <source file='{path}'/>
              <target dev='{dev}' bus='sata'/>
              <readonly/>
            </disk>
            """

        return f"""
        <domain type='kvm'>
          <name>{vm_name}</name>
          <description>yemu-os:{os_type}</description>
          <memory unit='MiB'>{ram_mb}</memory>
          <vcpu placement='static'>{cpu_count}</vcpu>
          <os>
            <type arch='x86_64' machine='q35'>hvm</type>
            <boot dev='hd'/>
            <boot dev='cdrom'/>
          </os>
          <features>
            <acpi/><apic/><pae/>
          </features>
          <cpu mode='host-passthrough'/>
          <devices>
            {devices_xml}
            <interface type='network'>
              <source network='{network_name}'/>
              <model type='virtio'/>
            </interface>
            <channel type='unix'>
              <target type='virtio' name='org.qemu.guest_agent.0'/>
            </channel>
            <console type='pty'>
              <target type='serial' port='0'/>
            </console>
            <input type='tablet' bus='usb'/>
            <graphics type='spice' autoport='yes'/>
            <graphics type='vnc'><listen type='none'/></graphics>
            <video>
              <model type='qxl'/>
            </video>
          </devices>
        </domain>
        """
