import hashlib

import pytest

from yemu.core import vm_provisioner
from yemu.core.vm_provisioner import DownloadError, VMProvisioner

URL = "https://example.invalid/tool.zip"
GOOD = b"the real tool" * 1000


class Response:
    def __init__(self, body):
        self.body = body
        self.headers = {"content-length": str(len(body))}

    def raise_for_status(self):
        pass

    def iter_content(self, chunk_size):
        for i in range(0, len(self.body), chunk_size):
            yield self.body[i : i + chunk_size]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


@pytest.fixture
def served(monkeypatch, tmp_path):
    """requests.get serves body[0]; the provisioner pins URL to GOOD's hash."""
    body = [GOOD]
    gets = []

    def get(url, stream, timeout):
        gets.append(url)
        return Response(body[0])

    monkeypatch.setattr(vm_provisioner.requests, "get", get)
    monkeypatch.setitem(VMProvisioner.PINNED, URL, hashlib.sha256(GOOD).hexdigest())
    return VMProvisioner(tmp_path), body, gets


def test_a_pinned_download_is_checked(served, tmp_path):
    prov, body, gets = served
    path = prov.download_file(URL, "tool.zip")
    assert open(path, "rb").read() == GOOD
    body[0] = b"something else"
    (tmp_path / "tool.zip").unlink()
    with pytest.raises(DownloadError, match="is not the file YEMU expects"):
        prov.download_file(URL, "tool.zip")
    assert sorted(p.name for p in tmp_path.iterdir()) == []  # neither the file nor its .part is left


def test_a_cached_file_that_changed_is_downloaded_again(served, tmp_path):
    prov, body, gets = served
    (tmp_path / "tool.zip").write_bytes(b"an older version")
    assert open(prov.download_file(URL, "tool.zip"), "rb").read() == GOOD and len(gets) == 1
    prov.download_file(URL, "tool.zip")  # now it matches: no second download
    assert len(gets) == 1


def test_unpinned_downloads_are_unchanged(served, tmp_path):
    prov, body, gets = served
    body[0] = b"a cloud image"
    path = prov.download_file("https://example.invalid/other.img")
    assert open(path, "rb").read() == b"a cloud image"


def test_every_windows_guest_tool_is_pinned_to_one_version():
    tools = [
        VMProvisioner.VIRTIO_WIN_URL,
        VMProvisioner.PROCMON_URL,
        VMProvisioner.SYSMON_URL,
        VMProvisioner.PYTHON_EMBED_URL,
        VMProvisioner.VC_REDIST_URL,
        VMProvisioner.YARA_WIN_URL,
    ]
    assert set(tools) == set(VMProvisioner.PINNED)
    assert all(len(h) == 64 and int(h, 16) >= 0 for h in VMProvisioner.PINNED.values())
    assert all(u.startswith("https://") and "aka.ms" not in u and "stable-virtio" not in u for u in tools)
    # Microsoft's permanent link names the file's own hash
    assert VMProvisioner.PINNED[VMProvisioner.VC_REDIST_URL].upper() in VMProvisioner.VC_REDIST_URL
