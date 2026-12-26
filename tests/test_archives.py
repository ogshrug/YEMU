import json
import zipfile

import py7zr
import pytest
import pyzipper

from yemu import cli, paths
from yemu import config as yemu_config
from yemu.core import archives
from yemu.core.report_model import archive_text, static_rows

BODY = b"#!/bin/sh\necho harmless test\n" * 100
INLINE = {"analysis": {"isolate_parsers": False, "archive_passwords": ["infected"]}}
ISOLATED = {"analysis": {"isolate_parsers": True, "archive_passwords": ["infected"]}}


def _aes_zip(path, password=b"infected", files=None):
    with pyzipper.AESZipFile(path, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as z:
        z.setpassword(password)
        for name, data in (files or {"payload/run.sh": BODY, "readme.txt": b"notes"}).items():
            z.writestr(name, data)
    return path


def _7z(path, password="infected"):
    with py7zr.SevenZipFile(path, "w", password=password, header_encryption=bool(password)) as z:
        z.writestr(BODY, "x/sample.sh")
    return path


def test_kind_and_what_gets_unpacked(tmp_path):
    z = _aes_zip(tmp_path / "s.zip")
    seven = _7z(tmp_path / "renamed.bin")
    doc = tmp_path / "letter.docx"
    with zipfile.ZipFile(doc, "w") as d:
        d.writestr("[Content_Types].xml", "<Types/>")
    plain = tmp_path / "x.sh"
    plain.write_bytes(BODY)
    assert (archives.kind(z), archives.kind(seven), archives.kind(doc), archives.kind(plain)) == (
        "zip",
        "7z",
        "zip",
        None,
    )
    # 7z by content, zip only by name: Office documents, JARs and APKs are zips that run as they are
    assert archives.wants_unpack(z) and archives.wants_unpack(seven)
    assert not archives.wants_unpack(doc) and not archives.wants_unpack(plain)


@pytest.mark.parametrize(
    "member, name",
    [
        ("../../etc/passwd", "passwd"),
        ("C:\\Users\\a\\evil.exe", "evil.exe"),
        ("dir/run me (1).sh", "run me (1).sh"),
        ("weird$|name*.ps1", "weird__name_.ps1"),
        ("...", "sample"),
        ("x" * 300 + ".exe", "x" * 96 + ".exe"),  # 100 characters, extension kept
    ],
)
def test_safe_name_keeps_only_a_plain_file_name(member, name):
    assert archives.safe_name(member) == name


@pytest.mark.parametrize("config", [INLINE, ISOLATED], ids=["inline", "isolated"])
def test_list_and_extract_aes_zip_and_7z(tmp_path, config):
    for archive, member, kind in (
        (_aes_zip(tmp_path / "s.zip"), "payload/run.sh", "zip"),
        (_7z(tmp_path / "s.7z"), "x/sample.sh", "7z"),
    ):
        listing = archives.list_members(archive, config)
        assert listing["kind"] == kind and listing["encrypted"] and listing["password"] == "infected"
        assert member in [m["name"] for m in listing["members"]]
        out = archives.extract(archive, member, listing["password"], config)
        try:
            assert out.read_bytes() == BODY and out.name == member.rsplit("/", 1)[-1]
            assert out.parent.parent == paths.data_dir() / "unpacked"
        finally:
            archives.discard(out)
        assert not out.parent.exists()


def test_unknown_password_is_reported_and_a_given_one_is_tried_first(tmp_path):
    archive = _aes_zip(tmp_path / "s.zip", password=b"hunter2")
    assert archives.list_members(archive, INLINE)["password"] is None
    assert archives.list_members(archive, INLINE, password="hunter2")["password"] == "hunter2"
    with pytest.raises(archives.ArchiveError):
        archives.extract(archive, "payload/run.sh", "wrong", INLINE)
    assert not any((paths.data_dir() / "unpacked").iterdir())  # a failed unpack leaves nothing behind


def test_unencrypted_archives_need_no_password(tmp_path):
    plain = tmp_path / "p.zip"
    with zipfile.ZipFile(plain, "w") as z:
        z.writestr("a.sh", BODY)
    listing = archives.list_members(plain, INLINE)
    assert not listing["encrypted"] and listing["password"] is None
    out = archives.extract(plain, "a.sh", None, INLINE)
    assert out.read_bytes() == BODY
    archives.discard(out)
    listing = archives.list_members(_7z(tmp_path / "p.7z", password=None), INLINE)
    assert not listing["encrypted"] and [m["name"] for m in listing["members"]] == ["x/sample.sh"]


def test_extraction_stops_at_the_size_cap(tmp_path):
    bomb = tmp_path / "bomb.zip"
    with zipfile.ZipFile(bomb, "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr("zeros.bin", b"\0" * (3 << 20))
    out = tmp_path / "out"
    out.touch()
    run = archives.prepare_extract(
        {"archive": str(bomb), "kind": "zip", "member": "zeros.bin", "password": None, "output": str(out),
         "max_bytes": 1 << 20}
    )  # fmt: skip
    with pytest.raises(archives.ArchiveError, match="larger than 1 MB"):
        run()
    assert out.stat().st_size <= 1 << 20


def test_missing_member_and_not_an_archive(tmp_path):
    archive = _aes_zip(tmp_path / "s.zip")
    with pytest.raises(archives.ArchiveError, match="isn't in the archive"):
        archives.extract(archive, "nope.exe", "infected", INLINE)
    other = tmp_path / "x.bin"
    other.write_bytes(b"MZ")
    with pytest.raises(archives.ArchiveError):
        archives.list_members(other, INLINE)


def test_discard_only_removes_what_extract_made(tmp_path):
    keep = tmp_path / "sample.exe"
    keep.write_bytes(b"x")
    archives.discard(keep)
    assert keep.exists()


def test_pick():
    one = {"members": [{"name": "a.exe", "size": 1}]}
    two = {"members": [{"name": "a.exe", "size": 1}, {"name": "b.dll", "size": 2}]}
    assert archives.pick(one) == "a.exe"
    assert archives.pick(two, "b.dll") == "b.dll"
    with pytest.raises(archives.ArchiveError, match="more than one"):
        archives.pick(two)
    with pytest.raises(archives.ArchiveError, match="isn't in"):
        archives.pick(two, "c.exe")


def test_report_shows_where_the_sample_came_from():
    origin = {"archive": "s.zip", "sha256": "ab" * 32, "member": "payload/run.sh", "kind": "zip"}
    assert archive_text(origin) == f"payload/run.sh from s.zip (zip, SHA-256 {'ab' * 32})"
    assert static_rows({"type": "ELF"}, origin)[0] == ("Unpacked from", archive_text(origin))
    assert static_rows({"type": "ELF"})[0][0] == "Type"


def test_cli_analyzes_the_chosen_file_and_deletes_it(tmp_path, capsys):
    archive = _aes_zip(tmp_path / "s.zip")
    assert cli.main(["analyze", str(archive), "--backend", "mock"]) == 2
    err = capsys.readouterr().err
    assert "more than one file" in err and "payload/run.sh" in err and "--member" in err

    assert cli.main(["analyze", str(archive), "--backend", "mock", "--member", "payload/run.sh", "--json"]) in (0, 3)
    record = json.loads(capsys.readouterr().out)
    assert record["filename"] == "run.sh"
    origin = json.loads(record["scoring"])["findings"]["archive"]
    assert origin["archive"] == "s.zip" and origin["member"] == "payload/run.sh" and len(origin["sha256"]) == 64
    assert not any((paths.data_dir() / "unpacked").iterdir())

    locked = _aes_zip(tmp_path / "l.zip", password=b"hunter2", files={"a.sh": BODY})
    assert cli.main(["analyze", str(locked), "--backend", "mock"]) == 2
    assert "--password" in capsys.readouterr().err
    assert cli.main(["analyze", str(locked), "--backend", "mock", "--password", "hunter2"]) in (0, 3)


def test_cli_no_unpack_runs_the_archive_itself(tmp_path, capsys):
    archive = _aes_zip(tmp_path / "s.zip")
    assert cli.main(["analyze", str(archive), "--backend", "mock", "--no-unpack", "--json"]) in (0, 3)
    record = json.loads(capsys.readouterr().out)
    assert record["filename"] == "s.zip" and "archive" not in json.loads(record["scoring"])["findings"]


def test_config_rejects_empty_passwords():
    cfg = yemu_config.load()
    cfg["analysis"]["archive_passwords"] = ["infected", ""]
    yemu_config.save(cfg)
    with pytest.raises(yemu_config.ConfigError, match="archive_passwords"):
        yemu_config.load()


def test_a_relative_path_works_although_the_worker_runs_elsewhere(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _aes_zip(tmp_path / "rel.zip")
    listing = archives.list_members("rel.zip", ISOLATED)  # the worker has a working folder of its own
    out = archives.extract("rel.zip", "payload/run.sh", listing["password"], ISOLATED)
    try:
        assert out.read_bytes() == BODY
    finally:
        archives.discard(out)


def test_the_unpacked_size_follows_the_sample_limit(monkeypatch):
    assert archives.max_unpacked({"analysis": {"max_sample_mb": 3}}) == 3 << 20
    # no limit: what the disk has room for, with 2 GB left over
    monkeypatch.setattr(archives.shutil, "disk_usage", lambda _p: type("Usage", (), {"free": 10 << 30})())
    assert archives.max_unpacked({"analysis": {"max_sample_mb": 0}}) == 8 << 30
