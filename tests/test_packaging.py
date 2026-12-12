import re
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib  # type: ignore[no-redef]

ROOT = Path(__file__).resolve().parent.parent


def _name(requirement):
    return re.split(r"[<>=!~;\[ ]", requirement, maxsplit=1)[0].strip().lower().replace("_", "-")


def test_build_lock_pins_every_dependency():
    """The release bundles install only what packaging/build-requirements.txt pins (with hashes)."""
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    wanted = {_name(r) for r in project["dependencies"] + project["optional-dependencies"]["gui"]}
    lock = (ROOT / "packaging" / "build-requirements.txt").read_text(encoding="utf-8")
    pinned = {m.lower().replace("_", "-") for m in re.findall(r"^([A-Za-z0-9_.-]+)==", lock, re.M)}
    assert wanted - pinned == set(), "relock with the uv command in packaging/build-requirements.in"


def test_the_installer_writes_the_choices_yemu_reads():
    from yemu.config import DEFAULTS, INSTALL_CHOICES

    iss = (ROOT / "packaging" / "windows" / "yemu.iss").read_text(encoding="utf-8")
    assert "InfoBeforeFile=privacy.txt" in iss and (ROOT / "packaging" / "windows" / "privacy.txt").is_file()
    # '[section]' + ... + 'key = ' + TomlBool('task') in CurStepChanged
    written = {
        (section, key): task
        for section, key, task in re.findall(r"'\[(\w+)\]' \+ #13#10 \+ '(\w+) = ' \+ TomlBool\('(\w+)'\)", iss)
    }
    assert set(written) == INSTALL_CHOICES
    for (section, key), task in written.items():
        assert f'Name: "{task}";' in iss  # a checkbox on the tasks page, ticked by default
        assert (
            f'Name: "{task}"; Description' in iss and "unchecked" not in iss.split(f'Name: "{task}";')[1].split("\n")[0]
        )
        assert DEFAULTS[section][key] is True
    assert r'Type: files; Name: "{app}\install-defaults.toml"' in iss  # removed on uninstall


def test_the_bundle_and_the_wheel_carry_every_guest_file():
    """0.9.40-0.9.42's installer and zips left out guest/sysmon.xml (the spec lists data files one by one), so
    Windows guests got no Sysmon from them."""
    guest = {p.name for p in (ROOT / "yemu" / "guest").iterdir() if p.is_file() and p.suffix != ".pyc"}
    spec = (ROOT / "packaging" / "yemu.spec").read_text(encoding="utf-8")
    bundled = set(re.findall(r'ROOT / "yemu" / "guest" / "([^"]+)"', spec))
    assert guest - {"__init__.py"} <= bundled
    patterns = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["setuptools"]
    globs = [g.removeprefix("guest/") for g in patterns["package-data"]["yemu"] if g.startswith("guest/")]
    assert all(any(Path(name).match(g) for g in globs) for name in guest)
