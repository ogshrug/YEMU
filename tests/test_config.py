import logging

import pytest

from yemu import config as yemu_config
from yemu import paths

REPO = {"source": "github-repo", "repo_url": "https://github.com/Yara-Rules/rules", "branch": "main", "ref": ""}


def _write(text):
    path = paths.config_file()
    path.write_text(text, encoding="utf-8")
    return path


def test_legacy_single_rule_source_loads_as_one_entry(caplog):
    _write(
        '[rules]\nsource = "github-repo"\nrepo_url = "https://github.com/Yara-Rules/rules"\nbranch = "master"\n'
        "update_interval_days = 3\n"
    )
    with caplog.at_level(logging.INFO, logger="yemu.config"):
        cfg = yemu_config.load()
    assert cfg["rules"]["sources"] == [
        {"source": "github-repo", "repo_url": "https://github.com/Yara-Rules/rules", "branch": "master", "ref": ""}
    ]
    assert cfg["rules"]["update_interval_days"] == 3
    assert "source" not in cfg["rules"]
    assert not any("Unknown config key" in r.message for r in caplog.records)
    assert any("Converted" in r.message for r in caplog.records)

    # the next save writes the new format
    text = yemu_config.save(cfg).read_text(encoding="utf-8")
    assert "[[rules.sources]]" in text and "\nsource = " in text.split("[[rules.sources]]", 1)[1]
    assert yemu_config.load() == cfg


def test_dumps_and_load_round_trip_two_sources():
    cfg = yemu_config.load()
    cfg["rules"]["sources"].append({**REPO, "ref": "v1.0"})
    cfg["qemu"]["extra_args"] = ["-m", "4096"]
    text = yemu_config.dumps(cfg)
    # arrays of tables must follow the [rules] scalars, or TOML would put them in the wrong table
    rules = text.split("[rules]", 1)[1].split("[updates]", 1)[0]
    assert rules.index("update_interval_days") < rules.index("[[rules.sources]]")
    assert rules.count("[[rules.sources]]") == 2
    yemu_config.save(cfg)
    assert yemu_config.load() == cfg


def test_template_uses_rule_sources():
    path, written = yemu_config.write_template()
    assert written and "[[rules.sources]]" in path.read_text(encoding="utf-8")
    assert yemu_config.load() == yemu_config.DEFAULTS


@pytest.mark.parametrize(
    "text,message",
    [
        ("[analysis\ntimeout = 900\n", "Cannot read"),
        ('[analysis]\ntimeout = "900"\n', "[analysis].timeout must be a whole number, got '900'"),
        ("[analysis]\ntimeout = true\n", "[analysis].timeout must be a whole number, got True"),
        ("[network]\nallow_internet = 1\n", "[network].allow_internet must be true or false, got 1"),
        ('[qemu]\nextra_args = "-m 4096"\n', "[qemu].extra_args must be a list"),
        ('[vm]\nbackend = "qemuu"\n', "[vm].backend = 'qemuu' is not one of auto, libvirt, qemu, mock"),
        ('[qemu]\naccel = "hyperv"\n', "[qemu].accel = 'hyperv' is not one of"),
        ("[ui]\ntheme = 5\n", "[ui].theme must be a string, got 5"),
        ('[ui]\ntheme = "blue"\n', "[ui].theme = 'blue' is not one of system, light, dark"),
        ('[ui]\naccent = "red"\n', "[ui].accent = 'red' is not one of terracotta, deep-teal, violet, cyan"),
        ('ui = "dark"\n', "[ui] must be a table"),
        ('[[rules.sources]]\nsource = "svn"\n', "[[rules.sources]] entry 1 must be a table with source"),
    ],
)
def test_bad_config_raises_config_error(text, message):
    path = _write(text)
    with pytest.raises(yemu_config.ConfigError) as e:
        yemu_config.load()
    assert message in str(e.value) and str(path) in str(e.value)


def test_missing_config_means_defaults():
    assert not paths.config_file().exists()
    assert yemu_config.load() == yemu_config.DEFAULTS


def test_installer_choices_are_defaults_below_the_users_config(tmp_path, monkeypatch):
    installed = tmp_path / "install-defaults.toml"
    monkeypatch.setattr(paths, "install_defaults_file", lambda: installed)
    assert yemu_config.load()["updates"]["check_on_startup"] is True  # no file: the built-in defaults
    installed.write_text(
        "[updates]\ncheck_on_startup = false\n[rules]\nauto_update = false\n[intel]\nauto_update = false\n"
        "[analysis]\ntimeout = 1\n[fakenet]\nrelay_proxy = \"http://x\"\n",  # only the privacy choices are taken
        encoding="utf-8",
    )
    cfg = yemu_config.load()
    assert (cfg["updates"]["check_on_startup"], cfg["rules"]["auto_update"], cfg["intel"]["auto_update"]) == (
        False, False, False,
    )  # fmt: skip
    assert (
        cfg["analysis"]["timeout"] == yemu_config.DEFAULTS["analysis"]["timeout"]
        and cfg["fakenet"]["relay_proxy"] == ""
    )
    assert yemu_config.DEFAULTS["updates"]["check_on_startup"] is True  # DEFAULTS itself is untouched

    paths.config_file().write_text("[updates]\ncheck_on_startup = true\n", encoding="utf-8")
    assert yemu_config.load()["updates"]["check_on_startup"] is True  # the user's own choice wins
    assert yemu_config.load()["rules"]["auto_update"] is False

    installed.write_text("[updates\nnot toml", encoding="utf-8")  # broken: ignored, never fatal
    assert yemu_config.load()["rules"]["auto_update"] is True


def test_install_defaults_only_exist_in_an_installed_bundle(monkeypatch, tmp_path):
    import sys

    monkeypatch.delattr(sys, "frozen", raising=False)
    assert paths.install_defaults_file() is None
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(tmp_path / "yemu-gui.exe"))
    assert paths.install_defaults_file() == tmp_path.resolve() / "install-defaults.toml"


def test_the_config_template_keeps_the_installers_choices(tmp_path, monkeypatch):
    installed = tmp_path / "install-defaults.toml"
    installed.write_text("[rules]\nauto_update = false\n[intel]\nauto_update = false\n", encoding="utf-8")
    monkeypatch.setattr(paths, "install_defaults_file", lambda: installed)
    for line in yemu_config.TEMPLATE_CHOICE_LINES.values():
        assert yemu_config.TEMPLATE.count(line) == 1, line
    path, _ = yemu_config.write_template(tmp_path / "config.toml")
    cfg = yemu_config.load(path)
    assert (cfg["updates"]["check_on_startup"], cfg["rules"]["auto_update"], cfg["intel"]["auto_update"]) == (
        True, False, False,
    )  # fmt: skip
