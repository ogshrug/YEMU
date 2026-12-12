import pytest


@pytest.fixture(autouse=True)
def isolated_yemu_home(tmp_path, monkeypatch):
    """Keep every test's DB, reports, rules and config out of the real user profile."""
    home = tmp_path / "yemu-home"
    monkeypatch.setenv("YEMU_HOME", str(home))
    monkeypatch.delenv("YEMU_VM_DIR", raising=False)
    return home


@pytest.fixture(autouse=True)
def no_capa(request, monkeypatch):
    """capa off unless a test asks for it (marker "capa"): it would download its rules and take seconds per file."""
    if request.node.get_closest_marker("capa") is None:
        from yemu.core import capa_scan

        monkeypatch.setattr(capa_scan, "version", lambda: None)


@pytest.fixture(autouse=True)
def no_volatility(request, monkeypatch):
    """Memory forensics off unless a test asks for it (marker "volatility"): Volatility takes minutes per dump."""
    if request.node.get_closest_marker("volatility") is None:
        from yemu.core import memory_forensics

        monkeypatch.setattr(memory_forensics, "volatility_command", lambda mcfg: None)


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Tests never reach the internet: a real HTTP request fails the test. Mock requests.get where one is meant."""
    try:
        import requests
    except ImportError:
        return

    def refuse(self, method, url, *args, **kwargs):
        raise AssertionError(f"a test tried to reach the network: {method} {url}")

    monkeypatch.setattr(requests.Session, "request", refuse)


def pytest_configure(config):
    config.addinivalue_line("markers", "capa: the test uses capa (rules from the test, never downloaded)")
    config.addinivalue_line("markers", "volatility: the test runs memory forensics (Volatility stubbed or real)")
