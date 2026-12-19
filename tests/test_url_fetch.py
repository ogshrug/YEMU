import hashlib
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from yemu import cli, paths
from yemu.core import report_model, url_fetch

PAYLOAD = b"#!/bin/sh\necho fetched payload\n"
PAGES = {
    "/start": (302, {"Location": "/mid"}, b""),
    "/mid": (301, {"Location": "/landing"}, b""),
    "/landing": (
        200,
        {"Content-Type": "text/html; charset=utf-8"},
        b"<html><head><title>Invoice  ready</title></head><body>"
        b'<a href="/about">About</a> <a download href="/files/invoice.sh">Download</a></body></html>',
    ),
    "/files/invoice.sh": (200, {"Content-Type": "application/octet-stream"}, PAYLOAD),
    "/named": (200, {"Content-Disposition": 'attachment; filename="re port.bin"'}, PAYLOAD),
    "/phish": (
        200,
        {"Content-Type": "text/html"},
        b"<title>Sign in</title><form><input name=u><input type=password name=p></form>",
    ),
    "/refresh": (200, {"Content-Type": "text/html"}, b'<meta http-equiv="refresh" content="0; url=/files/invoice.sh">'),
    "/script": (200, {"Content-Type": "text/html"}, b"<script>window.location.href = '/files/invoice.sh';</script>"),
    "/dead-link": (200, {"Content-Type": "text/html"}, b'<title>Gone</title><a href="/missing.exe">get</a>'),
    "/missing.exe": (404, {}, b"not here"),
    "/loop": (302, {"Location": "/loop2"}, b""),
    "/loop2": (302, {"Location": "/loop"}, b""),
    "/big": (200, {}, b"x" * (2 << 20)),
    "/to-local": (302, {"Location": "http://10.0.0.1/secret"}, b""),
    # what browsers cope with: a broken link before the real one, and redirects with a space or non-ASCII
    "/odd-links": (
        200,
        {"Content-Type": "text/html"},
        b'<a download href="http://[x/a.exe">bad</a> <a download href="/files/invoice.sh">ok</a>',
    ),
    "/to-space": (302, {"Location": "/a b.sh"}, b""),
    "/a%20b.sh": (200, {}, PAYLOAD),
    "/to-cafe": (302, {"Location": "/caf\u00e9.sh"}, b""),
    "/caf%C3%A9.sh": (200, {}, PAYLOAD),
    "/to-broken": (302, {"Location": "http://[oops"}, b""),
}


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        status, headers, body = PAGES.get(self.path, (404, {}, b"no"))
        self.server.seen.append((self.path, self.headers.get("User-Agent")))  # type: ignore[attr-defined]
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def site():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.seen = []  # type: ignore[attr-defined]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}", server
    server.shutdown()
    server.server_close()


LOCAL = {"allow_private": True}


def test_redirects_and_the_pages_download_are_followed(site):
    base, server = site
    got = url_fetch.fetch(f"{base}/start", LOCAL)
    try:
        assert [h["url"].removeprefix(base) for h in got["chain"]] == [
            "/start",
            "/mid",
            "/landing",
            "/files/invoice.sh",
        ]
        assert [h["status"] for h in got["chain"]] == [302, 301, 200, 200]
        assert [h["via"] for h in got["chain"]] == ["", "HTTP 302", "HTTP 301", "download link"]
        assert got["chain"][2]["title"] == "Invoice ready" and got["chain"][0]["ip"] == "127.0.0.1"
        assert got["filename"] == "invoice.sh" and got["page"] is None and got["proxy"] == "direct"
        assert got["sha256"] == hashlib.sha256(PAYLOAD).hexdigest() and got["size"] == len(PAYLOAD)
        with open(got["path"], "rb") as f:
            assert f.read() == PAYLOAD
        assert str(paths.data_dir() / "fetched") in got["path"]
        assert all(agent == url_fetch.USER_AGENT for _p, agent in server.seen)  # a browser's, not python's
    finally:
        url_fetch.discard(got["path"])
    assert not (paths.data_dir() / "fetched").exists() or not any((paths.data_dir() / "fetched").iterdir())


@pytest.mark.parametrize(("start", "via"), [("/refresh", "meta refresh"), ("/script", "script sets location")])
def test_pages_that_send_the_browser_on_are_followed(site, start, via):
    base, _ = site
    got = url_fetch.fetch(f"{base}{start}", LOCAL)
    url_fetch.discard(got["path"])
    assert got["chain"][-1]["via"] == via and got["filename"] == "invoice.sh"


def test_a_page_without_a_download_is_analyzed_itself(site):
    base, _ = site
    got = url_fetch.fetch(f"{base}/phish", LOCAL)
    url_fetch.discard(got["path"])
    assert got["filename"] == "phish.html" and got["page"]["forms_with_password"] == 1
    assert got["page"]["title"] == "Sign in"
    rows = dict(report_model.static_rows({"type": "HTML"}, url=url_fetch.summary(got)))
    assert rows["Fetched from"] == f"{base}/phish" and rows["Password form"] == "the page asks for a password"
    assert rows["Step 1"].startswith(f"{base}/phish: HTTP 200, 127.0.0.1")


def test_a_dead_download_link_falls_back_to_the_page(site):
    base, _ = site
    got = url_fetch.fetch(f"{base}/dead-link", LOCAL)
    url_fetch.discard(got["path"])
    assert got["filename"] == "dead-link.html" and got["final_url"] == f"{base}/dead-link"
    assert got["chain"][-1]["status"] == 404


@pytest.mark.parametrize("start", ["/odd-links", "/to-space", "/to-cafe"])
def test_odd_links_and_redirects_are_followed_like_a_browser(site, start):
    base, _ = site
    got = url_fetch.fetch(f"{base}{start}", LOCAL)
    url_fetch.discard(got["path"])
    assert got["sha256"] == hashlib.sha256(PAYLOAD).hexdigest()


def test_urls_that_cant_be_read_are_refused_not_crashed_on():
    assert url_fetch.url_problem("http://[oops/a.exe") == "the URL isn't valid"
    assert url_fetch.clean_url("https://b\u00fccher.example/\u00fc ber?q=a b") == (
        "https://xn--bcher-kva.example/%C3%BC%20ber?q=a%20b"
    )


def test_the_servers_file_name_is_used(site):
    base, _ = site
    got = url_fetch.fetch(f"{base}/named", LOCAL)
    url_fetch.discard(got["path"])
    assert got["filename"] == "re port.bin"


@pytest.mark.parametrize(
    ("path", "cfg", "message"),
    [
        ("/loop", {}, "loops back"),
        ("/big", {"max_mb": 1}, "larger than [url].max_mb"),
        ("/start", {"max_redirects": 1}, "more than 1 redirects"),
        ("/nothing", {}, "HTTP 404"),
        ("/to-broken", {}, "valid URL"),
    ],
)
def test_fetch_failures(site, path, cfg, message):
    base, _ = site
    with pytest.raises(url_fetch.FetchError, match=message.replace("[", r"\[").replace("]", r"\]")):
        url_fetch.fetch(f"{base}{path}", {**LOCAL, **cfg})


def test_private_and_local_addresses_are_refused(site, monkeypatch):
    base, _ = site
    with pytest.raises(url_fetch.FetchError, match="private or local address"):
        url_fetch.fetch(f"{base}/start", {})
    # a public site (the test server counts as one here) that redirects into a private network is refused there
    real = url_fetch.relayable
    monkeypatch.setattr(url_fetch, "relayable", lambda ip: ip == "127.0.0.1" or real(ip))
    with pytest.raises(url_fetch.FetchError, match=r"10\.0\.0\.1 resolves to a private or local address"):
        url_fetch.fetch(f"{base}/to-local", {})
    for bad in ("ftp://example.com/x", "file:///etc/passwd", "http:///nohost", "javascript:alert(1)"):
        assert url_fetch.url_problem(bad)


@pytest.mark.parametrize(
    ("ip", "public"),
    [
        ("93.184.216.34", True),
        ("2606:4700:8ca5:72db:f264:0:ef6b:ff98", True),  # most sites have IPv6 too: it was refused
        ("10.0.0.1", False),
        ("::1", False),
        ("fe80::1", False),
        ("fd00::1", False),
        ("ff02::1", False),
        ("::ffff:10.0.0.1", False),  # IPv4 private addresses dressed as IPv6
        ("2002:0a00:0001::1", False),
    ],
)
def test_public_addresses(ip, public):
    import ipaddress

    assert url_fetch._public(ipaddress.ip_address(ip)) is public


def test_a_socks5_proxy_carries_the_requests(site):
    base, _ = site
    target_port = int(base.rsplit(":", 1)[1])
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(5)
    asked = []

    def serve():
        while True:
            try:
                client, _ = listener.accept()
            except OSError:
                return
            client.recv(3)  # greeting: version, 1 method, no auth
            client.sendall(b"\x05\x00")
            head = client.recv(10)  # connect to an IPv4 address
            ip, port = socket.inet_ntoa(head[4:8]), int.from_bytes(head[8:10], "big")
            asked.append((ip, port))
            upstream = socket.create_connection((ip, port))
            client.sendall(b"\x05\x00\x00\x01" + head[4:10])

            def pipe(a, b):
                try:
                    while data := a.recv(65536):
                        b.sendall(data)
                except OSError:
                    pass
                for s in (a, b):
                    try:
                        s.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass

            threading.Thread(target=pipe, args=(client, upstream), daemon=True).start()
            threading.Thread(target=pipe, args=(upstream, client), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    try:
        proxy = f"socks5://user:pw@127.0.0.1:{listener.getsockname()[1]}"
        cfg = {**LOCAL, "proxy": proxy.replace("user:pw@", "")}
        got = url_fetch.fetch(f"{base}/named", cfg)
        url_fetch.discard(got["path"])
        assert asked == [("127.0.0.1", target_port)] and got["proxy"] == cfg["proxy"]
        # the report never shows the proxy's password
        assert url_fetch.fetch.__doc__ and url_fetch.redact_proxy(proxy).startswith("socks5://***@")
    finally:
        listener.close()


def test_cli_analyzes_a_url(site, monkeypatch, capsys):
    base, _ = site
    monkeypatch.setattr(url_fetch, "relayable", lambda ip: True)
    assert cli.main(["analyze", f"{base}/start", "--backend", "mock", "--json"]) in (0, 3)
    captured = capsys.readouterr()
    record = json.loads(captured.out)
    assert record["filename"] == "invoice.sh" and record["sha256"] == hashlib.sha256(PAYLOAD).hexdigest()
    findings = json.loads(record["scoring"])["findings"]
    assert findings["url"]["url"] == f"{base}/start" and len(findings["url"]["chain"]) == 4
    assert "path" not in findings["url"]  # the local copy is gone after the run
    assert "1. " in captured.err and "invoice.sh" in captured.err
    fetched = paths.data_dir() / "fetched"
    assert not fetched.exists() or not any(fetched.iterdir())
    assert cli.main(["analyze", "ftp://example.com/x", "--backend", "mock"]) == 2
