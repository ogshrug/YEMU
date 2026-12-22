"""
Analyze a URL: fetch it on the host, follow its redirects and the download its page points to, and hand the file
it delivers to the analysis like any sample (a zip or 7z is unpacked as usual).

Fetching contacts the real site from this computer, so it only happens when the analyst asks for a URL, and
through [url].proxy when one is set. Like the real-internet relay, it never connects to the host's own or private
addresses (a redirect to http://127.0.0.1/ or a name resolving to 10.x is refused), and every hop is checked.
Each request, its address and answer go into the report's redirect chain.
"""

import base64
import hashlib
import http.client
import ipaddress
import os
import re
import secrets
import shutil
import socket
import ssl
import threading
import time
from html.parser import HTMLParser
from urllib.parse import quote, unquote, urljoin, urlsplit, urlunsplit

from yemu import paths
from yemu.core.archives import safe_name
from yemu.core.relay import proxy_problem, redact_proxy, relayable

REDIRECTS = (301, 302, 303, 307, 308)
# a link to one of these on a page is "the download" the page is there to deliver
DOWNLOAD_EXT = (
    ".exe", ".dll", ".scr", ".msi", ".msix", ".appx", ".zip", ".7z", ".rar", ".gz", ".tgz", ".iso", ".img", ".vhd",
    ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta", ".ps1", ".bat", ".cmd", ".lnk", ".jar", ".apk", ".sh", ".py",
    ".elf", ".bin", ".deb", ".rpm", ".appimage", ".doc", ".docm", ".xls", ".xlsm", ".pptm", ".one", ".pdf",
)  # fmt: skip
MAX_FETCH_SECONDS = 900  # for one request, whatever the timeout: a server can send a byte at a time for hours
MAX_PAGE = 4_000_000  # characters of a page read for links
EMBEDDED_IPV4 = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("::/96"))  # NAT64, IPv4-compatible
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
)
JS_LOCATION = re.compile(
    r"""(?:window\.|document\.|top\.|self\.)?location(?:\.href)?\s*=\s*["']([^"'\s]{1,2000})["']"""
    r"""|location\.(?:replace|assign)\(\s*["']([^"'\s]{1,2000})["']\s*\)"""
)
META_REFRESH = re.compile(r"^\s*\d*\s*;?\s*url\s*=\s*['\"]?([^'\"\s]+)", re.I)


class FetchError(Exception):
    pass


def url_problem(url):
    """Why url can't be fetched, or None."""
    try:
        parts = urlsplit(url.strip())
    except ValueError:  # e.g. an unclosed [ in the host
        return "the URL isn't valid"
    if parts.scheme not in ("http", "https"):
        return "only http:// and https:// URLs can be analyzed"
    if not parts.hostname:
        return "the URL has no host name"
    try:
        parts.port  # noqa: B018  (raises on a bad port)
    except ValueError:
        return "the URL's port isn't a number from 0 to 65535"
    return None


def clean_url(url):
    """url as a browser sends it: spaces and non-ASCII escaped, an international host name in its ASCII form.
    Raises FetchError for a URL that can't be read at all."""
    try:
        parts = urlsplit(url.strip())
        user, at, host = parts.netloc.rpartition("@")
        netloc = user + at + host.encode("idna").decode("ascii")
    except (ValueError, UnicodeError):
        raise FetchError(f"{url[:200]} isn't a valid URL") from None
    path = quote(parts.path, safe="/%:@!$&'()*+,;=~")
    query = quote(parts.query, safe="/%:@!$&'()*+,;=~?")
    return urlunsplit((parts.scheme, netloc, path, query, ""))


def _join(base, link):
    """link made absolute against base, or None when it isn't a URL at all."""
    try:
        return urljoin(base, link.strip())
    except ValueError:
        return None


def looks_like_url(text):
    return str(text).lower().startswith(("http://", "https://"))


# --- connections: direct or through the proxy, only to public addresses ------------------------------------------


def _public(ip):
    """A public address: IPv4 as the relay takes them, or global IPv6 that isn't an IPv4 address in disguise."""
    if ip.version == 6:
        inner = ip.ipv4_mapped or ip.sixtofour
        if inner is not None:
            return relayable(str(inner))
        if any(ip in net for net in EMBEDDED_IPV4):
            return relayable(str(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)))
        return ip.is_global and not ip.is_multicast
    return relayable(str(ip))


def _addresses(host, port, allow_private):
    """The addresses host resolves to; refuses a name with any private one (it could switch between them)."""
    try:
        ips = [ipaddress.ip_address(host.strip("[]"))]
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except (socket.gaierror, UnicodeError) as e:
            raise FetchError(f"{host} could not be resolved ({e})") from None
        ips = list(dict.fromkeys(ipaddress.ip_address(info[4][0]) for info in infos))
    if not allow_private and not all(_public(ip) for ip in ips):
        raise FetchError(
            f"{host} resolves to a private or local address ({ips[0]}); YEMU only fetches from the internet"
        )
    if not ips:
        raise FetchError(f"{host} has no address")
    return [str(ip) for ip in sorted(ips, key=lambda ip: ip.version)]  # IPv4 first: not every host has IPv6


def _recv_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise OSError("the proxy closed the connection")
        data += chunk
    return data


def _connect(ip, port, proxy, timeout):
    """A socket to ip:port, through the proxy (socks5://, http:// CONNECT) or directly ("" or "direct")."""
    if not proxy or proxy == "direct":
        return socket.create_connection((ip, port), timeout=timeout)
    parts = urlsplit(proxy)
    user, password = unquote(parts.username or ""), unquote(parts.password or "")
    sock = socket.create_connection((parts.hostname, parts.port), timeout=timeout)
    try:
        if parts.scheme == "http":
            auth = ""
            if user:
                auth = "Proxy-Authorization: Basic " + base64.b64encode(f"{user}:{password}".encode()).decode() + "\r\n"
            target = f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"
            sock.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{auth}\r\n".encode())
            head = b""
            while b"\r\n\r\n" not in head and len(head) < 16384:
                chunk = sock.recv(1)
                if not chunk:
                    break
                head += chunk
            if head.split(b" ", 2)[1:2] != [b"200"]:
                line = head.split(b"\r\n", 1)[0].decode(errors="replace")
                raise OSError(f"the HTTP proxy answered {line or 'nothing'}")
            return sock
        sock.sendall(b"\x05\x02\x00\x02" if user else b"\x05\x01\x00")
        method = _recv_exact(sock, 2)[1]
        if method == 0x02:
            u, p = user.encode(), password.encode()
            sock.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
            if _recv_exact(sock, 2)[1] != 0:
                raise OSError("the SOCKS5 proxy refused the user name or password")
        elif method != 0x00:
            raise OSError("the SOCKS5 proxy wants an authentication method YEMU doesn't support")
        addr = ipaddress.ip_address(ip)
        kind = b"\x01" if addr.version == 4 else b"\x04"
        sock.sendall(b"\x05\x01\x00" + kind + addr.packed + port.to_bytes(2, "big"))
        head = _recv_exact(sock, 4)
        if head[1] != 0:
            raise OSError(f"the SOCKS5 proxy could not connect (reply {head[1]})")
        skip = {1: 4, 4: 16}.get(head[3])
        _recv_exact(sock, (skip if skip else _recv_exact(sock, 1)[0]) + 2)
        return sock
    except BaseException:
        sock.close()
        raise


def _tls_context():
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


class _Response:
    def __init__(self, status, headers, body, ip, tls, truncated):
        self.status, self.headers, self.body, self.ip, self.tls, self.truncated = (
            status, headers, body, ip, tls, truncated,
        )  # fmt: skip


def _get(url, cfg, allow_private):
    parts = urlsplit(url)
    host, https = parts.hostname or "", parts.scheme == "https"
    port = parts.port or (443 if https else 80)
    limit = int(cfg["max_mb"]) << 20
    errors = []
    for ip in _addresses(host, port, allow_private)[:3]:
        tls_note = ""
        try:
            sock = _connect(ip, port, cfg["proxy"], cfg["timeout"])
        except OSError as e:
            errors.append(f"{ip}: {e}")
            continue
        late = threading.Event()

        def stop(late=late):
            late.set()
            try:  # the plain socket's own shutdown: safe while another thread reads through TLS
                socket.socket.shutdown(sock, socket.SHUT_RDWR)  # noqa: B023  (the one in use then)
            except OSError:
                pass

        timer = threading.Timer(MAX_FETCH_SECONDS, stop)
        timer.daemon = True
        timer.start()
        try:
            if https:
                try:
                    sock = _tls_context().wrap_socket(sock, server_hostname=host)
                    tls_note = "valid certificate"
                except ssl.SSLCertVerificationError as e:
                    # malware sites often have a broken certificate: fetch anyway, and say so in the report
                    sock.close()
                    sock = _connect(ip, port, cfg["proxy"], cfg["timeout"])
                    loose = _tls_context()
                    loose.check_hostname, loose.verify_mode = False, ssl.CERT_NONE
                    sock = loose.wrap_socket(sock, server_hostname=host)
                    tls_note = f"invalid certificate: {e.verify_message or e.reason}"
            conn = http.client.HTTPConnection(host, port, timeout=cfg["timeout"])
            conn.sock = sock
            target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
            conn.request(
                "GET",
                target,
                headers={
                    "Host": parts.netloc.rsplit("@", 1)[-1],
                    "User-Agent": cfg["user_agent"] or USER_AGENT,
                    "Accept": "*/*",
                    "Accept-Encoding": "identity",
                    "Connection": "close",
                },
            )
            resp = conn.getresponse()
            body = resp.read(limit + 1)
            if late.is_set():
                raise OSError(f"took longer than {MAX_FETCH_SECONDS} s")
            headers = {k.lower(): v for k, v in resp.getheaders()}
            return _Response(resp.status, headers, body[:limit], ip, tls_note, len(body) > limit)
        except (OSError, http.client.HTTPException, ssl.SSLError) as e:
            errors.append(f"{ip}: " + (f"took longer than {MAX_FETCH_SECONDS} s" if late.is_set() else str(e)))
        finally:
            timer.cancel()
            sock.close()
    raise FetchError(f"could not fetch {url}: {'; '.join(errors) or 'no address answered'}")


# --- pages: the download they lead to ----------------------------------------------------------------------------


class _Links(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.refresh, self.downloads, self.links, self.title, self._in_title = None, [], [], "", False
        self.forms_with_password = 0
        self._form_has_password = False
        self.scripts = []

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if (
            tag == "meta"
            and a.get("http-equiv", "").lower() == "refresh"
            and (m := META_REFRESH.match(a.get("content", "")))
        ):
            self.refresh = self.refresh or m.group(1)
        elif tag == "a" and a.get("href"):
            (self.downloads if "download" in a else self.links).append(a["href"])
        elif tag in ("iframe", "frame", "embed", "object") and (a.get("src") or a.get("data")):
            self.links.append(a.get("src") or a.get("data"))
        elif tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
        elif tag == "title":
            self._in_title = True
        elif tag == "form":
            self._form_has_password = False
        elif tag == "input" and a.get("type", "").lower() == "password" and not self._form_has_password:
            self._form_has_password = True
            self.forms_with_password += 1

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title and len(self.title) < 200:
            self.title += data


def _is_download(link):
    try:
        return urlsplit(link).path.lower().endswith(DOWNLOAD_EXT)
    except ValueError:
        return False


def page_facts(html, base):
    """What a page holds and where it sends the browser: {title, next: (url, why) or None, forms_with_password,
    scripts, downloads}."""
    parser = _Links()
    html = html[:MAX_PAGE]
    try:
        parser.feed(html)
        parser.close()
    except Exception:  # noqa: BLE001  (a malformed page: keep what was read)
        pass

    def absolute(link):
        full = _join(base, link)
        return full if full and not url_problem(full) else None

    candidates = []
    if parser.refresh:
        candidates.append((parser.refresh, "meta refresh"))
    for m in JS_LOCATION.finditer(html[:2_000_000]):
        candidates.append((m.group(1) or m.group(2), "script sets location"))
    candidates += [(link, "download link") for link in parser.downloads]
    candidates += [(link, "link to a file") for link in parser.links if _is_download(link)]
    following = next(((u, why) for link, why in candidates if (u := absolute(link))), None)
    downloads = [u for link in parser.downloads + parser.links if _is_download(link) and (u := absolute(link))]
    return {
        "title": " ".join(parser.title.split())[:200],
        "next": following,
        "forms_with_password": parser.forms_with_password,
        "scripts": [u for s in parser.scripts[:50] if (u := absolute(s))],
        "downloads": list(dict.fromkeys(downloads))[:50],
    }


def _is_html(resp):
    kind = resp.headers.get("content-type", "").split(";")[0].strip().lower()
    head = resp.body[:512].lstrip().lower()
    return kind in ("text/html", "application/xhtml+xml") or head.startswith((b"<!doctype html", b"<html"))


def _filename(url, headers, html):
    disposition = headers.get("content-disposition", "")
    m = re.search(r"""filename\*=(?:UTF-8'')?([^;]+)|filename="?([^";]+)"?""", disposition, re.I)
    name = unquote((m.group(1) or m.group(2)).strip()) if m else ""
    name = name or os.path.basename(unquote(urlsplit(url).path))
    if html and not name.lower().endswith((".html", ".htm")):
        name = (name or "page") + ".html"
    return safe_name(name or "download")


def fetch(url, cfg):
    """Fetch url and what it leads to. cfg: the [url] config. Returns {url, final_url, path, filename, sha256, size,
    content_type, page (or None), chain: [{url, status, ip, tls, via}], proxy}. Raises FetchError. The file is in
    its own folder under the data directory: discard() it when done."""
    cfg = {"proxy": "", "user_agent": "", "max_redirects": 10, "max_mb": 100, "timeout": 30, "follow_downloads": True,
           **cfg}  # fmt: skip
    url = url.strip()
    if problem := url_problem(url):
        raise FetchError(problem)
    url = clean_url(url)
    if problem := proxy_problem(cfg["proxy"]):
        raise FetchError(f"[url].proxy: {problem}")
    allow_private = bool(cfg.get("allow_private"))  # tests only: the local test server
    chain: list[dict] = []
    current, via, page = url, "", None
    fallback = None  # the page a download link was followed from: analyzed itself if the download fails
    seen = set()
    for _ in range(int(cfg["max_redirects"]) + 1):
        try:
            if current is None:
                raise FetchError(f"the {via} doesn't lead to a valid URL")
            if problem := url_problem(current):
                raise FetchError(f"{current}: {problem}")
            current = clean_url(current)
            if current in seen:
                raise FetchError(f"the URL loops back to {current}")
            seen.add(current)
            resp = _get(current, cfg, allow_private)
        except FetchError as e:
            if not fallback:
                raise
            chain.append({"url": current, "status": 0, "ip": "", "via": via, "error": str(e)[:300]})
            resp, current, page = fallback
            break
        hop = {"url": current, "status": resp.status, "ip": resp.ip, "via": via,
               "content_type": resp.headers.get("content-type", "")[:100]}  # fmt: skip
        if resp.tls:
            hop["tls"] = resp.tls
        chain.append(hop)
        location = resp.headers.get("location")
        if resp.status in REDIRECTS and location:
            current, via = _join(current, location), f"HTTP {resp.status}"
            continue
        refresh = META_REFRESH.match(resp.headers.get("refresh", ""))
        if resp.status == 200 and refresh:
            current, via = _join(current, refresh.group(1)), "Refresh header"
            continue
        if resp.status == 200 and _is_html(resp):
            page = page_facts(resp.body.decode("utf-8", "replace"), current)
            hop["title"] = page["title"]
            if cfg["follow_downloads"] and page["next"]:
                fallback = (resp, current, page)
                current, via = page["next"][0], page["next"][1]
                continue
        if resp.status != 200 and fallback:  # the page's download is gone: analyze the page
            resp, current, page = fallback
        break
    else:
        raise FetchError(f"more than {cfg['max_redirects']} redirects; the last was to {current}")
    if resp.status != 200:
        raise FetchError(f"{current} answered HTTP {resp.status}; there is nothing to analyze")
    if resp.truncated:
        raise FetchError(f"{current} is larger than [url].max_mb ({cfg['max_mb']} MB)")
    if not resp.body:
        raise FetchError(f"{current} answered with an empty file")
    html = _is_html(resp)
    folder = paths.data_dir() / "fetched" / secrets.token_hex(8)
    folder.mkdir(parents=True, exist_ok=True)
    name = _filename(current, resp.headers, html)
    path = folder / name
    path.write_bytes(resp.body)
    return {
        "url": url,
        "final_url": current,
        "path": str(path),
        "filename": name,
        "sha256": hashlib.sha256(resp.body).hexdigest(),
        "size": len(resp.body),
        "content_type": resp.headers.get("content-type", "")[:100],
        "page": page if html else None,
        "chain": chain,
        "proxy": redact_proxy(cfg["proxy"]) or "direct",
    }


def summary(fetched):
    """What goes into the report: the fetch without the local path."""
    return {k: v for k, v in fetched.items() if k != "path"}


def sweep(max_age_hours=24):
    """Delete fetched files left behind (a crash, a closed app) once they're old; returns how many."""
    root = paths.data_dir() / "fetched"
    if not root.is_dir():
        return 0
    cutoff, removed = time.time() - max_age_hours * 3600, 0
    for folder in root.iterdir():
        try:
            if folder.is_dir() and folder.stat().st_mtime < cutoff:
                shutil.rmtree(folder, ignore_errors=True)
                removed += 1
        except OSError:
            pass
    return removed


def discard(path):
    """Delete a fetched file's folder (only ever one under the data directory's fetched/)."""
    folder = os.path.dirname(os.path.abspath(path))
    root = os.path.abspath(paths.data_dir() / "fetched")
    if os.path.dirname(folder) == root:
        shutil.rmtree(folder, ignore_errors=True)
