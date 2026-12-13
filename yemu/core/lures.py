"""
What a user would be lured into opening, found on the host before the run: an email's attachments and the links in
its text, the links in a PDF or an Office document, a QR code in a picture, and the real address behind a rewritten
link (Microsoft Safe Links, Proofpoint URLDefense, Google, Barracuda, Facebook). The guest then opens each stage as
a person would (yemu/core/interactivity.py). The files are the sample's, so this runs in the parser worker.
"""

import base64
import codecs
import email
import email.message
import email.policy
import functools
import hashlib
import io
import re
import zipfile
import zlib
from urllib.parse import parse_qs, unquote, urlsplit

MAX_DEPTH = 3  # an email in an email in an email
MAX_FILES = 20
MAX_LINKS = 20
MAX_TOTAL = 64 << 20  # bytes of attachments written out
MAX_INFLATE = 32 << 20  # bytes of PDF streams inflated, per PDF
MAX_STREAMS = 4000
MAX_MEMBER = 8 << 20  # bytes read from one member of an Office file
MAX_PIXELS = 40_000_000

URL = re.compile(r"""https?://[^\s"'<>()\[\]{}\\^`|]{3,2000}""", re.IGNORECASE)
HREF = re.compile(r"""href\s*=\s*["']?(https?://[^"'\s>]{3,2000})""", re.IGNORECASE)
HEADER = re.compile(
    rb"^(Received|From|To|Subject|Date|Return-Path|Message-ID|MIME-Version|Delivered-To|Reply-To|X-[\w-]+):",
    re.IGNORECASE | re.MULTILINE,
)
PDF_URI = re.compile(rb"/URI\s*(\((?:\\.|[^\\)]){1,4000}\)|<[0-9A-Fa-f\s]{1,8000}>)", re.DOTALL)
STREAM = re.compile(rb"stream\r?\n")
OFFICE_TARGET = re.compile(rb"""<Relationship\b[^>]*>""", re.IGNORECASE)
ATTR = re.compile(rb"""(\w+)\s*=\s*["']([^"']*)["']""")
ODF_HREF = re.compile(rb"""xlink:href\s*=\s*["'](https?://[^"']{3,2000})["']""", re.IGNORECASE)
BAD_NAME = re.compile(r"""[\x00-\x1f<>:"/\\|?*%^&!`';$]""")


class LureError(Exception):
    pass


# ---------------------------------------------------------------- links
def unwrap(url):
    """The address a rewritten link stands for; the link itself when it isn't one YEMU knows."""
    for _ in range(5):
        inner = _unwrap_once(url)
        if not inner or inner == url or not inner.lower().startswith(("http://", "https://")):
            return url
        url = inner
    return url


def _within(host, domain):
    """host is domain or one of its subdomains (not merely a name that ends the same way)."""
    return host == domain or host.endswith("." + domain)


def _unwrap_once(url):
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    host, path = (parts.hostname or "").lower(), parts.path
    qs = parse_qs(parts.query)

    def first(key):
        return (qs.get(key) or [None])[0]

    if _within(host, "safelinks.protection.outlook.com"):
        return first("url")
    if host == "urldefense.proofpoint.com":
        if path.startswith("/v2/"):
            u = first("u")
            return unquote(u.replace("-", "%").replace("_", "/")) if u else None
        return first("u")
    if host == "urldefense.com" and path.startswith("/v3/__"):
        return _urldefense_v3(url)
    if host in ("google.com", "www.google.com") and path == "/url":
        return first("q") or first("url")
    if _within(host, "linkprotect.cudasvc.com"):
        return first("a")
    if host in ("l.facebook.com", "lm.facebook.com") and path == "/l.php":
        return first("u")
    return None


def _urldefense_v3(url):
    """https://urldefense.com/v3/__<url with * for some characters>__;<base64 of them>!!..."""
    m = re.match(r"https?://urldefense\.com/v3/__(.+?)__;([A-Za-z0-9_-]*)!", url)
    if not m:
        return None
    encoded, chars = m.group(1), m.group(2)
    if "**" in encoded:
        return None  # runs of replaced characters: not decoded
    try:
        replacements = base64.urlsafe_b64decode(chars + "=" * (-len(chars) % 4)).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    out, n = [], 0
    for ch in encoded:
        if ch == "*":
            if n >= len(replacements):
                return None
            out.append(replacements[n])
            n += 1
        else:
            out.append(ch)
    return "".join(out)


def clean(url):
    url = url.strip().rstrip(".,;:!?'\"")
    return url if URL.fullmatch(url) else None


def links_in_text(text):
    return [u for u in (clean(m.group(0)) for m in URL.finditer(text)) if u]


# ---------------------------------------------------------------- kinds
def kind(data, name=""):
    lower = name.lower()
    if data[:5] == b"%PDF-" or b"%PDF-" in data[:1024]:
        return "pdf"
    if data[:4] == b"PK\x03\x04":
        head = data[:4096]
        if b"[Content_Types].xml" in data[:65536] or b"mimetype" in head:
            return "office"
        return "zip"
    if data[:8] == b"\x89PNG\r\n\x1a\n" or data[:3] == b"\xff\xd8\xff" or data[:6] in (b"GIF87a", b"GIF89a"):
        return "image"
    if data[:2] == b"BM" and lower.endswith(".bmp"):
        return "image"
    if lower.endswith(".url") or data.lstrip()[:18].lower() == b"[internetshortcut]":
        return "url"
    if lower.endswith((".eml", ".msg.eml")) or len(HEADER.findall(data[:8192])) >= 3:
        return "email"
    return "file"


def safe_name(name, taken):
    """A file name the guest can use as is: no path, no characters a shell or cmd would act on."""
    base = re.split(r"[\\/]", name or "")[-1]
    base = BAD_NAME.sub("_", base).strip(" .") or "attachment"
    stem, dot, ext = base[:100].rpartition(".")
    if not dot:
        stem, ext = base[:100], ""
    ext = ext[:10]
    candidate = f"{stem}.{ext}" if ext else stem
    n = 1
    while candidate.lower() in taken:
        n += 1
        candidate = f"{stem} ({n}).{ext}" if ext else f"{stem} ({n})"
    taken.add(candidate.lower())
    return candidate


# ---------------------------------------------------------------- formats
def email_parts(data):
    """(subject, sender, [(file name, bytes)], [links]) of a MIME message (.eml)."""
    msg = email.message_from_bytes(data, policy=email.policy.default)
    files, links = [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        name = part.get_filename()
        disposition = part.get_content_disposition()
        try:
            payload = part.get_payload(decode=True)
        except (ValueError, LookupError):
            continue
        if not isinstance(payload, bytes):
            payload = b""
        if name or disposition == "attachment":
            files.append((name or "attachment", payload))
            continue
        ctype = part.get_content_type()
        if ctype in ("text/plain", "text/html"):
            text = payload.decode(part.get_content_charset() or "utf-8", "replace")
            if ctype == "text/html":
                links += [u for u in (clean(m.group(1)) for m in HREF.finditer(text)) if u]
            links += links_in_text(text)
    subject, sender = str(msg.get("Subject", "") or ""), str(msg.get("From", "") or "")
    return subject[:300], sender[:300], files, links


def _pdf_string(raw):
    if raw[:1] == b"<":
        digits = re.sub(rb"\s", b"", raw[1:-1])
        try:
            return bytes.fromhex(digits.decode() + ("0" if len(digits) % 2 else "")).decode("latin-1")
        except ValueError:
            return ""
    out, body, i = bytearray(), raw[1:-1], 0
    escapes = {ord("n"): b"\n", ord("r"): b"\r", ord("t"): b"\t", ord("("): b"(", ord(")"): b")", ord("\\"): b"\\"}
    while i < len(body):
        c = body[i]
        if c == 0x5C and i + 1 < len(body):
            nxt = body[i + 1]
            out += escapes.get(nxt, bytes([nxt]))
            i += 2
            continue
        out.append(c)
        i += 1
    return out.decode("latin-1")


def pdf_links(data):
    """The /URI actions of a PDF, in its plain text and its Flate-compressed streams (object streams included)."""
    chunks, budget, view = [data], MAX_INFLATE, memoryview(data)
    for n, m in enumerate(STREAM.finditer(data)):
        if n >= MAX_STREAMS or budget <= 0:
            break
        d = zlib.decompressobj()
        try:
            inflated = d.decompress(view[m.end() : m.end() + (1 << 20)], budget)
            while d.unconsumed_tail and len(inflated) < budget and not d.eof:
                more = d.decompress(d.unconsumed_tail, budget - len(inflated))
                if not more:
                    break
                inflated += more
        except zlib.error:
            continue
        if inflated:
            budget -= len(inflated)
            chunks.append(inflated)
    found = []
    for chunk in chunks:
        for m in PDF_URI.finditer(chunk):
            url = clean(_pdf_string(m.group(1)))
            if url:
                found.append(url)
    return found


def office_links(data):
    """External links of an Office Open XML file (hyperlinks, remote templates) or an OpenDocument one."""
    found: list[str] = []
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        members = zf.infolist()[:2000]
    except (zipfile.BadZipFile, ValueError, OSError):
        return found
    for info in members:
        lower = info.filename.lower()
        if not (lower.endswith(".rels") or lower in ("content.xml", "styles.xml")) or info.file_size > MAX_MEMBER:
            continue
        try:
            with zf.open(info) as f:
                text = f.read(MAX_MEMBER)
        except (zipfile.BadZipFile, NotImplementedError, RuntimeError, ValueError, OSError, EOFError, zlib.error):
            continue
        if lower.endswith(".rels"):
            for tag in OFFICE_TARGET.findall(text):
                attrs = {k.decode().lower(): v.decode("utf-8", "replace") for k, v in ATTR.findall(tag)}
                if attrs.get("targetmode", "").lower() == "external" and (url := clean(attrs.get("target", ""))):
                    found.append(url)
        else:
            found += [u for u in (clean(m.group(1).decode("utf-8", "replace")) for m in ODF_HREF.finditer(text)) if u]
    return found


def url_file_links(data):
    text = data[:65536].decode("utf-8", "replace")
    return [u for u in (clean(m.group(1)) for m in re.finditer(r"(?im)^\s*URL\s*=\s*(\S+)", text)) if u]


def qr_links(data):
    """Links in QR codes in a picture; [] when zxing-cpp isn't installed (it's optional)."""
    try:
        import zxingcpp  # type: ignore[import-not-found,unused-ignore]
        from PIL import Image
    except ImportError:
        return []
    Image.MAX_IMAGE_PIXELS = MAX_PIXELS
    try:
        with Image.open(io.BytesIO(data)) as img:
            if img.width * img.height > MAX_PIXELS:
                return []
            img.load()
            codes = zxingcpp.read_barcodes(img.convert("L"))
    except Exception:  # noqa: BLE001  (a hostile picture: no links from it)
        return []
    found: list[str] = []
    for code in codes:
        found += links_in_text(code.text or "")
    return found


@functools.cache
def qr_available():
    try:
        import zxingcpp  # type: ignore[import-not-found,unused-ignore]  # noqa: F401
    except ImportError:
        return False
    return True


# ---------------------------------------------------------------- the plan
def plan(data, name, out):
    """The stages a user would go through, starting from the sample (data, named name). Attachments are written to
    out one after another; each file entry says where. Returns {"root", "files", "links", "subject", "sender"}."""
    result = {"root": kind(data, name), "files": [], "links": [], "subject": "", "sender": "", "qr": qr_available()}
    seen_links: set[str] = set()
    taken = {name.lower()}
    written = [0]

    def add_links(urls, source):
        for url in urls:
            real = unwrap(url)
            if real.lower() in seen_links or len(result["links"]) >= MAX_LINKS:
                continue
            seen_links.add(real.lower())
            result["links"].append({"url": real, "wrapped": url if real != url else "", "from": source})

    def walk(blob, blob_name, depth, parent):
        k = kind(blob, blob_name)
        if k == "email":
            subject, sender, files, links = email_parts(blob)
            if depth == 0:
                result["subject"], result["sender"] = subject, sender
            add_links(links, blob_name)
            for fname, payload in files:
                if len(result["files"]) >= MAX_FILES or written[0] + len(payload) > MAX_TOTAL:
                    break
                safe = safe_name(fname, taken)
                out.write(payload)
                result["files"].append({
                    "name": safe, "original": fname[:200], "from": blob_name, "offset": written[0],
                    "size": len(payload), "sha256": hashlib.sha256(payload).hexdigest(), "kind": kind(payload, fname),
                })  # fmt: skip
                written[0] += len(payload)
                if depth + 1 < MAX_DEPTH:
                    walk(payload, safe, depth + 1, blob_name)
        elif k == "pdf":
            add_links(pdf_links(blob), blob_name)
        elif k == "office":
            add_links(office_links(blob), blob_name)
        elif k == "image":
            add_links(qr_links(blob), blob_name)
        elif k == "url":
            add_links(url_file_links(blob), blob_name)

    walk(data, name, 0, "")
    return result


def _warm_up():
    """Load, before the lockdown, every module parsing loads lazily: the email package's parser and header
    registry, and Pillow's image plugins and zxing-cpp for QR codes (the worker can't open files afterwards)."""
    import email.feedparser  # noqa: F401
    import email.parser  # noqa: F401

    codecs.lookup("cp437")  # zipfile reads names that aren't marked UTF-8 as cp437

    picture = b""
    if qr_available():
        from PIL import Image

        Image.init()
        buf = io.BytesIO()
        Image.new("L", (8, 8)).save(buf, "PNG")
        picture = buf.getvalue()
    msg = email.message.EmailMessage(policy=email.policy.default)
    msg["From"], msg["To"], msg["Subject"] = "a@example.invalid", "b@example.invalid", "warm-up"
    msg.set_content("http://example.invalid/")
    if picture:
        msg.add_attachment(picture, maintype="image", subtype="png", filename="qr.png")
    plan(msg.as_bytes(), "warm-up.eml", io.BytesIO())


def prepare(args):
    """Parser worker task "lures": the sample and the output file are opened, and parsing's lazy imports loaded,
    before the lockdown."""
    _warm_up()
    with open(args["path"], "rb") as f:
        data = f.read(args.get("max_bytes", 256 << 20))
    out = open(args["output"], "wb")  # noqa: SIM115  (closed by run)

    def run():
        with out:
            return plan(data, args["name"], out)

    return run
