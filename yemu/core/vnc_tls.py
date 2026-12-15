"""
Mutual TLS for a VM's VNC display on 127.0.0.1 (Windows hosts, where it can't be a private unix socket).

Each start of a VM gets its own certificate authority, whose key is thrown away once it has signed two
certificates: QEMU's and the viewer's. QEMU refuses a viewer without the second one, and the viewer refuses a
server without the first, so another account on this computer can neither watch the screen nor stand in for it. The
files live in the VM's folder while it runs. VNC's own password login isn't used: it needs DES.
"""

import datetime
import ipaddress
import os
import shutil
import socket
import ssl
import threading
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

HOST = "127.0.0.1"
VALID = datetime.timedelta(days=30)  # longer than any VM stays up


def _name(text):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])


def _certificate(subject, key, issuer, issuer_key, usage=None):
    now = datetime.datetime.now(datetime.timezone.utc)
    ca = usage is None
    b = (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(_name(issuer))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + VALID)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=0 if ca else None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=not ca, content_commitment=False, key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=ca, crl_sign=ca, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
    )  # fmt: skip
    if usage:
        b = b.add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
    if usage == ExtendedKeyUsageOID.SERVER_AUTH:
        b = b.add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(HOST))]), critical=False)
    return b.sign(issuer_key, hashes.SHA256())


def _write(path, data):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
        f.write(data)


def make(folder):
    """Fresh certificates in folder, named as QEMU's tls-creds-x509 (server) and client_context (client) want them."""
    folder = Path(folder)
    remove(folder)
    folder.mkdir(mode=0o700, parents=True)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = _certificate("YEMU VM screen CA", ca_key, "YEMU VM screen CA", ca_key)
    _write(folder / "ca-cert.pem", ca.public_bytes(serialization.Encoding.PEM))
    for role, usage in (("server", ExtendedKeyUsageOID.SERVER_AUTH), ("client", ExtendedKeyUsageOID.CLIENT_AUTH)):
        key = ec.generate_private_key(ec.SECP256R1())
        cert = _certificate(f"YEMU VM screen {role}", key, "YEMU VM screen CA", ca_key, usage)
        pem = key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        _write(folder / f"{role}-cert.pem", cert.public_bytes(serialization.Encoding.PEM))
        _write(folder / f"{role}-key.pem", pem)
    return folder


def remove(folder):
    shutil.rmtree(folder, ignore_errors=True)


def client_context(folder):
    folder = Path(folder)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # checks the server's certificate and that it's for HOST
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(cafile=str(folder / "ca-cert.pem"))
    ctx.load_cert_chain(str(folder / "client-cert.pem"), str(folder / "client-key.pem"))
    return ctx


class TLSSocket:
    """TLS over a connected socket, read on one thread and written on another at the same time, which ssl.SSLSocket
    doesn't promise to survive. Every use of the TLS state is under _lock, which is never held while waiting for the
    other side: a write that has to wait must not stop the reader, or both sides could wait for each other."""

    def __init__(self, sock, context):
        self.sock = sock
        self._in, self._out = ssl.MemoryBIO(), ssl.MemoryBIO()
        self._tls = context.wrap_bio(self._in, self._out, server_hostname=HOST)
        self._lock = threading.Lock()
        self._writing = threading.Lock()  # keeps the encrypted bytes in order; taken before _lock
        while True:
            try:
                self._tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                self._flush()
                if not self._fill():
                    raise ssl.SSLError("the VM's screen closed the connection during the TLS handshake") from None
        self._flush()

    def _flush(self):
        """Send what TLS has ready. Only for the handshake and under _writing."""
        with self._lock:
            data = self._out.read()
        if data:
            self.sock.sendall(data)

    def _fill(self):
        data = self.sock.recv(1 << 16)
        with self._lock:
            if data:
                self._in.write(data)
            else:
                self._in.write_eof()
        return bool(data)

    def recv(self, n):
        while True:
            with self._lock:
                try:
                    return self._tls.read(n)
                except ssl.SSLWantReadError:
                    pass  # anything TLS itself has to say goes out with the next write
                except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
                    return b""
            self._fill()

    def sendall(self, data):
        with self._writing:
            with self._lock:
                self._tls.write(data)
            self._flush()

    def settimeout(self, seconds):
        self.sock.settimeout(seconds)

    def shutdown(self, how=socket.SHUT_RDWR):
        self.sock.shutdown(how)

    def close(self):
        self.sock.close()
