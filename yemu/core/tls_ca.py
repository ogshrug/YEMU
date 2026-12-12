"""
A certificate authority made for one analysis, so the fake internet can decrypt the sample's HTTPS.

The CA is trusted only inside that run's guest (its system certificate store, which the snapshot revert throws
away), and the guest signs a certificate for each server name the sample asks for with it
(yemu/guest/fakenet.py). Nothing of it is kept on the host, and every run gets a new one, so a sample can't learn
a fixed fingerprint. Its name is a plain enterprise-style one, like the TLS inspection on many company networks.
"""

import base64
import datetime
import secrets

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

CA_NAME = x509.Name(
    [
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Corporate IT"),
        x509.NameAttribute(NameOID.COMMON_NAME, "Corporate Root CA"),
    ]
)


def make():
    """{"ca_pem": the CA certificate to trust in the guest, "settings": the fakenet.py settings that sign with it}."""
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    ski = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
    cert = (
        x509.CertificateBuilder()
        .subject_name(CA_NAME)
        .issuer_name(CA_NAME)
        .public_key(ca_key.public_key())
        .serial_number(int.from_bytes(secrets.token_bytes(16), "big") >> 1 | 1)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=60))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )  # fmt: skip
        .add_extension(ski, critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    numbers = ca_key.private_numbers()
    spki = leaf_key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    leaf_pem = leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return {
        "ca_pem": cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        "ca_der": cert.public_bytes(serialization.Encoding.DER),
        "settings": {
            "tls_ca": {
                "issuer": base64.b64encode(CA_NAME.public_bytes()).decode("ascii"),
                "ski": base64.b64encode(ski.digest).decode("ascii"),
                "n": format(numbers.public_numbers.n, "x"),
                "d": format(numbers.d, "x"),
            },
            "tls_key": leaf_pem.decode("ascii"),
            "tls_spki": base64.b64encode(spki).decode("ascii"),
        },
    }


# Trust the CA in a Linux guest's system store (each family keeps it somewhere else), and in Firefox through its
# enterprise policy. Prints "trusted" when the system store took it. {ca} is the CA's path in the guest.
LINUX_TRUST = r"""
CA={ca}
STORE=/usr/local/share/yemu-run-ca.pem
cp "$CA" "$STORE" && chmod 644 "$STORE"
if command -v update-ca-trust >/dev/null && [ -d /etc/pki/ca-trust/source/anchors ]; then
  cp "$CA" /etc/pki/ca-trust/source/anchors/yemu-run.pem && update-ca-trust extract >/dev/null 2>&1 && echo trusted
elif command -v update-ca-certificates >/dev/null && [ -d /etc/pki/trust/anchors ]; then
  cp "$CA" /etc/pki/trust/anchors/yemu-run.pem && update-ca-certificates >/dev/null 2>&1 && echo trusted
elif command -v update-ca-certificates >/dev/null; then
  mkdir -p /usr/local/share/ca-certificates && cp "$CA" /usr/local/share/ca-certificates/yemu-run.crt \
    && update-ca-certificates >/dev/null 2>&1 && echo trusted
elif command -v trust >/dev/null; then
  trust anchor --store "$CA" >/dev/null 2>&1 && echo trusted
fi
for dir in /etc/firefox/policies /usr/lib/firefox/distribution; do
  if [ ! -e "$dir/policies.json" ]; then
    mkdir -p "$dir" && printf '{"policies": {"Certificates": {"Install": ["%s"]}}}\n' "$STORE" > "$dir/policies.json"
  fi
done
"""

# Windows: the machine's Root store, which Edge, Chrome and every program using Windows' own TLS (SChannel) read.
WINDOWS_TRUST = r"""
$ErrorActionPreference = 'Stop'
Import-Certificate -FilePath {ca} -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
'trusted'
"""
