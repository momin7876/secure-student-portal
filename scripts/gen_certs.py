"""Creates a private CA and one certificate per service.
Usage: python gen_certs.py <output folder>     (Docker Compose runs this for you)"""
import datetime
import ipaddress
import os
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

# service name -> user id inside its container (the private key is readable by it only)
SERVICES = {"portal": 10001, "audit": 10001, "postgres": 70, "redis": 999, "kafka": 1000, "keycloak": 1000}
NOW = datetime.datetime.now(datetime.timezone.utc)


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def builder(subject, issuer, key, days):
    return (x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name(issuer))
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(NOW - datetime.timedelta(minutes=5))
            .not_valid_after(NOW + datetime.timedelta(days=days)))


def key_bytes(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def main(out):
    if (out / "ca.crt").exists():
        print("Certificates already exist, nothing to do")
        return
    out.mkdir(parents=True, exist_ok=True)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_id = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
    ca = (builder("Portal Lab CA", "Portal Lab CA", ca_key, 365)
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
          .add_extension(ca_id, critical=False).sign(ca_key, hashes.SHA256()))
    ca_pem = ca.public_bytes(serialization.Encoding.PEM)
    for service, uid in SERVICES.items():
        key = ec.generate_private_key(ec.SECP256R1())
        names = [x509.DNSName(service), x509.DNSName("localhost"),
                 x509.DNSName(f"{service}.portal.svc"), x509.DNSName(f"{service}.portal.svc.cluster.local"),
                 x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
        cert = (builder(service, "Portal Lab CA", key, 90)
                .add_extension(x509.SubjectAlternativeName(names), critical=False)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH,
                                                      ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_id), critical=False)
                .sign(ca_key, hashes.SHA256()))
        folder = out / service
        folder.mkdir(exist_ok=True)
        cert_pem = cert.public_bytes(serialization.Encoding.PEM)
        files = {"tls.key": key_bytes(key), "tls.crt": cert_pem, "keystore.pem": key_bytes(key) + cert_pem + ca_pem}
        for filename, data in files.items():
            path = folder / filename
            path.write_bytes(data)
            path.chmod(0o600)
            if hasattr(os, "geteuid") and os.geteuid() == 0:
                os.chown(path, uid, 0)
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            os.chown(folder, uid, 0)
        folder.chmod(0o500)
    # Written last: its presence means everything above succeeded. The CA key is not saved.
    (out / "ca.crt").write_bytes(ca_pem)
    (out / "ca.crt").chmod(0o444)
    print(f"Created a CA and {len(SERVICES)} service certificates in {out}")


main(Path(sys.argv[1]))
