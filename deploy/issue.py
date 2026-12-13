"""Pilot enrollment. Sign only independently verified Ed25519 public keys.
Run on a trusted operator computer with Python cryptography. Never distribute
ca.key or the operator's key. Each invocation creates an entirely new trust set.
"""
from pathlib import Path
import datetime as dt
import os
import re
import sys
from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID as Usage

os.umask(0o077)
if len(sys.argv) < 5:
    sys.exit("issue.py NEW-DIR ADDRESS:PORT SERVER.pub HOST.pub ...")
out = Path(sys.argv[1])
endpoint = sys.argv[2]
keys = [Path(name) for name in sys.argv[3:]]
hosts = [f.stem for f in keys[1:]]
if not all(re.fullmatch(r"[a-z][a-z0-9-]{0,31}", name) and name not in
           {"ca", "operator", "server", "cert", "key"} for name in hosts):
    sys.exit("invalid alias")
if len(set(hosts)) != len(hosts) or len(hosts) > 16:
    sys.exit("duplicate or too many aliases")
public = [ser.load_der_public_key(f.read_bytes()) for f in keys]
if not all(isinstance(k, Ed25519PublicKey) for k in public) or len(set(k.public_bytes_raw() for k in public)) != len(keys):
    sys.exit("expected distinct Ed25519 keys")
out.mkdir(mode=0o700)
now = dt.datetime.now(dt.timezone.utc)
ca = Ed25519PrivateKey.generate()
operator = Ed25519PrivateKey.generate()
issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Bitop Cells pilot CA")])


def issue(name, pub, role):
    is_ca = role == "ca"
    cert = (x509.CertificateBuilder().issuer_name(issuer)
            .subject_name(issuer if is_ca else x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
            .public_key(pub).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=365 if is_ca else 90))
            .add_extension(x509.BasicConstraints(ca=is_ca, path_length=0 if is_ca else None), True)
            .add_extension(x509.KeyUsage(not is_ca, False, False, False, False, is_ca, is_ca, False, False), True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()), False))
    if not is_ca:
        cert = cert.add_extension(x509.ExtendedKeyUsage([Usage.SERVER_AUTH if role == "server" else Usage.CLIENT_AUTH]), False)
    if role == "server":
        cert = cert.add_extension(x509.SubjectAlternativeName([x509.DNSName("controller.cells.internal")]), False)
    return cert.sign(ca, None).public_bytes(ser.Encoding.DER)


def save_private(path, key):
    path.write_bytes(key.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption()))


save_private(out / "ca.key", ca)
trust = issue("ca", ca.public_key(), "ca")
server = issue("controller.cells.internal", public[0], "server")
controller = out / "controller"
controller.mkdir()
(controller / "ca.der").write_bytes(trust)
(controller / "cert.der").write_bytes(server)
(controller / "fleet").write_text("".join(alias + "\n" for alias in hosts))
for alias, pub in zip(["operator"] + hosts, [operator.public_key()] + public[1:]):
    peer = out / alias
    peer.mkdir()
    cert = issue(alias, pub, "client")
    (controller / (alias + ".der")).write_bytes(cert)
    (peer / "cert.der").write_bytes(cert)
    (peer / "ca.der").write_bytes(trust)
    (peer / "server.der").write_bytes(server)
    (peer / "endpoint").write_text(endpoint + "\n")
save_private(out / "operator" / "key.der", operator)
print("Leaf certificates expire", (now + dt.timedelta(days=90)).date())
