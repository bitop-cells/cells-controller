"""Create one short-lived scoped client identity in the offline test lab.

Use a fresh disposable issue.py bundle. Only the new directory goes to
the selected launcher. The printed certificate fingerprint is public. The
member must authorize a project revision or a running Cell separately.
"""
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import sys

from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID as Usage, NameOID


def issue(bundle, out, *, handoff=False):
    root = bundle / "controller"
    ca = x509.load_der_x509_certificate((root / "ca.der").read_bytes())
    signer = ser.load_der_private_key((bundle / "ca.key").read_bytes(), None)
    server = x509.load_der_x509_certificate((root / "cert.der").read_bytes())
    now = dt.datetime.now(dt.timezone.utc)
    end = now + dt.timedelta(minutes=30)
    if (not isinstance(signer, Ed25519PrivateKey)
            or signer.public_key().public_bytes_raw() != ca.public_key().public_bytes_raw()
            or not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
            or not ca.not_valid_before_utc <= now < end <= ca.not_valid_after_utc
            or not server.not_valid_before_utc <= now < end <= server.not_valid_after_utc
            or Usage.SERVER_AUTH not in server.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            or "controller.cells.internal" not in server.extensions.get_extension_for_class(
                x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)):
        raise ValueError("invalid disposable issuer or server certificate")
    ca.verify_directly_issued_by(ca)
    server.verify_directly_issued_by(ca)
    key = Ed25519PrivateKey.generate()
    common_name = "Cells handoff agent" if handoff else "Cells project reader"
    leaf = (x509.CertificateBuilder().issuer_name(ca.subject)
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
            .serial_number(x509.random_serial_number()).public_key(key.public_key())
            .not_valid_before(now - dt.timedelta(seconds=5)).not_valid_after(end)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), True)
            .add_extension(x509.ExtendedKeyUsage([Usage.CLIENT_AUTH]), False)
            .sign(signer, None).public_bytes(ser.Encoding.DER))

    out.mkdir(mode=0o700)
    # Remote requires a schedule. Pin just this leaf for its entire life.
    calendar = json.dumps({"cert": [[int(end.timestamp()), list(leaf)]]}).encode()
    for name, data in (
        ("ca.der", ca.public_bytes(ser.Encoding.DER)),
        ("server.der", server.public_bytes(ser.Encoding.DER)),
        ("cert.der", leaf),
        ("rotation.json", calendar),
        ("key.der", key.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption())),
    ):
        with os.fdopen(os.open(out / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as file:
            file.write(data)
    return hashlib.sha256(leaf).hexdigest()


if __name__ == "__main__":
    if len(sys.argv) != 3 and not (len(sys.argv) == 4 and sys.argv[3] == "--handoff"):
        raise SystemExit("project_reader.py DISPOSABLE-BUNDLE NEW-PRIVATE-DIRECTORY [--handoff]")
    os.umask(0o077)
    print(issue(Path(sys.argv[1]), Path(sys.argv[2]), handoff=len(sys.argv) == 4))
