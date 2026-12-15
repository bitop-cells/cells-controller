#!/usr/bin/env python3
"""Create the offline authority and public roster for one new self-hosted fleet.

Keep the output private. Verify the worker's DER public-key fingerprint via a
second channel. This command does not install files or contact any endpoint.
"""
import argparse
import datetime as dt
import os
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

from roster import DAY, fingerprint, issue, load, require, valid


def save_private(path, key):
    with path.open("xb") as file:
        file.write(key.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption()))


def main():
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("out", type=Path, help="new directory on the offline signing machine")
    cli.add_argument("--enroll", required=True, nargs=3,
                     metavar=("HOST", "SPKI_DER", "VERIFIED_SHA256"))
    args = cli.parse_args()
    name, path, expected = args.enroll
    require(valid(name) and not name.startswith("api-"), "invalid worker alias")
    raw = Path(path).read_bytes()
    worker = ser.load_der_public_key(raw)
    require(fingerprint(worker) == expected and
            raw == worker.public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo),
            "unverified or noncanonical public key")

    now = dt.datetime.now(dt.timezone.utc)
    issuer = Ed25519PrivateKey.generate()
    operator = Ed25519PrivateKey.generate()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Cells fleet CA")])
    ca = (x509.CertificateBuilder().issuer_name(subject).subject_name(subject)
          .public_key(issuer.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + 365 * DAY)
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False),
                         critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(issuer.public_key()), critical=False)
          .sign(issuer, None))

    # An interrupted bootstrap leaves an incomplete, owner-only directory.
    # Never resume, merge with, or overwrite an existing authority.
    args.out.mkdir(mode=0o700)
    save_private(args.out / "ca.key", issuer)
    save_private(args.out / "operator.key", operator)
    pins = args.out / "pins"
    pins.mkdir(mode=0o700)
    (pins / "ca.der").write_bytes(ca.public_bytes(ser.Encoding.DER))
    for alias, pub in [("operator", operator.public_key()), (name, worker)]:
        cert = issue(ca, issuer, alias, pub, now)
        (pins / (alias + ".der")).write_bytes(cert.public_bytes(ser.Encoding.DER))
    (pins / "fleet").write_text(name + "\n")
    load(pins, now)
    print("Created offline CA, operator key and public pins. No keys were installed.")


if __name__ == "__main__":
    main()
