#!/usr/bin/env python3
"""Prepare an immutable *public* pin set for the next deployment.
Approval is out of band. This tool never connects to an endpoint or installs keys.
"""
import argparse
import datetime as dt
import hashlib
import os
from pathlib import Path
import re

from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey, Ed25519PrivateKey
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID as Usage

os.umask(0o077)
DAY = dt.timedelta(days=1)


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def valid(alias):
    return (re.fullmatch("[a-z][a-z0-9-]{0,31}", alias) and not alias.endswith("-")
            and alias not in {"operator", "key", "cert", "ca", "server", "fleet"})


def fingerprint(pub):
    require(isinstance(pub, Ed25519PublicKey), "expected Ed25519")
    return hashlib.sha256(pub.public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)).hexdigest()


def issue(ca, signer, name, pub, now):
    return (x509.CertificateBuilder().issuer_name(ca.subject)
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
            .public_key(pub).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + 90 * DAY)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), True)
            .add_extension(x509.ExtendedKeyUsage([Usage.CLIENT_AUTH]), False)
            .sign(signer, None))


def load(folder, now):
    hosts = (folder / "fleet").read_text().splitlines()
    require(1 <= len(hosts) <= 16 and len(set(hosts)) == len(hosts) and all(map(valid, hosts)),
            "invalid roster")
    ca = x509.load_der_x509_certificate((folder / "ca.der").read_bytes())
    require(ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
            and ca.not_valid_before_utc <= now < ca.not_valid_after_utc, "invalid CA")
    peers = {}
    keys = {fingerprint(ca.public_key())}
    for name in ["operator", *hosts]:
        cert = x509.load_der_x509_certificate((folder / (name + ".der")).read_bytes())
        cert.verify_directly_issued_by(ca)
        fp = fingerprint(cert.public_key())
        require(fp not in keys and cert.subject == x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
                and not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
                and list(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value) == [Usage.CLIENT_AUTH]
                and cert.not_valid_before_utc <= now < cert.not_valid_after_utc <= ca.not_valid_after_utc,
                "invalid, expired or reused identity: " + name)
        keys.add(fp)
        peers[name] = cert
    return ca, peers, keys


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument("current", type=Path)
    cli.add_argument("--out", type=Path)
    cli.add_argument("--issuer", type=Path)
    change = cli.add_mutually_exclusive_group()
    change.add_argument("--renew", action="store_true")
    change.add_argument("--enroll", nargs=3, metavar=("HOST", "SPKI_DER", "VERIFIED_SHA256"))
    change.add_argument("--revoke", metavar="HOST")
    a = cli.parse_args()
    now = dt.datetime.now(dt.timezone.utc)
    ca, peers, keys = load(a.current, now)
    if not (a.renew or a.enroll or a.revoke):
        for name, cert in [("CA", ca), *peers.items()]:
            print(name, cert.not_valid_after_utc.isoformat(), fingerprint(cert.public_key()))
        return
    require(a.out and not a.out.exists(), "provide an unused --out directory")
    if a.revoke:
        require(valid(a.revoke) and a.revoke in peers and len(peers) > 2,
                "expected an enrolled host; keep at least one")
        del peers[a.revoke]
    else:
        require(a.issuer and not a.issuer.is_symlink() and a.issuer.is_file()
                and a.issuer.stat().st_uid == os.getuid() and not a.issuer.stat().st_mode & 0o077,
                "owner-only --issuer required")
        signer = ser.load_der_private_key(a.issuer.read_bytes(), password=None)
        require(isinstance(signer, Ed25519PrivateKey) and signer.public_key() == ca.public_key()
                and ca.not_valid_after_utc > now + 90 * DAY, "issuer mismatch or CA rollover due")
        if a.enroll:
            name, file, expected = a.enroll
            require(valid(name) and name not in peers and len(peers) < 17, "invalid or enrolled host")
            pub = ser.load_der_public_key(Path(file).read_bytes())
            require(fingerprint(pub) == expected and expected not in keys, "unverified or reused host key")
            peers[name] = issue(ca, signer, name, pub, now)
        else:
            peers = {n: issue(ca, signer, n, c.public_key(), now) for n, c in peers.items()}
    a.out.mkdir(mode=0o700)
    for name, cert in [("ca", ca), *peers.items()]:
        (a.out / (name + ".der")).write_bytes(cert.public_bytes(ser.Encoding.DER))
    (a.out / "fleet").write_text("".join(n + "\n" for n in peers if n != "operator"))
    load(a.out, now)
    print("Prepared public pins only. Activation requires a coordinated controller and peer update.")


if __name__ == "__main__":
    main()
