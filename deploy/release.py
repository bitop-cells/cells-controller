#!/usr/bin/env python3
"""Detached release manifest. Pin both public keys independently of the artifact."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

os.umask(0o077)
algorithms = {"ed25519": ed25519.Ed25519PrivateKey, "ml-dsa-65": mldsa.MLDSA65PrivateKey}
prefix = b"bitop-cells/release/v1\x00"


def generate(path):
    path.mkdir(mode=0o700)
    (path / "public").mkdir()
    for label, cls in algorithms.items():
        key = cls.generate()
        (path / (label + ".key")).write_bytes(key.private_bytes(
            ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
        (path / "public" / (label + ".pub")).write_bytes(key.public_key().public_bytes(
            ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo))


def payload(manifest):
    return prefix + json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("ascii")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify(public, release, binaries):
    if set(release) != {"manifest", "signatures"} or set(release["signatures"]) != set(algorithms):
        raise ValueError("both signatures required")
    manifest = release["manifest"]
    signed = payload(manifest)
    for label in algorithms:
        key = ser.load_der_public_key((public / (label + ".pub")).read_bytes())
        cls = ed25519.Ed25519PublicKey if label == "ed25519" else mldsa.MLDSA65PublicKey
        if not isinstance(key, cls):
            raise ValueError("wrong signing algorithm")
        key.verify(base64.b64decode(release["signatures"][label], validate=True), signed)
    if manifest["platform"] != "linux/amd64" or not re.fullmatch(
            r"ghcr.io/ncecere/bitop-cells-controller@sha256:[0-9a-f]{64}", manifest["image"]):
        raise ValueError("unexpected deployment target")
    if binaries:
        for name, expected in manifest["sha256"].items():
            if name not in ("cells-agent", "cells-link", "cells-controller", "initrd.gz") or digest(binaries / name) != expected:
                raise ValueError("binary checksum mismatch")
    return manifest["image"]


def sign(args):
    components = {}
    for name in ["core", "controller", "agent", "runtime"]:
        rev = getattr(args, name)
        if not re.fullmatch(r"[0-9a-f]{40}", rev):
            raise ValueError("full git revisions required")
        components[name] = rev
    manifest = {"image": args.image, "platform": "linux/amd64", "commits": components,
                "sha256": {n: digest(args.bin / n) for n in ("cells-controller", "cells-link", "cells-agent")}}
    if (args.bin / "initrd.gz").is_file():
        manifest["sha256"]["initrd.gz"] = digest(args.bin / "initrd.gz")
        if getattr(args, "guest", None):
            if not re.fullmatch(r"[0-9a-f]{40}", args.guest):
                raise ValueError("full guest revision required")
            manifest["commits"]["guest"] = args.guest
    signatures = {}
    for label, cls in algorithms.items():
        filename = args.keys / (label + ".key")
        if filename.stat().st_mode & 0o077:
            raise ValueError("private key permissions")
        key = ser.load_der_private_key(filename.read_bytes(), password=None)
        if not isinstance(key, cls):
            raise ValueError("incorrect key type")
        signatures[label] = base64.b64encode(key.sign(payload(manifest))).decode("ascii")
    release = {"manifest": manifest, "signatures": signatures}
    print(verify(args.keys / "public", release, args.bin))
    with args.output.open("x") as out:
        json.dump(release, out, indent=2, sort_keys=True)
        out.write("\n")


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    commands = cli.add_subparsers(dest="command", required=True)
    commands.add_parser("generate").add_argument("keys", type=Path)
    s = commands.add_parser("sign")
    for f in ["keys", "bin", "output"]:
        s.add_argument(f, type=Path)
    for f in ["image", "core", "controller", "agent", "runtime"]:
        s.add_argument("--" + f, required=True)
    s.add_argument("--guest", help="separate guest-only update to the signed initrd")
    v = commands.add_parser("verify")
    v.add_argument("public", type=Path)
    v.add_argument("release", type=Path)
    v.add_argument("--bin", type=Path)
    args = cli.parse_args()
    if args.command == "generate":
        generate(args.keys)
    elif args.command == "sign":
        sign(args)
    else:
        print(verify(args.public, json.loads(args.release.read_bytes()), args.bin))
