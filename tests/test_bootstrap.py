"""Check a first installation and later roster changes with disposable identities."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

DEPLOY = Path(__file__).resolve().parents[1] / "deploy"
PUBLIC = ("ca.der", "cert.der", "server.der", "rotation.json")


class Bootstrap(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.public = {}
        self.enroll = {}
        for host in ("east", "west"):
            key = Ed25519PrivateKey.generate().public_key()
            self.public[host] = key
            data = key.public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)
            (self.base / (host + ".pub")).write_bytes(data)
            self.enroll[host] = ("--enroll", host, host + ".pub", hashlib.sha256(data).hexdigest())
        (self.base / "accounts.json").write_text(json.dumps({
            "dev-agent": {"kind": "service", "role": "runner", "quota": 1}}))

    def tool(self, name, *args, reject=False):
        # No cluster helper or ambient deployment environment, even on failure.
        result = subprocess.run([sys.executable, "-B", DEPLOY / (name + ".py"), *args],
                                cwd=self.base, capture_output=True, text=True,
                                env={"HOME": str(self.base), "PATH": str(self.base),
                                     "PYTHONPATH": os.pathsep.join(sys.path)},
                                timeout=10)
        self.assertEqual(result.returncode != 0, reject, result.stderr)
        return result.stdout

    def export(self, source, target, *flags, reject=False):
        return self.tool("schedule", source, "trust/ca.key", target, "--accounts",
                         "accounts.json", *flags, reject=reject)

    def test_project_reader_uses_its_own_key_and_one_disposable_issuer(self):
        for bundle in ("bundle", "other"):
            self.tool("issue", bundle, "127.0.0.1:1", "east.pub", "west.pub")
        source = self.base / "bundle"
        pins = source / "controller"
        before = {f.name: f.read_bytes() for f in pins.iterdir()}
        leaf_id = self.tool("project_reader", "bundle", "reader").strip()
        directory = self.base / "reader"
        self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
        self.assertEqual({f.name for f in directory.iterdir()}, {*PUBLIC, "key.der"})
        self.assertTrue(all((f.stat().st_mode & 0o777) == 0o600 for f in directory.iterdir()))
        cert = (directory / "cert.der").read_bytes()
        self.assertEqual(leaf_id, hashlib.sha256(cert).hexdigest())
        leaf = x509.load_der_x509_certificate(cert)
        leaf.verify_directly_issued_by(x509.load_der_x509_certificate(before["ca.der"]))
        self.assertLessEqual((leaf.not_valid_after_utc - leaf.not_valid_before_utc).total_seconds(), 1805)
        private = ser.load_der_private_key((directory / "key.der").read_bytes(), None)
        self.assertEqual(leaf.public_key().public_bytes_raw(), private.public_key().public_bytes_raw())
        self.assertNotEqual(leaf_id, self.tool("project_reader", "bundle", "second").strip())
        self.tool("project_reader", "bundle", "reader", reject=True)
        self.assertEqual(cert, (directory / "cert.der").read_bytes())
        self.assertEqual(before, {f.name: f.read_bytes() for f in pins.iterdir()})
        (source / "ca.key").write_bytes((self.base / "other/ca.key").read_bytes())
        self.tool("project_reader", "bundle", "invalid", reject=True)
        self.assertFalse((self.base / "invalid").exists())

    def test_initial_enrollment_and_rollover(self):
        self.tool("bootstrap", "trust", *self.enroll["east"])
        authority = self.base / "trust"
        self.assertEqual(set(p.name for p in authority.iterdir()), {"ca.key", "operator.key", "pins"})
        self.tool("roster", "trust/pins", "--issuer", "trust/ca.key", "--out", "pair",
                  *self.enroll["west"])
        self.tool("roster", "pair", "--revoke", "east", "--out", "retained")
        ca = x509.load_der_x509_certificate((authority / "pins/ca.der").read_bytes())
        server_keys = set()
        for current, out, hosts in (("trust/pins", "one", ["east"]),
                                    ("pair", "two", ["east", "west"]),
                                    ("retained", "three", ["west"])):
            log = self.export(current, out, "--local")
            root = self.base / out
            controller = root / "_controller"
            self.assertEqual(set(p.name for p in root.iterdir()),
                             {"operator", "api-dev-agent", "_controller", *hosts})
            self.assertEqual(set(p.name for p in controller.iterdir()),
                             {"key.der", "ca.der", "cert.der", "rotation.json", "fleet",
                              "accounts.json", "operator.der", "api-dev-agent.der",
                              *(name+".der" for name in hosts)})
            self.assertEqual((controller/"fleet").read_text().splitlines(), hosts)
            calendar = json.loads((controller/"rotation.json").read_text())
            self.assertEqual(set(calendar), {"cert", "operator", "api-dev-agent", *hosts})
            for name in ["operator", "api-dev-agent", "_controller", *hosts]:
                folder = root / name
                cert = x509.load_der_x509_certificate((folder/"cert.der").read_bytes())
                cert.verify_directly_issued_by(ca)
                self.assertEqual((folder/"ca.der").read_bytes(), (authority/"pins/ca.der").read_bytes())
                if name in hosts:
                    self.assertEqual(self.public[name], cert.public_key())
                    self.assertEqual(set(p.name for p in folder.iterdir()), set(PUBLIC))
                    raw = b"".join((folder/f).read_bytes() for f in PUBLIC)
                    self.assertIn("worker bundle " + name + " " + hashlib.sha256(raw).hexdigest(), log)
                else:
                    key = authority/"operator.key" if name == "operator" else folder/"key.der"
                    self.assertEqual(ser.load_der_private_key(key.read_bytes(), None).public_key(),
                                     cert.public_key())
                if folder == controller:
                    server_keys.add((folder / "key.der").read_bytes())
                else:
                    self.assertEqual((folder/"server.der").read_bytes(), (controller/"cert.der").read_bytes())
                    self.assertEqual((folder/"cert.der").read_bytes(), (controller/(name+".der")).read_bytes())
                    self.assertEqual(json.loads((folder/"rotation.json").read_text())["cert"], calendar[name])
            self.assertEqual({str(p.relative_to(root)) for p in root.rglob("key.der")},
                             {"_controller/key.der", "api-dev-agent/key.der"})
        self.assertEqual(len(server_keys), 3)
        for path in self.base.rglob("*"):
            if path.name not in ("east.pub", "west.pub", "accounts.json") or path.parent != self.base:
                self.assertEqual(path.stat().st_mode & 0o077, 0)

    def test_rehearsal_no_controller_key_and_exclusive_modes(self):
        self.tool("bootstrap", "trust", *self.enroll["east"])
        self.export("trust/pins", "rehearsal")
        self.assertFalse((self.base / "rehearsal/_controller").exists())
        self.export("trust/pins", "never", "--local", "--publish-secret", "cells-control-identity-v1",
                    reject=True)
        self.assertFalse((self.base/"never").exists())
        self.export("trust/pins", "out", "--local")
        before = (self.base/"out/_controller/key.der").read_bytes()
        self.export("trust/pins", "out", "--local", reject=True)
        self.assertEqual(before, (self.base/"out/_controller/key.der").read_bytes())

    def test_wrong_pin_reserved_alias_and_overwrite(self):
        _, _, file, fp = self.enroll["east"]
        for alias in ("api-one", "operator", "key", "../bad", "bad-", "_controller", "A"):
            self.tool("bootstrap", "trust", "--enroll", alias, file, fp, reject=True)
        self.tool("bootstrap", "trust", "--enroll", "east", file, self.enroll["west"][-1], reject=True)
        self.assertFalse((self.base/"trust").exists())
        self.tool("bootstrap", "trust", *self.enroll["east"])
        before = (self.base/"trust/ca.key").read_bytes()
        self.tool("bootstrap", "trust", *self.enroll["west"], reject=True)
        self.assertEqual(before, (self.base/"trust/ca.key").read_bytes())
        os.chmod(self.base/"trust/ca.key", 0o640)
        self.export("trust/pins", "bad", "--local", reject=True)
        self.assertFalse((self.base/"bad").exists())


if __name__ == "__main__":
    unittest.main()
