"""Exercise offline pin changes on a disposable CA; never touch deployed keys."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

DEPLOY = Path(__file__).resolve().parents[1] / "deploy"


class RosterTest(unittest.TestCase):
    def test_lifecycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            for alias in ["server", "one", "two"]:
                pub = Ed25519PrivateKey.generate().public_key()
                (base / (alias + ".pub")).write_bytes(
                    pub.public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo))
            subprocess.run([sys.executable, DEPLOY / "issue.py", "first", "127.0.0.1:7443",
                            "server.pub", "one.pub"], cwd=base, check=True)

            def change(current, dest, *args, reject=False):
                result = subprocess.run([sys.executable, DEPLOY / "roster.py", current, "--out", dest,
                                         "--issuer", "first/ca.key", *args], cwd=base, capture_output=True)
                self.assertEqual(result.returncode, 1 if reject else 0, result.stderr)
                self.assertEqual((base / dest).exists(), not reject)

            start = "first/controller"
            for index, (role, kind, quota, valid) in enumerate([
                ("manager", "service", 2, False), ("manager", "user", 0, False),
                ("manager", "user", 9, False), ("operator", "user", 1, False),
                ("member", "service", 0, False), ("member", "user", 1, False),
                ("submitter", "user", 0, False), ("submitter", "service", 1, False),
                ("member", "user", 0, True), ("submitter", "service", 0, True),
                ("manager", "user", 2, True),
            ]):
                folder = f"calendar-{index}"
                (base/"accounts.json").write_text(json.dumps({
                    "alice": {"role":role, "kind":kind, "quota":quota}}))
                result = subprocess.run([sys.executable, "-B", DEPLOY/"schedule.py",
                                         start, "first/ca.key", folder, "--accounts",
                                         "accounts.json"], cwd=base, capture_output=True)
                self.assertEqual(result.returncode, 0 if valid else 1, result.stderr)
                self.assertEqual((base/folder/"api-alice/cert.der").exists(), valid)
                self.assertEqual((base/folder).exists(), valid)
            for index, (accounts, valid) in enumerate([
                ({"alice": {"role": "member", "kind": "user", "quota": 0},
                  "agent": {"role": "runner", "kind": "service", "quota": 2, "compute_owner": "alice"},
                  "free": {"role": "runner", "kind": "service", "quota": 1}}, True),
                ({"agent": {"role": "runner", "kind": "service", "quota": 1, "compute_owner": "missing"}}, False),
                ({"mgr": {"role": "manager", "kind": "user", "quota": 2},
                  "agent": {"role": "runner", "kind": "service", "quota": 1, "compute_owner": "mgr"}}, False),
                ({"alice": {"role": "member", "kind": "user", "quota": 0},
                  "agent": {"role": "runner", "kind": "user", "quota": 1, "compute_owner": "alice"}}, False),
                ({"alice": {"role": "member", "kind": "user", "quota": 0},
                  "other": {"role": "member", "kind": "user", "quota": 0, "compute_owner": "alice"}}, False),
                ({"alice": {"role": "member", "kind": "user", "quota": 0},
                  "agent": {"role": "runner", "kind": "service", "quota": 1, "compute_owner": None}}, False),
                ({"alice": {"role": "member", "kind": "user", "quota": 0},
                  "agent": {"role": "runner", "kind": "service", "quota": 1, "compute_owner": ""}}, False),
                ({"alice": {"role": "member", "kind": "user", "quota": 0},
                  "agent": {"role": "runner", "kind": "service", "quota": 1, "compute_owner": "operator"}}, False),
                ({"alice": {"role": "member", "kind": "user", "quota": 0},
                  "agent": {"role": "runner", "kind": "service", "quota": 2, "compute_owner": "alice",
                            "compute_network": "internet"}}, True),
                ({"alice": {"role": "member", "kind": "user", "quota": 0},
                  "agent": {"role": "runner", "kind": "service", "quota": 2,
                            "compute_network": "internet"}}, False),
                *[({"alice": {"role": "member", "kind": "user", "quota": 0},
                    "agent": {"role": "runner", "kind": "service", "quota": 2, "compute_owner": "alice",
                              "compute_network": bad}}, False)
                  for bad in [None, "", "Internet", "none", "private", "packages", True, 1, ["internet"]]],
                ({"alice": {"role": "member", "kind": "user", "quota": 0, "compute_network": "internet"}}, False),
                ({"mgr": {"role": "manager", "kind": "user", "quota": 2, "compute_network": "internet"}}, False),
                ({"alice": {"role": "member", "kind": "user", "quota": 0},
                  "agent": {"role": "runner", "kind": "user", "quota": 1, "compute_owner": "alice",
                            "compute_network": "internet"}}, False),
                # RC26 network project: the same explicit, exclusive opt-in.
                ({"alice": {"role": "member", "kind": "user", "quota": 0},
                  "agent": {"role": "runner", "kind": "service", "quota": 2, "compute_owner": "alice",
                            "compute_network": "project"}}, True),
                ({"alice": {"role": "member", "kind": "user", "quota": 0},
                  "net": {"role": "runner", "kind": "service", "quota": 2, "compute_owner": "alice",
                          "compute_network": "internet"},
                  "proj": {"role": "runner", "kind": "service", "quota": 2, "compute_owner": "alice",
                           "compute_network": "project"}}, True),
                ({"alice": {"role": "member", "kind": "user", "quota": 0},
                  "agent": {"role": "runner", "kind": "service", "quota": 2,
                            "compute_network": "project"}}, False),
                *[({"alice": {"role": "member", "kind": "user", "quota": 0},
                    "agent": {"role": "runner", "kind": "service", "quota": 2, "compute_owner": "alice",
                              "compute_network": bad}}, False)
                  for bad in ["Project", "PROJECT", " project", "internet,project", "both",
                              ["project"], ["internet", "project"], {"project": True}]],
                ({"alice": {"role": "member", "kind": "user", "quota": 0, "compute_network": "project"}}, False),
                ({"mgr": {"role": "manager", "kind": "user", "quota": 2, "compute_network": "project"}}, False),
                ({"alice": {"role": "member", "kind": "user", "quota": 0},
                  "agent": {"role": "runner", "kind": "user", "quota": 1, "compute_owner": "alice",
                            "compute_network": "project"}}, False),
            ]):
                folder = f"owner-{index}"
                (base/"accounts.json").write_text(json.dumps(accounts))
                result = subprocess.run([sys.executable, "-B", DEPLOY/"schedule.py",
                                         start, "first/ca.key", folder, "--accounts",
                                         "accounts.json"], cwd=base, capture_output=True)
                self.assertEqual(result.returncode, 0 if valid else 1, result.stderr)
                self.assertEqual((base/folder).exists(), valid)
            pin = hashlib.sha256((base / "two.pub").read_bytes()).hexdigest()
            change(start, "bad", "--enroll", "two", "two.pub", "0"*64, reject=True)
            change(start, "bad", "--enroll", "operator", "two.pub", pin, reject=True)
            change(start, "next", "--enroll", "two", "two.pub", pin)
            change("next", "bad", "--enroll", "three", "two.pub", pin, reject=True)
            change("next", "renewed", "--renew")
            for name in ["operator", "one", "two"]:
                old, new = [x509.load_der_x509_certificate((base / d / (name + ".der")).read_bytes())
                            for d in ["next", "renewed"]]
                self.assertEqual(old.public_key(), new.public_key())
                self.assertNotEqual(old.serial_number, new.serial_number)
            change("renewed", "final", "--revoke", "one")
            self.assertEqual({p.name for p in (base / "final").iterdir()},
                             {"fleet", "ca.der", "operator.der", "two.der"})
            self.assertEqual((base / "final/fleet").read_text(), "two\n")
            change("final", "bad", "--revoke", "two", reject=True)


if __name__ == "__main__":
    unittest.main()
