#!/usr/bin/env python3
"""Create bounded automatic leaf schedules. The opt-in offline export writes
one private controller directory. No issuer or peer keys enter that directory.
"""
import argparse
import base64
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID as Usage
from roster import load, require, DAY

os.umask(0o077)


def private(key):
    return key.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption())


def make(ca, key, public, name, start, server=False):
    expiry = min(start + 90*DAY, ca.not_valid_after_utc - DAY)
    require(expiry > start + 2*DAY, "CA rotation required")
    cert = (x509.CertificateBuilder().issuer_name(ca.subject)
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
            .public_key(public).serial_number(x509.random_serial_number())
            .not_valid_before(start-dt.timedelta(minutes=10)).not_valid_after(expiry)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), True)
            .add_extension(x509.ExtendedKeyUsage([Usage.SERVER_AUTH if server else Usage.CLIENT_AUTH]), False))
    if server:
        cert = cert.add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False)
    return cert.sign(key, None).public_bytes(ser.Encoding.DER)


def encode(data):
    return json.dumps(data, separators=(",", ":")).encode()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("current", type=Path)
    p.add_argument("issuer", type=Path)
    p.add_argument("out", type=Path)
    p.add_argument("--accounts", type=Path, required=True)
    delivery = p.add_mutually_exclusive_group()
    delivery.add_argument("--publish-secret")
    delivery.add_argument("--local", action="store_true",
                          help="write controller credentials under OUT/_controller, never publish")
    a = p.parse_args()
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    ca, peers, _ = load(a.current, now)
    require(not a.issuer.is_symlink() and a.issuer.stat().st_uid == os.getuid()
            and not a.issuer.stat().st_mode & 0o077, "issuer permissions")
    key = ser.load_der_private_key(a.issuer.read_bytes(), password=None)
    require(isinstance(key, Ed25519PrivateKey) and ca.public_key() == key.public_key(), "issuer mismatch")
    require(ca.not_valid_after_utc > now + 100*DAY, "rotate the CA first")
    accounts = json.loads(a.accounts.read_text())
    require(isinstance(accounts, dict) and len(accounts) <= 32, "invalid account roster")
    for name, rule in accounts.items():
        require(re.fullmatch("[a-z][a-z0-9-]{0,24}", name) and name != "operator"
                and not name.endswith("-") and "api-"+name not in peers
                and isinstance(rule, dict)
                and {"role","kind","quota"} <= set(rule)
                    <= {"role","kind","quota","compute_owner","compute_network"}
                and rule["kind"] in ("service","user")
                and rule["role"] in ("viewer","runner","manager","member","submitter")
                and (rule["role"] not in ("manager","member") or rule["kind"] == "user")
                and (rule["role"] != "submitter" or rule["kind"] == "service") and type(rule["quota"]) is int
                and (1 <= rule["quota"] <= 8 if rule["role"] in ("runner","manager") else rule["quota"] == 0)
                and ("compute_owner" not in rule
                     or (isinstance(rule["compute_owner"], str)
                         and rule["role"] == "runner" and rule["kind"] == "service"))
                # Internet or a network project (RC26) is one explicit, exclusive
                # opt-in for a member-linked dedicated runner.
                and ("compute_network" not in rule
                     or (type(rule["compute_network"]) is str
                         and rule["compute_network"] in ("internet", "project")
                         and "compute_owner" in rule)),
                "invalid API account")
    for name, rule in accounts.items():
        if "compute_owner" in rule:
            owner = rule["compute_owner"]
            require(owner in accounts and owner != name and not owner.endswith("-")
                    and not name.endswith("-") and accounts[owner]["role"] == "member",
                    "invalid compute_owner")
    require(not any(n.startswith("api-") for n in peers), "reserved alias prefix")
    a.out.mkdir(mode=0o700)
    server = Ed25519PrivateKey.generate()
    dns = "controller.cells.internal"
    starts = [now + n*60*DAY for n in range(1,7) if now+n*60*DAY < ca.not_valid_after_utc-30*DAY]
    def schedule_for(pub, name, server=False, dates=None):
        return [[int(at.timestamp()), list(make(ca,key,pub,name,at,server))]
                for at in (dates if dates is not None else starts)]
    schedule = {"cert": schedule_for(server.public_key(), dns, True)}
    trust = ca.public_bytes(ser.Encoding.DER)
    leaf = make(ca,key,server.public_key(),dns,now,True)
    pins = [[int(now.timestamp()),list(leaf)]] + schedule["cert"]
    data = {"ca.der":trust,"key.der":private(server),"cert.der":leaf,
            "fleet":(a.current/"fleet").read_bytes(),"accounts.json":encode(accounts)}
    for name in accounts:
        client = Ed25519PrivateKey.generate()
        folder = a.out / ("api-"+name)
        folder.mkdir()
        (folder/"key.der").write_bytes(private(client))
        peers["api-"+name] = x509.load_der_x509_certificate(make(ca,key,client.public_key(),"api-"+name,now))
    for name, peer in peers.items():
        folder = a.out/name
        folder.mkdir(exist_ok=True)
        data[name+".der"] = peer.public_bytes(ser.Encoding.DER)
        # First refresh is shortly after provisioning so a bootstrap peer can
        # be deployed even near the end of the existing leaf lifetime.
        require(peer.not_valid_after_utc > now+DAY, "bootstrap certificate too close to expiry")
        dates = [now+dt.timedelta(minutes=30)] + starts
        schedule[name] = schedule_for(peer.public_key(),name,dates=dates)
        for f,b in [("ca.der",trust),("cert.der",data[name+".der"]),("server.der",leaf),
                    ("rotation.json",encode({"cert":schedule[name],"server":pins}))]:
            (folder/f).write_bytes(b)
    data["rotation.json"] = encode(schedule)
    if a.local:
        # '_' cannot start a host or API alias. Keep issuer and client keys
        # out of this folder; never distribute OUT as a single bundle.
        controller = a.out / "_controller"
        controller.mkdir(mode=0o700)
        for filename, contents in data.items():
            with (controller / filename).open("xb") as file:
                file.write(contents)
        for name in peers:
            if name != "operator" and not name.startswith("api-"):
                digest = hashlib.sha256()
                for filename in ("ca.der", "cert.der", "server.der", "rotation.json"):
                    digest.update((a.out / name / filename).read_bytes())
                print("worker bundle", name, digest.hexdigest())
    elif a.publish_secret:
        require(re.fullmatch("cells-control-identity-v[0-9]+",a.publish_secret), "invalid secret name")
        secret = {"apiVersion":"v1","kind":"Secret","metadata":{"namespace":"bitop-cells","name":a.publish_secret},
                  "immutable":True,"data":{k:base64.b64encode(v).decode() for k,v in data.items()}}
        result = subprocess.run(["kubectl","--context","admin@bitop-talos","-n","bitop-cells",
                                "create","-f","-","-o","name"], input=encode(secret),
                                stderr=subprocess.DEVNULL)
        require(result.returncode==0, "secret creation unconfirmed; check metadata before retrying")
    print("leaf switches:", [dt.datetime.fromtimestamp(at,dt.timezone.utc).isoformat()
                             for at,_ in schedule["operator"]])
    print("replace CA and calendars before", (ca.not_valid_after_utc-DAY).isoformat())


if __name__ == "__main__":
    main()
