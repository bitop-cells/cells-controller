#!/usr/bin/env python3
"""Opt-in private REST checks. Needs curl built against OpenSSL >=3.5 and cryptography."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time
from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser

os.umask(0o077)
parser = argparse.ArgumentParser()
parser.add_argument("bundle", type=Path)
parser.add_argument("--address", required=True)
parser.add_argument("--curl", default="curl")
parser.add_argument("--exercise-empty-fleet", action="store_true")
args = parser.parse_args()
require_empty = args.exercise_empty_fleet
server = "controller.cells.internal"


def active(folder, name):
    entries = json.loads((folder/"rotation.json").read_bytes())[name]
    current = [bytes(der) for at,der in entries if at <= time.time()]
    return current[-1] if current else (folder/(name+".der")).read_bytes()


def request(role, path, method="GET", data=None, status=200, token=None, stream=False):
    folder = args.bundle/role
    key = folder/"key.der" if role != "operator" else Path.home()/".config/bitop-cells/link/key.der"
    pub = x509.load_der_x509_certificate(active(folder,"server")).public_key()
    digest = hashlib.sha256(pub.public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)).digest()
    with tempfile.TemporaryDirectory() as d:
        ca = Path(d)/"ca.pem"
        cert = Path(d)/"cert.der"
        ca.write_bytes(x509.load_der_x509_certificate((folder/"ca.der").read_bytes()).public_bytes(ser.Encoding.PEM))
        cert.write_bytes(active(folder,"cert"))
        cmd = [args.curl,"-q","--silent","--show-error","--noproxy","*","--proto","=https",
               "--tlsv1.3","--curves","X25519MLKEM768","--http1.1","--cacert",str(ca),
               "--pinnedpubkey","sha256//"+base64.b64encode(digest).decode(),
               "--cert-type","DER","--cert",str(cert),"--key-type","DER","--key",str(key),
               "--connect-to",server+":7446:"+args.address,"--max-time","4" if stream else "60",
               "--write-out","\n%{http_code}","--request",method,"https://"+server+":7446/v1/"+path]
        if method != "GET":
            cmd.extend(["-H","Idempotency-Key: "+(token or secrets.token_hex(16)),
                        "-H","Content-Type: application/json","--data-binary","@-"])
        r = subprocess.run(cmd,input=json.dumps(data).encode(),capture_output=True)
        if r.returncode and not (stream and r.returncode == 28):
            raise RuntimeError("curl transport: "+r.stderr.decode()[:200])
        output,code = r.stdout.rsplit(b"\n",1)
        assert int(code)==status,(role,method,path,code,output[:160])
        if stream:
            return [json.loads(line[6:]) for line in output.splitlines() if line.startswith(b"data: ")]
        return json.loads(output)


if __name__ == "__main__":
    reader, runner = "api-fleet-read", "api-ci-pilot"
    assert request("operator","me")["role"]=="operator"
    assert request(reader,"me")["role"]=="viewer"
    assert request(runner,"me")["kind"]=="service"
    request(reader,"cells","POST",{},403)
    request(runner,"overview",status=403)
    request(runner,"cells","POST",{"name":"bad","cpu":2},403)
    request(runner,"cells/"+"c-"+"0"*32,status=403)
    overview=request(reader,"overview")
    print("PASS: pinned hybrid HTTPS, operator, reader, scoped runner and denial checks")
    if require_empty:
        assert overview["cells"]==[] and all(h["accepting"] for h in overview["hosts"])
        nonce=secrets.token_hex(16)
        spec={"name":"rest-"+nonce[:10],"class":"nano","start":True,"ttl":150}
        created=request(runner,"cells","POST",spec,token=nonce)
        path="cells/"+created["id"]
        try:
            assert request(runner,"operations/"+nonce)["actor"]=="ci-pilot"
            request(runner,"cells","POST",spec,409,nonce)
            request(runner,"cells","POST",dict(spec,name=spec["name"]+"-extra"),429)
            assert request(reader,path+"/metrics")["host_tasks"]>0
            request(reader,path+"/stop","POST",{"generation":1},403)
            reply=request(runner,path+"/exec","POST",{"command":"echo rest-ok","generation":1})
            assert reply["output"].strip()=="rest-ok"
            request(runner,path,"DELETE",{"generation":0},409)
            assert request(runner,path)["state"]=="running"
            events=request(reader,"events",stream=True)
            assert [e["state"] for e in events if e["request_id"]==nonce]==["dispatched","ok"]
            assert "rest-ok" not in json.dumps(events)
        finally:
            deleted=request(runner,path,"DELETE",{"generation":1})
            assert deleted["disk_removed"] and deleted["unit_removed"]
        request(runner,path,status=403)
        print("PASS: ownership, idempotency, quota, generation, SSE, metrics and cleanup")
