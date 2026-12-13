"""Offline CA and loopback transport test, independent of the enrolled fleet."""
import datetime as dt
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess as sp
import sys
import tempfile
import time

from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

base = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(base/"deploy"))
from schedule import make
from roster import load


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        return "127.0.0.1:"+str(sock.getsockname()[1])


def encode(key):
    return key.private_bytes(ser.Encoding.DER,ser.PrivateFormat.PKCS8,ser.NoEncryption())


def check(success=True):
    r = sp.run([base.parent/"cells-cli/target/release/cells-ctl","hosts"],
               env=dict(os.environ,HOME=str(tmp)),capture_output=True,timeout=10)
    assert (r.returncode == 0) == success
    if success:
        assert json.loads(r.stdout)[0]["host"]=="worker"


os.umask(0o077)
with tempfile.TemporaryDirectory() as name:
    tmp = Path(name)
    address = port()
    gateway = port()
    for n in ("worker","control"):
        key = Ed25519PrivateKey.generate()
        (tmp/(n+".pub")).write_bytes(key.public_key().public_bytes(
            ser.Encoding.DER,ser.PublicFormat.SubjectPublicKeyInfo))
    sp.run([sys.executable,"-B",base/"deploy/issue.py","bundle",address,
            "control.pub","worker.pub"],cwd=tmp,check=True)
    ctrl = tmp/"bundle/controller"
    (ctrl/"key.der").write_bytes(encode(key))
    link = tmp/".config/bitop-cells/link"
    shutil.copytree(tmp/"bundle/operator",link)
    (link/"enabled").touch()
    state=tmp/"state"
    state.mkdir()
    env={k:v for k,v in os.environ.items() if not k.startswith("CELLS_")}
    env.update(CELLS_LISTEN=address,CELLS_GATEWAY=gateway,CREDENTIALS_DIRECTORY=str(ctrl),STATE_DIRECTORY=str(state))
    proc=sp.Popen([base/"target/debug/cells-controller"],env=env,cwd=tmp)
    try:
        deadline=time.monotonic()+5
        while not (state/"placement.sqlite").exists():
            assert time.monotonic()<deadline and proc.poll() is None
            time.sleep(.05)
        check()
        (link/"endpoint").write_text(gateway)
        check(False)
        (link/"endpoint").write_text(address)
        now=dt.datetime.now(dt.timezone.utc)
        ca,peers,_=load(ctrl,now)
        issuer=ser.load_der_private_key((tmp/"bundle/ca.key").read_bytes(),None)
        server=list(make(ca,issuer,key.public_key(),"controller.cells.internal",now,True))
        client=list(make(ca,issuer,peers["operator"].public_key(),"operator",now))
        before=json.dumps({"cert":[[1,server]],"operator":[[1,client]]})
        (ctrl/"rotation.json").write_text(before)
        check(False)
        (link/"rotation.json").write_text(json.dumps({"cert":[[1,client]],"server":[[1,server]]}))
        check()
        # A still CA-valid but superseded client cannot authenticate.
        (link/"rotation.json").write_text(json.dumps({"server":[[1,server]]}))
        check(False)
        print("PASS: isolated gateway rejects operator; live client/server leaf switch and old pin refusal")
    finally:
        proc.terminate()
        proc.wait(timeout=5)
