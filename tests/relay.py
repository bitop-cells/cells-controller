"""Offline relay test driver: disposable CA and identities for the ignored
`relay` cargo tests, independent of the enrolled fleet. The Rust tests write
each worker's `endpoint` once their ephemeral loopback listener is bound.
"""
import datetime as dt
import os
from pathlib import Path
import signal
import subprocess as sp
import sys
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

base = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(base/"deploy"))
from schedule import make

DNS = "controller.cells.internal"
WORKERS = ("alpha","beta","gamma")


def encode(key):
    return key.private_bytes(ser.Encoding.DER,ser.PrivateFormat.PKCS8,ser.NoEncryption())


def authority(now):
    key = Ed25519PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"Bitop Cells relay test CA")])
    cert = (x509.CertificateBuilder().issuer_name(name).subject_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now-dt.timedelta(minutes=10))
            .not_valid_after(now+dt.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True,path_length=0),True)
            .add_extension(x509.KeyUsage(False,False,False,False,False,True,True,False,False),True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),False)
            .sign(key,None))
    return cert, key


def build(root):
    now = dt.datetime.now(dt.timezone.utc)
    ca, issuer = authority(now)
    trust = ca.public_bytes(ser.Encoding.DER)
    server = None
    for name in ("controller",*WORKERS):
        key = Ed25519PrivateKey.generate()
        first = name == "controller"
        leaf = make(ca,issuer,key.public_key(),DNS if first else name,now,first)
        if first:
            server = leaf
        folder = root/name
        folder.mkdir()
        files = {"key.der":encode(key),"cert.der":leaf,"ca.der":trust}
        if not first:
            files["server.der"] = server
        for f,b in files.items():
            (folder/f).write_bytes(b)
    # The issuer key is never written: nothing can be signed after this returns.


def stop(number,_):
    raise KeyboardInterrupt


def main():
    os.umask(0o077)
    signal.signal(signal.SIGTERM,stop)
    code = 1
    # The context removes every generated key even when the tests fail or the
    # driver is interrupted.
    with tempfile.TemporaryDirectory(prefix="cells-relay-") as name:
        root = Path(name)
        build(root)
        env = {k:v for k,v in os.environ.items() if not k.startswith("CELLS_")}
        env["CELLS_RELAY_TEST_ROOT"] = str(root)
        cmd = ["cargo","test","--locked","--features","pg","--test","relay","--","--ignored"]
        proc = sp.Popen(cmd,cwd=base,env=env)
        try:
            code = proc.wait()
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except sp.TimeoutExpired:
                    proc.kill()
                    proc.wait()
    if code:
        raise sp.CalledProcessError(code,cmd)
    print("PASS: relay tests with disposable controller and",", ".join(WORKERS),"identities")


if __name__ == "__main__":
    try:
        main()
    except sp.CalledProcessError as error:
        sys.exit("FAIL: relay tests exited %d" % error.returncode)
    except KeyboardInterrupt:
        sys.exit(130)
