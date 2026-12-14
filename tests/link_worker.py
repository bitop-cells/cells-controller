"""Opt-in: fresh handshakes between the installed cells-link on one worker and a
disposable controller on this computer, reached through a loopback-only SSH
reverse forward. Nothing is enrolled, deployed or installed.

    CELLS_LINK_WORKER=bitop-coder-01-lan CELLS_LINK_SHA256=<hex> \
        python3 -B tests/link_worker.py

The worker generates every link key under a new temporary HOME and returns only
public keys. The disposable CA, the controller key and all certificates stay in
a local temporary directory. The worker runs a copy of the binary that matches
the pinned SHA-256 with HOME pointing at that directory, so its link
configuration and agent socket path never resolve to real ones. The controller
only sends the empty hello, which cells-link answers without opening a socket.
"""
import base64
import datetime as dt
import os
from pathlib import Path
import re
import socket
import subprocess as sp
import sys
import tempfile
import time

from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.x509.oid import NameOID

base = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(base/"deploy"))
from schedule import make  # noqa: E402  production leaf shape

WORKERS = ("bitop-coder-01-lan",)
BINARY = "/usr/local/libexec/cells-link"
NAMES = ("old", "new", "unrelated")
DNS = "controller.cells.internal"
SSH = ["-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes", "-o", "ForwardAgent=no", "-o", "ForwardX11=no",
       "-o", "PermitLocalCommand=no"]
# Drops configured forwards. Not for the one call that requests the forward,
# since it would clear command-line forwards too.
CLEAR = ["-o", "ClearAllForwardings=yes"]

# Runs on the worker. Only the temporary path, the binary digest and public keys
# are printed. The private keys stay in $T/keys.
SETUP = r"""set -eu
umask 077
T=$(mktemp -d /tmp/cells-link-test.XXXXXXXXXXXX)
trap 'rm -rf -- "$T"' EXIT
printf 'tmp %s\n' "$T"
export HOME="$T/home"
mkdir -p "$HOME/.config/bitop-cells/link" "$T/keys"
cp -- "$1" "$T/cells-link"
chmod 700 "$T/cells-link"
printf 'sha %s\n' "$(sha256sum "$T/cells-link" | cut -d' ' -f1)"
for n in old new unrelated; do
  openssl genpkey -algorithm ED25519 -outform DER -out "$T/keys/$n.key.der"
  printf 'pub %s %s\n' "$n" "$(openssl pkey -inform DER -in "$T/keys/$n.key.der" -pubout -outform DER | base64 | tr -d '\n')"
done
trap - EXIT
"""


def fail(message):
    sys.exit("FAIL: " + message)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def ssh(control, alias, *args, command=()):
    return sp.run(["ssh", "-S", str(control), "-o", "ControlMaster=no", *SSH, *args, "--", alias,
                   *command], capture_output=True, timeout=60)


def remote(control, alias, script, *argv):
    # The script travels on stdin; arguments are fixed tokens or checked paths.
    r = sp.run(["ssh", "-T", "-S", str(control), "-o", "ControlMaster=no", *SSH, *CLEAR, "--", alias,
                "sh", "-s", "--", *argv], input=script.encode(), capture_output=True, timeout=120)
    if r.returncode:
        fail("worker step failed: " + r.stderr.decode(errors="replace").strip()[-300:])
    return r.stdout.decode()


def certificate_authority(now):
    key = Ed25519PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "disposable link test CA")])
    cert = (x509.CertificateBuilder().issuer_name(name).subject_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=10)).not_valid_after(now + dt.timedelta(days=7))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
            .sign(key, None))
    return cert, key


def main():
    alias = os.environ.get("CELLS_LINK_WORKER")
    digest = os.environ.get("CELLS_LINK_SHA256", "")
    if not alias:
        print("SKIP: set CELLS_LINK_WORKER and CELLS_LINK_SHA256 to opt in")
        return
    if alias not in WORKERS:
        fail("CELLS_LINK_WORKER must be one of " + ", ".join(WORKERS))
    if not re.fullmatch("[0-9a-f]{64}", digest):
        fail("CELLS_LINK_SHA256 must be the lowercase hex digest of " + BINARY)
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as name:
        tmp = Path(name)
        control = tmp/"ssh.sock"
        master = sp.Popen(["ssh", "-M", "-S", str(control), "-o", "ControlPersist=no", *SSH, *CLEAR,
                           "-N", "--", alias], stdin=sp.DEVNULL)
        workdir = None
        try:
            deadline = time.monotonic() + 30
            while ssh(control, alias, "-O", "check").returncode:
                if master.poll() is not None or time.monotonic() > deadline:
                    fail("no SSH control connection to " + alias)
                time.sleep(.2)
            out = remote(control, alias, SETUP, BINARY)
            lines = [line.split(" ") for line in out.splitlines()]
            if [line[0] for line in lines] != ["tmp", "sha", "pub", "pub", "pub"]:
                fail("unexpected worker setup output")
            workdir = lines[0][1]
            if not re.fullmatch(r"/tmp/cells-link-test\.[a-zA-Z0-9]{12}", workdir):
                workdir = None
                fail("unexpected temporary directory")
            if lines[1][1] != digest:
                fail("installed cells-link does not match CELLS_LINK_SHA256")
            public = {n: ser.load_der_public_key(base64.b64decode(b64, validate=True))
                      for _, n, b64 in lines[2:]}
            if (sorted(public) != sorted(NAMES)
                    or not all(isinstance(k, Ed25519PublicKey) for k in public.values())
                    or len({k.public_bytes_raw() for k in public.values()}) != len(NAMES)):
                fail("expected distinct Ed25519 public keys")

            now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
            ca, issuer = certificate_authority(now)
            fixture = tmp/"fixture"
            fixture.mkdir()
            files = {"ca.der": ca.public_bytes(ser.Encoding.DER)}
            for role in ("controller", "rogue"):
                key = Ed25519PrivateKey.generate()
                files[role + ".der"] = make(ca, issuer, key.public_key(), DNS, now, True)
                files[role + ".key.der"] = key.private_bytes(
                    ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption())
            for n, key in public.items():
                files[n + ".der"] = make(ca, issuer, key, "worker", now)
            for f, data in files.items():
                (fixture/f).write_bytes(data)

            local = free_port()
            r = ssh(control, alias, "-o", "ExitOnForwardFailure=yes", "-O", "forward",
                    "-R", "127.0.0.1:0:127.0.0.1:%d" % local)
            forwarded = r.stdout.decode().strip()
            if r.returncode or not forwarded.isdigit():
                fail("loopback reverse forward refused")
            bindings = remote(control, alias, "ss -H -lnt \"sport = :$1\" | awk '{print $4}'\n", forwarded)
            if bindings.split() != ["127.0.0.1:" + forwarded]:
                fail("unexpected worker listening address")
            env = {k: v for k, v in os.environ.items() if not k.startswith("CELLS_")}
            env.update(CELLS_LINK_FIXTURE=str(fixture), CELLS_LINK_WORKER=alias,
                       CELLS_LINK_CONTROL=str(control), CELLS_LINK_REMOTE=workdir,
                       CELLS_LINK_LISTEN="127.0.0.1:%d" % local,
                       CELLS_LINK_ENDPOINT="127.0.0.1:" + forwarded)
            r = sp.run(["cargo", "test", "--locked", "--test", "link_worker", "--",
                        "--ignored", "--exact", "--nocapture", "installed_link_across_fresh_handshakes"],
                       cwd=base, env=env, timeout=900, stdout=sp.PIPE, text=True)
            print(r.stdout, end="")
            if r.returncode or "test result: ok. 1 passed; 0 failed;" not in r.stdout:
                fail("link_worker test did not pass")
            print("PASS: installed cells-link on %s: before, overlap and after the pin switch, "
                  "with unpinned, mismatched-key and rogue-controller refusals" % alias)
        finally:
            if workdir:
                cleanup = ssh(control, alias, "-T", *CLEAR,
                              command=("rm", "-rf", "--", workdir, "&&", "test", "!", "-e", workdir))
            ssh(control, alias, "-O", "exit")
            if master.poll() is None:
                master.terminate()
            master.wait(timeout=10)
            if workdir and cleanup.returncode:
                fail("could not verify worker cleanup")


if __name__ == "__main__":
    main()
