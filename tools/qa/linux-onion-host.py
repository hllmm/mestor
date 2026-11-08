#!/usr/bin/env python3
"""Local Linux qualification host. Generated keys/state never belong in the repo."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import time


def identity(pid):
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().split(") ", 1)[1].split()
        if fields[0] == "Z":
            return None
        return {"pid": pid, "exe": os.readlink(f"/proc/{pid}/exe"), "startTicks": fields[19]}
    except FileNotFoundError:
        return None


def stop_one(saved):
    actual = identity(saved["pid"])
    if actual is None:
        return
    if actual != saved:
        raise RuntimeError("Process identity changed; refusing to signal it")
    for sig, seconds in [(signal.SIGINT, 6), (signal.SIGTERM, 3), (signal.SIGKILL, 2)]:
        if identity(saved["pid"]) != saved:
            return
        os.kill(saved["pid"], sig)
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            if identity(saved["pid"]) is None:
                return
            time.sleep(0.1)
    raise RuntimeError("Qualification process did not stop")


def spawn(root, name, args, env=None):
    with (root / f"{name}.log").open("ab") as log:
        process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                   start_new_session=True, env=env)
    saved = identity(process.pid)
    if saved is None:
        raise RuntimeError("Qualification process exited during startup")
    return saved


def wait_for(predicate, seconds, saved):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        if identity(saved["pid"]) != saved:
            raise RuntimeError("Qualification process exited before ready")
        if predicate():
            return
        time.sleep(0.2)
    raise RuntimeError("Qualification startup deadline elapsed")


def log_contains(path, offset, marker):
    # Examine only this launch, with bounded startup-log reads even on reruns.
    with path.open("rb") as log:
        log.seek(offset)
        return marker in log.read(262_144)


def issue_certificate(root):
    hostname = (root / "service/hostname").read_text().strip()
    if not re.fullmatch(r"[a-z2-7]{56}\.onion", hostname):
        raise RuntimeError("Invalid generated onion identity")
    with (root / "certificate-tool.log").open("ab") as log:
        def openssl(*args):
            subprocess.run(["openssl", *args], cwd=root, check=True,
                           stdout=log, stderr=log)
        openssl("genpkey", "-algorithm", "ED25519", "-out", "ca-key.pem")
        openssl("req", "-new", "-x509", "-key", "ca-key.pem", "-out", "ca.pem",
                "-days", "7", "-subj", "/CN=Mestor local Linux QA CA",
                "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        openssl("x509", "-in", "ca.pem", "-outform", "DER", "-out", "ca.der")
        openssl("genpkey", "-algorithm", "ED25519", "-out", "leaf-key.pem")
        openssl("req", "-new", "-key", "leaf-key.pem", "-out", "leaf.csr",
                "-subj", "/CN=Mestor local Linux QA")
        (root / "leaf.ext").write_text("basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n"
            f"subjectAltName=DNS:{hostname}\n")
        openssl("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca-key.pem",
                "-set_serial", "1001", "-days", "7", "-extfile", "leaf.ext", "-out", "leaf.pem")
        openssl("x509", "-in", "leaf.pem", "-outform", "DER", "-out", "leaf.der")
        openssl("pkcs8", "-topk8", "-nocrypt", "-in", "leaf-key.pem",
                "-outform", "DER", "-out", "leaf-key.der")
    (root / "trust.json").write_text(json.dumps({"schema": 1, "hostname": hostname,
        "port": 9847, "revision": 1, "opaque_server_key_hex": "07" * 32,
        "ca_der_hex": (root / "ca.der").read_bytes().hex()}, indent=2) + "\n")


def start_server(root, captcha):
    log = root / "server.log"
    offset = log.stat().st_size if log.exists() else 0
    args = [str(root / "mestor-server"),
        "--service-trust", str(root / "trust.json"), "--tls-cert-der", str(root / "leaf.der"),
        "--tls-key-der", str(root / "leaf-key.der"), "--frame-timeout-ms", "15000"]
    setup = root / "account-qa.setup"
    if setup.exists():
        args[1:1] = ["qa-serve-accounts", str(setup)]
    if captcha or setup.exists():
        args += ["--database", str(root / "accounts.sqlite")]
    saved = spawn(root, "server", args)
    try:
        wait_for(lambda: log_contains(log, offset, b"TLS shell listening"), 10, saved)
    except BaseException:
        stop_one(saved)
        raise
    return saved


def save(root, data):
    pending = root / "processes.json.tmp"
    pending.write_text(json.dumps(data, indent=2) + "\n")
    pending.replace(root / "processes.json")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["start", "status", "restart-server", "stop"])
    parser.add_argument("--root", type=Path, default=Path.home() / ".cache/mestor-validation/linux-runtime")
    parser.add_argument("--server", type=Path)
    parser.add_argument("--tor", type=Path)
    parser.add_argument("--captcha", action="store_true", help="Enable the private QA registration challenge store")
    parser.add_argument("--accounts", action="store_true", help="Provision a fresh debug account QA root")
    args = parser.parse_args()
    if os.getuid() == 0 or os.geteuid() == 0:
        raise RuntimeError("Run the qualification host as an unprivileged user")
    os.umask(0o077)
    root = args.root.resolve()
    if any(c in str(root) for c in '\\"\r\n'):
        raise RuntimeError("Unsupported qualification path")
    root.mkdir(parents=True, exist_ok=True)
    info = root.stat()
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise RuntimeError("Qualification root must be private and user-owned")
    manifest = root / "processes.json"
    saved = json.loads(manifest.read_text()) if manifest.exists() else {}
    if args.command == "start":
        if any(identity(p["pid"]) == p for p in saved.values()):
            raise RuntimeError("A qualification process is already active")
        if args.server is None or args.tor is None:
            raise RuntimeError("Start requires explicit built server and verified Tor paths")
        if args.accounts and (root / "trust.json").exists() and not (root / "account-qa.setup").exists():
            raise RuntimeError("Account QA requires a fresh host root")
        server_binary, tor_binary = args.server.resolve(strict=True), args.tor.resolve(strict=True)
        shutil.copy2(server_binary, root / "mestor-server")
        (root / "torrc").write_text("SocksPort 0\nControlPort 0\nORPort 0\n"
            f'DataDirectory "{root}/tor-state"\nHiddenServiceDir "{root}/service"\n'
            "HiddenServiceVersion 3\nHiddenServicePort 9847 127.0.0.1:9847\nLog notice stdout\n")
        env = dict(os.environ, LD_LIBRARY_PATH=str(tor_binary.parent))
        subprocess.run([str(tor_binary), "--verify-config", "-f", str(root / "torrc")],
                       env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        saved = {}
        try:
            tor_log = root / "tor.log"
            tor_offset = tor_log.stat().st_size if tor_log.exists() else 0
            saved["tor"] = spawn(root, "tor", [str(tor_binary), "-f", str(root / "torrc")], env)
            save(root, saved)
            wait_for(lambda: (root / "service/hostname").exists(), 30, saved["tor"])
            if not (root / "trust.json").exists():
                issue_certificate(root)
                if args.accounts:
                    pin = subprocess.check_output([str(root / "mestor-server"), "qa-init-accounts",
                                                   str(root / "account-qa.setup")], text=True).strip()
                    if not re.fullmatch(r"[0-9a-f]{64}", pin):
                        raise RuntimeError("Invalid generated OPAQUE pin")
                    trust_path = root / "trust.json"
                    trust = json.loads(trust_path.read_text())
                    trust["opaque_server_key_hex"] = pin
                    trust_path.write_text(json.dumps(trust, indent=2) + "\n")
            saved["server"] = start_server(root, args.captcha)
            save(root, saved)
            deadline = 300 if (root / "account-qa.setup").exists() else 120
            wait_for(lambda: log_contains(tor_log, tor_offset, b"Bootstrapped 100%"), deadline, saved["tor"])
        except BaseException:
            for process in reversed(list(saved.values())):
                stop_one(process)
            raise
    elif args.command == "restart-server":
        stop_one(saved["server"])
        if args.server is not None:
            shutil.copy2(args.server.resolve(strict=True), root / "mestor-server")
        saved["server"] = start_server(root, args.captcha)
        save(root, saved)
    elif args.command == "stop":
        for process in reversed(list(saved.values())):
            stop_one(process)
        save(root, {})
    status = {name: identity(process["pid"]) == process for name, process in saved.items()}
    if args.command == "stop":
        status = {name: False for name in saved}
    report = {"command": args.command, "active": status}
    if status.get("server"):
        fields = Path(f'/proc/{saved["server"]["pid"]}/status').read_text().splitlines()
        report["serverSnapshot"] = [s for s in fields if s.startswith(("VmRSS:", "VmSize:", "Threads:"))]
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
