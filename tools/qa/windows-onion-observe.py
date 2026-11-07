#!/usr/bin/env python3
"""Sample one Windows process's TCP sockets and optionally count loopback connections."""
import argparse
import ipaddress
import json
import os
import selectors
import socket
import subprocess
import time
from contextlib import ExitStack


def sample(pid, service_port):
    result = subprocess.run(
        ["netstat.exe", "-ano"], capture_output=True, text=True, errors="replace",
        creationflags=subprocess.CREATE_NO_WINDOW, timeout=8, check=True,
    )
    remote = loopback = service = udp = 0
    for line in result.stdout.splitlines():
        fields = line.split()
        if not fields or fields[-1] != str(pid):
            continue
        if fields[0] == "UDP":
            udp += 1
        if fields[0] != "TCP" or len(fields) != 5:
            continue
        address, _, port = fields[2].rpartition(":")
        if port == "0":
            continue
        ip = ipaddress.ip_address(address.strip("[]").split("%", 1)[0])
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if ip.is_loopback:
            loopback += 1
        else:
            remote += 1
        if int(port) == service_port:
            service += 1
    return {"remoteTcp": remote, "loopbackTcp": loopback, "servicePortTcp": service,
            "udpBindings": udp}


def observe(args):
    with ExitStack() as resources:
        listeners = resources.enter_context(selectors.DefaultSelector())
        if args.canary:
            for family, address in [(socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")]:
                listener = resources.enter_context(socket.socket(family, socket.SOCK_STREAM))
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                listener.bind((address, args.port))
                listener.listen(8)
                listener.settimeout(2)
                # Prove that both listening addresses accept a direct connection.
                with socket.create_connection((address, args.port), timeout=2):
                    accepted, _ = listener.accept()
                    accepted.close()
                listener.setblocking(False)
                listeners.register(listener, selectors.EVENT_READ)
        summary = {"samples": 0, "maxRemoteTcp": 0, "maxLoopbackTcp": 0,
                   "maxServicePortTcp": 0, "maxUdpBindings": 0,
                   "canarySelfChecks": len(listeners.get_map()), "canaryAccepts": 0}
        print(json.dumps({"ready": True, "canarySelfChecks": summary["canarySelfChecks"]}), flush=True)
        deadline = time.monotonic() + args.seconds
        while time.monotonic() < deadline:
            counts = sample(args.pid, args.port)
            summary["samples"] += 1
            for name, count in counts.items():
                key = "max" + name[0].upper() + name[1:]
                summary[key] = max(summary[key], count)
            delay = max(0, min(0.5, deadline - time.monotonic()))
            if not listeners.get_map():
                time.sleep(delay)
                continue
            for key, _ in listeners.select(delay):
                connection, _ = key.fileobj.accept()
                connection.close()
                summary["canaryAccepts"] += 1
        print(json.dumps(summary), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pid", type=int)
    parser.add_argument("--port", type=int, default=9847)
    parser.add_argument("--seconds", type=int, default=10)
    parser.add_argument("--canary", action="store_true")
    args = parser.parse_args()
    if os.name != "nt" or args.pid <= 0 or not 1 <= args.seconds <= 240 or not 1 <= args.port <= 65535:
        parser.error("Requires Windows, a positive PID, a valid port and 1–240 seconds")
    observe(args)


if __name__ == "__main__":
    main()
