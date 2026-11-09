#!/usr/bin/env python3
"""Capture one interface with bounded synthetic DNS and TCP positive controls."""

import argparse
import ipaddress
import json
import socket
import time
from datetime import datetime, timezone
from pathlib import Path

from scapy.config import conf

conf.verb = 0
from scapy.layers.dns import DNS, DNSQR
from scapy.sendrecv import AsyncSniffer
from scapy.utils import wrpcap


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def socket_family(address):
    return socket.AF_INET6 if address.version == 6 else socket.AF_INET


def send_controls(args):
    result = {}
    query = DNS(id=0x4D32, rd=1, qd=DNSQR(qname=args.dns_control))
    with socket.socket(socket_family(args.dns_server), socket.SOCK_DGRAM) as dns_socket:
        dns_socket.sendto(bytes(query), (str(args.dns_server), 53))
    result["dnsQuerySent"] = True

    with socket.socket(socket_family(args.control_address), socket.SOCK_STREAM) as tcp_socket:
        tcp_socket.settimeout(1)
        try:
            tcp_socket.connect((str(args.control_address), args.control_port))
            result["tcpConnect"] = "connected"
        except OSError as error:
            result["tcpConnect"] = type(error).__name__
    result["sentUtc"] = utc_now()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("--metadata", type=Path, required=True)
    parser.add_argument("--iface", required=True)
    parser.add_argument("--seconds", type=int, default=60)
    parser.add_argument("--dns-server", type=ipaddress.ip_address, required=True)
    parser.add_argument("--control-address", type=ipaddress.ip_address, required=True)
    parser.add_argument("--control-port", type=int, default=19847)
    parser.add_argument("--dns-control", default="mestor-r2-capture-check.invalid")
    args = parser.parse_args()
    if not 5 <= args.seconds <= 600:
        parser.error("capture duration must be between 5 and 600 seconds")
    if not 1 <= args.control_port <= 65535:
        parser.error("invalid TCP control port")
    if args.capture.exists() or args.metadata.exists():
        parser.error("refusing to overwrite an existing capture or metadata file")
    if args.capture == args.metadata:
        parser.error("capture and metadata paths must differ")

    started_epoch = int(time.time())
    started_utc = utc_now()
    sniffer = AsyncSniffer(iface=args.iface, store=True)
    started = time.monotonic()
    sniffer.start()
    time.sleep(1)
    controls = send_controls(args)
    print(json.dumps({"event": "controls_sent", "utc": controls["sentUtc"]}), flush=True)
    time.sleep(max(0, args.seconds - (time.monotonic() - started)))
    packets = sniffer.stop() or []
    ended_epoch = int(time.time())
    ended_utc = utc_now()
    wrpcap(str(args.capture), packets)
    metadata = {
        "interface": args.iface,
        "captureStartedEpoch": started_epoch,
        "captureStartedUtc": started_utc,
        "captureEndedEpoch": ended_epoch,
        "captureEndedUtc": ended_utc,
        "packets": len(packets),
        "dnsControl": args.dns_control,
        "controlAddressVersion": args.control_address.version,
        "controlPort": args.control_port,
        "controls": controls,
    }
    args.metadata.write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"event": "capture_written", "packets": len(packets)}), flush=True)


if __name__ == "__main__":
    raise SystemExit(main())
