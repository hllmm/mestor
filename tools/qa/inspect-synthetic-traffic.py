#!/usr/bin/env python3
"""Summarize an isolated emulator PCAP without emitting names or addresses."""

import argparse
from collections import Counter
import ipaddress
import json
from pathlib import Path

from scapy.config import conf

conf.verb = 0
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether  # Register the Ethernet capture link type.
from scapy.utils import PcapReader


def relay_endpoints(path):
    endpoints = set()
    if path is None:
        return endpoints
    for line in path.read_text(encoding="ascii").splitlines():
        if line.startswith("r "):
            address, or_port, directory_port = line.split()[-3:]
            endpoints.add((ipaddress.ip_address(address), int(or_port)))
            if int(directory_port):
                endpoints.add((ipaddress.ip_address(address), int(directory_port)))
        elif line.startswith("a "):
            address, port = line[2:].rsplit(":", 1)
            endpoints.add((ipaddress.ip_address(address.strip("[]")), int(port)))
    if not endpoints:
        raise ValueError("relay consensus contains no endpoint")
    return endpoints


def query_names(packet):
    transport = packet.getlayer(UDP) or packet.getlayer(TCP)
    if transport is None or transport.dport != 53 or DNS not in packet:
        return
    dns = packet[DNS]
    if dns.qr or dns.qd is None:
        return
    questions = dns.qd if isinstance(dns.qd, list) else [dns.qd]
    for question in questions:
        if isinstance(question, DNSQR):
            yield bytes(question.qname).lower().rstrip(b".")


def inspect(args):
    relays = relay_endpoints(args.consensus)
    counts = Counter()
    relay_connections = set()
    other_connections = set()
    with PcapReader(str(args.capture)) as capture:
        for packet in capture:
            if args.start is not None and packet.time < args.start:
                continue
            if args.end is not None and packet.time >= args.end:
                continue
            counts["packets"] += 1
            network = packet.getlayer(IP) or packet.getlayer(IPv6)
            if network is None or ipaddress.ip_address(network.src) not in args.client:
                continue
            counts["clientPackets"] += 1
            for name in query_names(packet):
                counts["dnsQuestions"] += 1
                counts["dnsControlQuestions"] += name == args.dns_control
                counts["onionDnsQuestions"] += name == b"onion" or name.endswith(b".onion")

            if TCP not in packet:
                continue
            tcp = packet[TCP]
            if tcp.flags & 0x12 != 0x02:
                continue
            address = ipaddress.ip_address(network.dst)
            endpoint = (address, tcp.dport)
            counts["clientTcpSyns"] += 1
            if tcp.dport == args.control_port and address == args.control_address:
                counts["tcpControlSyns"] += 1
                continue
            if tcp.dport == args.service_port:
                counts["servicePortSyns"] += 1
            if endpoint in relays:
                counts["relaySyns"] += 1
                relay_connections.add(endpoint)
            else:
                counts["unclassifiedSyns"] += 1
                other_connections.add(endpoint)

    result = {name: counts[name] for name in (
        "packets", "clientPackets", "clientTcpSyns", "dnsQuestions",
        "dnsControlQuestions", "onionDnsQuestions", "tcpControlSyns",
        "servicePortSyns", "relaySyns", "unclassifiedSyns",
    )}
    result.update({
        "distinctRelayEndpoints": len(relay_connections),
        "distinctUnclassifiedEndpoints": len(other_connections),
    })
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("--client", type=ipaddress.ip_address, action="append", required=True)
    parser.add_argument("--consensus", type=Path)
    parser.add_argument("--start", type=int, help="inclusive UTC Unix seconds")
    parser.add_argument("--end", type=int, help="exclusive UTC Unix seconds")
    parser.add_argument("--service-port", type=int, default=9847)
    parser.add_argument("--control-port", type=int, default=19847)
    parser.add_argument("--control-address", type=ipaddress.ip_address, default="10.0.2.2")
    parser.add_argument("--dns-control", default="mestor-r2-capture-check.invalid")
    parser.add_argument("--require-controls", action="store_true")
    args = parser.parse_args()
    if args.start is not None and args.end is not None and args.start >= args.end:
        parser.error("capture start must precede end")
    if not (1 <= args.service_port <= 65535 and 1 <= args.control_port <= 65535):
        parser.error("invalid TCP port")
    args.dns_control = args.dns_control.lower().rstrip(".").encode("ascii")
    report = inspect(args)
    print(json.dumps(report, indent=2))
    if report["clientPackets"] == 0 or report["onionDnsQuestions"] or report["servicePortSyns"]:
        return 1
    if args.require_controls and not (report["dnsControlQuestions"] and report["tcpControlSyns"]):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
