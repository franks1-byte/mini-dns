"""The command line."""

import argparse
import asyncio
import ipaddress
import sys
import time

from . import DnsError
from .message import CODES, NOERROR, PTR, Name, reverse_name, type_number
from .resolver import Resolver, query
from .server import Server, load_blocklist
from .zone import Zone


def address(value):
    """host, host:port or [ipv6]:port"""
    host, port = value, "53"
    if value.count(":") == 1 or value.startswith("["):
        host, _, port = value.rpartition(":") if not value.endswith("]") else (value, "", "53")
    try:
        ipaddress.ip_address(host.strip("[]"))
        if not port.isdigit() or not 0 < int(port) < 65536:
            raise ValueError
    except ValueError:
        raise argparse.ArgumentTypeError(f"{value!r} is not an IP address with an optional :port") from None
    return host.strip("[]"), int(port)


def question(args):
    try:
        ip = ipaddress.ip_address(args.name)
    except ValueError:
        return Name.parse(args.name), type_number(args.type or "A")
    return reverse_name(ip), type_number(args.type) if args.type else PTR


async def lookup(args):
    name, kind = question(args)
    started = time.monotonic()
    if args.server:
        reply = await query(args.server[0], name, kind, args.server[1], timeout=5, recurse=True, tcp=args.tcp)
        code, records = reply.code, reply.answers
    else:
        resolver = Resolver(trace=print if args.trace else None)
        code, records = await resolver.resolve(name, kind)
    if args.trace and not args.server:
        print()
    for record in records:
        print(record)
    if code != NOERROR:
        sys.exit(f"{name} does not exist" if code == 3 else f"The server reports {CODES[code] if code < 6 else code}")
    if not records:
        print(f"{name} exists but has no {args.type or 'A'} record")
    print(f"\n{(time.monotonic() - started) * 1000:.0f} ms")


async def serve(args):
    zones = [load_zone(entry) for entry in args.zone]
    blocked = set().union(*map(load_blocklist, args.block))
    resolver = None if args.no_lookup or args.forward else Resolver()
    server = Server(zones, resolver, args.forward, blocked, print if args.verbose else None)
    await server.start(*args.listen)
    print(f"Listening on {args.listen[0]} port {server.port}, UDP and TCP")
    for zone in zones:
        print(f"zone {zone.origin} with {sum(len(group) for sets in zone.nodes.values() for group in sets.values())} records")
    if blocked:
        print(f"{len(blocked)} blocked names")
    await asyncio.Event().wait()


def load_zone(entry):
    origin, separator, path = entry.partition("=")
    return Zone.load(path, origin) if separator else Zone.load(entry)


def check(args):
    zone = load_zone(args.zone)
    for sets in zone.nodes.values():
        for group in sets.values():
            for record in group:
                print(record)


def parser():
    top = argparse.ArgumentParser(prog="minidns", description="DNS from the packet up.")
    commands = top.add_subparsers(dest="command", required=True)

    command = commands.add_parser("lookup", help="find the records of a name, or the name of an IP address")
    command.add_argument("name")
    command.add_argument("type", nargs="?", help="A, AAAA, MX, TXT, NS, ... (default A)")
    command.add_argument("--trace", action="store_true", help="show every step from the root servers down")
    command.add_argument("--server", type=address, help="ask this server instead of starting at the root")
    command.add_argument("--tcp", action="store_true", help="with --server: use TCP")

    command = commands.add_parser("serve", help="run a DNS server")
    command.add_argument("--listen", type=address, default=("127.0.0.1", 53), help="default 127.0.0.1:53")
    command.add_argument("--zone", action="append", default=[], help="zone file: example.com.zone or example.com=file")
    command.add_argument("--block", action="append", default=[], help="file with names to block")
    command.add_argument("--forward", type=address, help="ask this resolver instead of the root servers")
    command.add_argument("--no-lookup", action="store_true", help="only answer from zone files")
    command.add_argument("-v", "--verbose", action="store_true", help="print every question")

    command = commands.add_parser("check", help="read a zone file and print its records")
    command.add_argument("zone")
    return top


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.command == "check":
            check(args)
        else:
            asyncio.run(lookup(args) if args.command == "lookup" else serve(args))
    except KeyboardInterrupt:
        print("\nStopped")
    except (DnsError, OSError) as error:
        sys.exit(f"minidns: {error}")
