"""Finds an answer by itself: starts at the root servers and follows referrals down to the right server."""

import asyncio
import random
import secrets
import struct
import time
from dataclasses import replace

from . import DnsError
from .cache import Cache
from .message import (
    AA,
    AAAA,
    CNAME,
    IN,
    MX,
    NOERROR,
    NS,
    NXDOMAIN,
    PTR,
    RD,
    SOA,
    SRV,
    TC,
    A,
    Message,
    Name,
    decode,
    encode,
    show_data,
    type_name,
)

ROOTS = {
    "a": "198.41.0.4", "b": "170.247.170.2", "c": "192.33.4.12", "d": "199.7.91.13", "e": "192.203.230.10",
    "f": "192.5.5.241", "g": "192.112.36.4", "h": "198.97.190.53", "i": "192.36.148.17", "j": "192.58.128.30",
    "k": "193.0.14.129", "l": "199.7.83.42", "m": "202.12.27.33",
}
UDP_SIZE = 1232  # fits in one packet on nearly every network


class _Waiter(asyncio.DatagramProtocol):
    def __init__(self, check):
        self.check = check
        self.reply = asyncio.get_running_loop().create_future()

    def datagram_received(self, data, address):
        # Anyone can send a packet to this port. Only one that fits the question ends the wait.
        try:
            message = decode(data)
        except DnsError:
            return
        if not self.reply.done() and self.check(message):
            self.reply.set_result(message)

    def error_received(self, error):
        if not self.reply.done():
            self.reply.set_exception(error)


def mix_case(name):
    """example.com -> eXaMPle.cOm. Servers copy the question back, so a forged reply must guess the case as well."""
    return Name(bytes(byte ^ 0x20 if chr(byte).isalpha() and byte < 128 and secrets.randbits(1) else byte
                      for byte in label) for label in name)


def tidy(record):
    """Undo mix_case(). Servers copy the odd letters into their answers, and case has no meaning in names anyway."""
    data = record.data
    if record.type in (NS, CNAME, PTR, MX, SRV):
        skip = {MX: 2, SRV: 6}.get(record.type, 0)
        data = data[:skip] + data[skip:].lower()  # the lengths in between are below 64, so no letters
    elif record.type == SOA:
        data = data[:-20].lower() + data[-20:]
    return replace(record, name=Name(label.lower() for label in record.name), data=data)


def cleaned(reply):
    for section in (reply.answers, reply.authority, reply.extra):
        section[:] = map(tidy, section)
    return reply


async def query(server, name, kind, port=53, timeout=2.0, recurse=False, tcp=False):
    """Ask one server one question. Moves to TCP when the answer does not fit in a UDP packet."""
    sent = mix_case(name)
    ask = Message(secrets.randbits(16), RD if recurse else 0, question=(sent, kind, IN), udp_size=UDP_SIZE)

    def fits(reply):
        if reply.id != ask.id or not reply.flags & 0x8000:
            return False
        if reply.question is None:  # some servers leave it out when they report an error
            return reply.code not in (NOERROR, NXDOMAIN)
        return tuple(reply.question[0]) == tuple(sent) and reply.question[1:] == (kind, IN)

    try:
        async with asyncio.timeout(timeout):
            if not tcp:
                # A new socket each time, so the port is random as well.
                transport, waiter = await asyncio.get_running_loop().create_datagram_endpoint(
                    lambda: _Waiter(fits), remote_addr=(server, port))
                try:
                    transport.sendto(encode(ask))
                    reply = await waiter.reply
                finally:
                    transport.close()
                if not reply.flags & TC:
                    return cleaned(reply)
            reader, writer = await asyncio.open_connection(server, port)
            try:
                packet = encode(ask)
                writer.write(struct.pack(">H", len(packet)) + packet)
                size = int.from_bytes(await reader.readexactly(2), "big")
                reply = decode(await reader.readexactly(size))
            finally:
                writer.close()
    except TimeoutError as error:
        raise DnsError(f"{server} did not answer") from error
    except (OSError, asyncio.IncompleteReadError) as error:
        raise DnsError(f"{server}: {error}") from error
    if not fits(reply):
        raise DnsError(f"{server} answered another question")
    return cleaned(reply)


class Resolver:
    def __init__(self, roots=None, port=53, cache=None, trace=None, timeout=2.0):
        self.roots = list(roots or ROOTS.values())
        self.port = port
        self.cache = cache if cache is not None else Cache()
        self.trace = trace or (lambda line: None)
        self.timeout = timeout
        self.speed = {}  # seconds each server took lately, so the fast ones are asked first

    async def resolve(self, name, kind):
        """Returns (code, records). Aliases come first, in the order they were followed."""
        return await self._resolve(name, kind, _Budget())

    async def _resolve(self, name, kind, budget):
        chain, seen = [], set()
        while True:
            known = self.cache.get(name, kind)
            if known is None and kind != CNAME:
                alias = self.cache.get(name, CNAME)
                known = alias if alias and alias[1] else None
            if known is None:
                known = await self._ask_down(name, kind, budget)
            else:
                self.trace(f"{name} {type_name(kind)} is in the cache")
            code, records = known
            chain += records
            if not records or records[0].type != CNAME or kind == CNAME:
                return code, chain
            seen.add(name)
            name = records[0].target
            if name in seen or len(seen) > 12:
                raise DnsError(f"{name} is an alias that leads back to itself")

    def _closest(self, name):
        """The deepest zone on the way to `name` whose servers are already known."""
        zone = name
        while zone:
            found = self.cache.get(zone, NS)
            hosts = [record.target for record in found[1]] if found else []
            # Servers named inside their own zone are only useful while we still know an address of theirs.
            if any(not host.is_under(zone) or self.cache.get(host, A) for host in hosts):
                return zone, hosts
            zone = zone.parent
        return Name(), None

    async def _addresses(self, zone, hosts, budget):
        """Addresses of a zone's servers, best known ones first."""
        if hosts is None:
            ready = self.roots
        else:
            ready = [show_data(record.type, record.data) for host in hosts
                     for found in [self.cache.get(host, A)] if found for record in found[1] if record.type == A]
        for address in sorted(ready, key=lambda item: self.speed.get(item, random.uniform(0, 0.05))):
            yield address
        for host in hosts or ():
            if self.cache.get(host, A) is None and not host.is_under(zone):
                try:
                    _, records = await self._resolve(host, A, budget.deeper())
                except DnsError as error:
                    self.trace(f"cannot find {host}: {error}")
                    continue
                for record in records:
                    if record.type == A:
                        yield show_data(A, record.data)

    async def _ask_down(self, name, kind, budget):
        zone, hosts = self._closest(name)
        if kind == 43 and zone == name and zone:  # the DS record of a zone is kept by its parent
            zone, hosts = self._closest(name.parent)
        while True:
            reply, problem = None, "no server has a known address"
            async for address in self._addresses(zone, hosts, budget):
                budget.spend()
                started = time.monotonic()
                try:
                    reply = await query(address, name, kind, self.port, self.timeout)
                except DnsError as error:
                    self.speed[address] = 10.0
                    problem = str(error)
                    self.trace(f"{zone}: {problem}")
                    continue
                took = time.monotonic() - started
                self.speed[address] = 0.7 * self.speed.get(address, took) + 0.3 * took
                step = self._understand(reply, name, kind, zone)
                self.trace(f"{zone} server {address} [{took * 1000:.0f} ms]: {describe(step, reply)}")
                if step is None:
                    problem = f"{address} gave no useful answer"
                    if reply.code in (NOERROR, NXDOMAIN) and not reply.flags & AA:
                        problem = (f"{address} answered without authority. If every server does, this network "
                                   "redirects DNS, and only --server or --forward will work")
                    reply = None
                    continue
                break
            if reply is None:
                raise DnsError(f"no server of {zone} could answer for {name}: {problem}")
            if step[0] == "answer":
                return step[1:]
            _, zone, hosts = step

    def _understand(self, reply, name, kind, zone):
        """Sort a reply into an answer or a referral, and remember what this server is allowed to tell us.

        A server for `zone` may only speak about names under that zone. Otherwise any server could plant false
        addresses for other people's names in the cache.
        """
        if reply.code not in (NOERROR, NXDOMAIN):
            return None
        for section in (reply.answers, reply.authority, reply.extra):
            section[:] = [record for record in section if record.klass == IN and record.name.is_under(zone)]
        found = [record for record in reply.answers if record.name == name and record.type == kind]
        alias = [record for record in reply.answers if record.name == name and record.type == CNAME][:1]
        referral = any(record.type == NS for record in reply.authority) and not found and not alias
        if not reply.flags & AA and (reply.code == NXDOMAIN or not referral):
            return None  # the owner of a zone always sets AA, so this came from something in between
        if found or alias:
            records = found or alias
            self.cache.put(name, records[0].type, records)
            return "answer", NOERROR, records
        soa = [record for record in reply.authority if record.type == SOA and name.is_under(record.name)]
        if reply.code == NXDOMAIN or soa or not referral:
            if soa:
                self.cache.put(name, kind, [], reply.code, min(soa[0].ttl, int.from_bytes(soa[0].data[-4:], "big")))
            return "answer", reply.code, []
        servers = [record for record in reply.authority if record.type == NS]
        below = servers[0].name if servers else None
        # A referral must lead closer to the name. This is what guarantees that the walk ends.
        if below is None or not name.is_under(below) or len(below) <= len(zone):
            return None
        servers = [record for record in servers if record.name == below]
        self.cache.put(below, NS, servers)
        hosts = [record.target for record in servers]
        for host in hosts:
            for number in (A, AAAA):
                glue = [record for record in reply.extra if record.name == host and record.type == number]
                if glue and self.cache.get(host, number) is None:
                    self.cache.put(host, number, glue)
        return "referral", below, hosts


class _Budget:
    """Limits the work one question can cause, however strangely the servers behave."""

    def __init__(self, queries=60, depth=6):
        self.left = [queries]  # shared with the deeper ones
        self.depth = depth

    def spend(self):
        self.left[0] -= 1
        if self.left[0] < 0:
            raise DnsError("gave up, this name needs too many questions")

    def deeper(self):
        if not self.depth:
            raise DnsError("gave up, the name servers depend on each other")
        below = _Budget(depth=self.depth - 1)
        below.left = self.left
        return below


def describe(step, reply):
    if step is None:
        return f"no useful answer (code {reply.code})"
    if step[0] == "referral":
        return f"ask the servers of {step[1]} ({', '.join(str(host) for host in step[2][:2])}, ...)"
    if step[2]:
        return ", ".join(f"{type_name(record.type)} {show_data(record.type, record.data)}" for record in step[2][:4])
    return "this name does not exist" if step[1] == NXDOMAIN else "the name exists but has no such record"

