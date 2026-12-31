"""A DNS server on UDP and TCP: answers from zone files, blocks names, and looks up everything else."""

import asyncio
import ipaddress
import struct
from pathlib import Path

from . import DnsError
from .message import (
    FORMERR,
    IN,
    NOTIMP,
    NXDOMAIN,
    QR,
    RA,
    RD,
    REFUSED,
    SERVFAIL,
    Message,
    Name,
    decode,
    encode,
    type_name,
)
from .resolver import UDP_SIZE, query

MAX_WAITING = 500
IDLE_LIMIT = 30


def load_blocklist(path):
    """One name per line, or the hosts format "0.0.0.0 ads.example"."""
    names = set()
    for number, line in enumerate(Path(path).read_text(encoding="utf-8-sig").splitlines(), 1):
        words = line.partition("#")[0].split()
        try:
            if words:
                ipaddress.ip_address(words[0])
                words = words[1:]
        except ValueError:
            pass
        try:
            names.update(name for name in map(Name.parse, words) if len(name) > 1)
        except DnsError as error:
            raise DnsError(f"{path} line {number}: {error}") from error
    return names


class Server:
    def __init__(self, zones=(), resolver=None, forward=None, blocked=(), log=None):
        self.zones = {zone.origin: zone for zone in zones}
        self.resolver = resolver
        self.forward = forward  # (host, port) of another resolver to ask instead of the root servers
        self.blocked = set(blocked)
        self.log = log or (lambda line: None)
        self.waiting = set()

    async def start(self, host="127.0.0.1", port=53):
        self.tcp = await asyncio.start_server(self._serve_tcp, host, port)
        self.port = self.tcp.sockets[0].getsockname()[1]
        server = self

        class Udp(asyncio.DatagramProtocol):
            def connection_made(self, transport):
                self.transport = transport

            def datagram_received(self, data, address):
                if len(server.waiting) >= MAX_WAITING:
                    return
                task = asyncio.ensure_future(self.reply(data, address))
                server.waiting.add(task)
                task.add_done_callback(server.waiting.discard)

            async def reply(self, data, address):
                if packet := await server.handle(data, address[0], udp=True):
                    self.transport.sendto(packet, address)

        try:
            self.udp, _ = await asyncio.get_running_loop().create_datagram_endpoint(Udp, local_addr=(host, self.port))
        except OSError:
            self.tcp.close()
            raise
        return self

    def close(self):
        self.tcp.close()
        self.udp.close()
        for task in self.waiting:
            task.cancel()

    async def _serve_tcp(self, reader, writer):
        client = writer.get_extra_info("peername")[0]
        try:
            while True:
                async with asyncio.timeout(IDLE_LIMIT):
                    size = int.from_bytes(await reader.readexactly(2), "big")
                    data = await reader.readexactly(size)
                packet = await self.handle(data, client, udp=False)
                if not packet:
                    break
                writer.write(struct.pack(">H", len(packet)) + packet)
                await writer.drain()
        except (OSError, TimeoutError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()

    async def handle(self, data, client, udp):
        """The reply for one packet, or None when it is better to stay silent."""
        try:
            ask = decode(data)
        except DnsError:
            if len(data) < 12 or data[2] & 0x80:
                return None
            return struct.pack(">6H", int.from_bytes(data[:2], "big"), QR | FORMERR, 0, 0, 0, 0)
        if ask.flags & QR:  # answering an answer could keep two servers busy with each other forever
            return None
        reply = await self._reply(ask, client)
        reply.id, reply.question, reply.opcode = ask.id, ask.question, ask.opcode
        reply.flags |= QR | ask.flags & RD | (RA if self.resolver or self.forward else 0)
        if ask.udp_size is not None:
            reply.udp_size = UDP_SIZE
        limit = max(512, min(ask.udp_size or 512, UDP_SIZE)) if udp else 65535
        return encode(reply, limit)

    async def _reply(self, ask, client):
        if ask.opcode:
            return Message(code=NOTIMP)
        if not ask.question:
            return Message(code=FORMERR)
        name, kind, klass = ask.question
        if klass != IN or 249 <= kind < 255:  # zone transfers and other special requests
            return Message(code=REFUSED)
        above = name
        while True:
            if above in self.blocked:
                self.log(f"{client} {name} {type_name(kind)}: blocked")
                return Message(code=NXDOMAIN)
            if above in self.zones:
                self.log(f"{client} {name} {type_name(kind)}: from zone {above}")
                return self.zones[above].answer(name, kind)
            if not above:
                break
            above = above.parent
        # Looking things up for strangers would let them use this server to flood somebody else.
        if not (self.resolver or self.forward) or not ask.flags & RD or not is_local(client):
            return Message(code=REFUSED)
        try:
            if self.forward:
                answer = await query(self.forward[0], name, kind, self.forward[1], timeout=5, recurse=True)
                reply = Message(code=answer.code & 15, answers=answer.answers, authority=answer.authority)
            else:
                async with asyncio.timeout(15):
                    code, records = await self.resolver.resolve(name, kind)
                reply = Message(code=code, answers=records)
        except (DnsError, TimeoutError) as error:
            self.log(f"{client} {name} {type_name(kind)}: {error or 'took too long'}")
            return Message(code=SERVFAIL)
        self.log(f"{client} {name} {type_name(kind)}: {len(reply.answers)} records")
        return reply


def is_local(client):
    address = ipaddress.ip_address(client.partition("%")[0])
    address = getattr(address, "ipv4_mapped", None) or address
    return address.is_loopback or address.is_private or address.is_link_local
