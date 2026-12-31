"""Packets and zone files are compared with dnspython. The resolver walks through a small internet on 127.0.0.x."""

import asyncio
import os
import random
import socket
import struct
import tempfile
import unittest
from pathlib import Path

from minidns import DnsError
from minidns.cache import Cache
from minidns.message import (
    AA,
    CNAME,
    IN,
    MX,
    NS,
    NXDOMAIN,
    QR,
    RD,
    REFUSED,
    SERVFAIL,
    SOA,
    TC,
    TXT,
    A,
    Message,
    Name,
    Record,
    decode,
    encode,
    parse_data,
    show_data,
    type_number,
)
from minidns.resolver import Resolver, query
from minidns.server import Server, is_local, load_blocklist
from minidns.zone import Zone

try:
    import dns.flags
    import dns.message
    import dns.query
    import dns.rrset
    import dns.zone
except ImportError:
    dns = None

SAMPLE = Path(__file__).parent.parent / "sample" / "campus.test.zone"
name = Name.parse


def record(owner, kind, text, ttl=300):
    number = type_number(kind)
    return Record(name(owner), number, ttl, parse_data(number, [(word, False) for word in text.split()], Name()))


def shown(records):
    return sorted(str(item).replace("\t", " ") for item in records)


class Names(unittest.TestCase):
    def test_written_form(self):
        for text in ("www.example.com.", ".", r"a\.b.example.", r"\000\255.x.", r"with\032space."):
            self.assertEqual(str(name(text)), text)
        self.assertEqual(name("WWW.Example.com"), name("www.example.COM."))
        self.assertEqual(str(name("español.example")), "xn--espaol-zwa.example.")

    def test_rejects(self):
        for text in ("a..b", ".a", "x" * 64, ".".join(["x" * 60] * 5), "a\\25"):
            with self.subTest(text=text[:10]), self.assertRaises(DnsError):
                name(text)


class Packets(unittest.TestCase):
    RECORDS = [  # noqa: RUF012
        ("www.example.com", "A", "192.0.2.1"), ("example.com", "MX", "10 Mail.example.com."),
        ("example.com", "NS", "ns1.example.com."), ("a.example.com", "CNAME", "b.example.net."),
        ("example.com", "TXT", 'hello w\\"orld'), ("example.com", "AAAA", "2001:db8::1"),
        ("_sip._tcp.example.com", "SRV", "1 2 5060 sip.example.com."), ("example.com", "CAA", "0 issue ca.example"),
        ("example.com", "SOA", "ns1.example.com. root.example.com. 1 2 3 4 5"), ("x.example", "TYPE999", "\\# 3 010203"),
    ]

    def message(self):
        records = [record(*item) for item in self.RECORDS]
        return Message(77, QR | AA, question=(name("www.example.com"), A, IN), answers=records[:5],
                       authority=records[5:8], extra=records[8:], udp_size=1232)

    def test_round_trip(self):
        self.assertEqual(decode(encode(self.message())), self.message())

    @unittest.skipUnless(dns, "dnspython is not installed")
    def test_dnspython_reads_our_packets(self):
        ours = self.message()
        theirs = dns.message.from_wire(encode(ours))
        self.assertEqual(theirs.id, 77)
        found = sorted(f"{rrset.name} {rrset.ttl} IN {dns.rdatatype.to_text(rrset.rdtype)} {item}"
                       for section in (theirs.answer, theirs.authority, theirs.additional)
                       for rrset in section for item in rrset)
        self.assertEqual(found, shown(ours.records))

    @unittest.skipUnless(dns, "dnspython is not installed")
    def test_random_messages_from_dnspython(self):
        rng = random.Random(9)
        labels = ["a", "Mail", "x" * 63, "example", "com", "NET", "_tcp"]

        def random_name():
            return ".".join(rng.choices(labels, k=rng.randint(1, 3))) + "."

        make = {
            "A": lambda: f"10.{rng.randrange(256)}.0.1", "NS": random_name, "CNAME": random_name,
            "MX": lambda: f"{rng.randrange(65536)} {random_name()}", "TXT": lambda: '"one" "two words"',
            "SOA": lambda: f"{random_name()} {random_name()} 1 2 3 4 5",
            "SRV": lambda: f"1 2 {rng.randrange(65536)} {random_name()}", "AAAA": lambda: "fe80::1",
        }
        for _ in range(300):
            theirs = dns.message.make_response(dns.message.make_query(random_name(), "A"))
            for section in (theirs.answer, theirs.authority, theirs.additional):
                for _ in range(rng.randrange(6)):
                    kind = rng.choice(list(make))
                    section.append(dns.rrset.from_text(random_name(), rng.randrange(9999), "IN", kind, make[kind]()))
            wire = theirs.to_wire()
            expected = [f"{rrset.name} {rrset.ttl} IN {dns.rdatatype.to_text(rrset.rdtype)} {item}"
                        for section in (theirs.answer, theirs.authority, theirs.additional)
                        for rrset in section for item in rrset]
            ours = decode(wire)
            self.assertEqual(shown(ours.records), sorted(expected))
            self.assertEqual(dns.message.from_wire(encode(ours)), dns.message.from_wire(wire))

    def test_damaged_packets_never_crash_or_hang(self):
        good = encode(self.message())
        rng = random.Random(4)
        for _ in range(20_000):
            raw = bytearray(good[:rng.randint(1, len(good))] if rng.random() < 0.3 else good)
            for _ in range(rng.randint(1, 5)):
                raw[rng.randrange(len(raw))] = rng.choice([0, 0xC0, 0xFF, rng.randrange(256)])
            try:
                encode(decode(bytes(raw)))
            except DnsError:
                pass

    def test_pointer_loop(self):
        head = struct.pack(">6H", 1, 0, 1, 0, 0, 0)
        for loop in (b"\xc0\x0c", b"\x01a\xc0\x0c", b"\xc0\x0e\xc0\x0c"):
            with self.assertRaises(DnsError):
                decode(head + loop + b"\0\1\0\1")

    def test_too_big_for_udp(self):
        many = Message(1, QR, question=(name("x.example"), A, IN),
                       answers=[record("x.example", "A", f"10.0.{i // 256}.{i % 256}") for i in range(100)])
        packet = encode(many, 512)
        self.assertLessEqual(len(packet), 512)
        small = decode(packet)
        self.assertTrue(small.flags & TC)
        self.assertEqual(small.answers, many.answers[:len(small.answers)])


class Zones(unittest.TestCase):
    def setUp(self):
        self.zone = Zone.load(SAMPLE)

    def ask(self, text, kind="A"):
        return self.zone.answer(name(text), type_number(kind))

    @unittest.skipUnless(dns, "dnspython is not installed")
    def test_same_records_as_dnspython(self):
        theirs = dns.zone.from_text(SAMPLE.read_text(), "campus.test", relativize=False)
        expected = sorted(f"{owner} {ttl} IN {dns.rdatatype.to_text(item.rdtype)} {item}"
                          for owner, ttl, item in theirs.iterate_rdatas())
        self.assertEqual(shown(r for sets in self.zone.nodes.values() for group in sets.values() for r in group), expected)

    def test_alias_is_followed(self):
        self.assertEqual([r.type for r in self.ask("portal.campus.test").answers], [CNAME, A])

    def test_missing_name_and_missing_type(self):
        missing, empty = self.ask("nobody.campus.test"), self.ask("library.campus.test", "AAAA")
        self.assertEqual((missing.code, empty.code), (NXDOMAIN, 0))
        for reply in (missing, empty):
            self.assertEqual([(r.type, r.ttl) for r in reply.authority], [(SOA, 300)])

    def test_name_with_only_names_below_it_exists(self):
        self.assertEqual(self.ask("_tcp.campus.test").code, 0)

    def test_wildcard(self):
        self.assertEqual(show_data(A, self.ask("anything.lab.campus.test").answers[0].data), "10.0.2.1")
        self.assertEqual(show_data(A, self.ask("pc7.lab.campus.test").answers[0].data), "10.0.2.7")
        self.assertEqual(self.ask("x.pc7.lab.campus.test").code, NXDOMAIN)

    def test_referral(self):
        reply = self.ask("room1.dorm.campus.test")
        self.assertFalse(reply.flags & AA)
        self.assertEqual([r.type for r in reply.authority], [NS])
        self.assertEqual(shown(reply.extra), ["ns.dorm.campus.test. 3600 IN A 10.0.9.2"])

    def test_errors_name_the_line(self):
        soa = "$TTL 60\n@ SOA ns root 1 2 3 4 5\n"
        for text, problem in (("a A 1.2.3", "line 3"), ("a FOO x", "line 3"), ("a TXT \"open", "line 3"),
                              ("a MX 10", "line 3"), ("a A (1.2.3.4", "line 3"), ("a.other. A 1.2.3.4", "outside"),
                              ("a CNAME b\na A 1.2.3.4", "CNAME"), ("$INCLUDE /etc/passwd", "not supported")):
            with self.subTest(text=text), self.assertRaisesRegex(DnsError, problem):
                Zone.parse(soa + text, "example.com")


class Caching(unittest.TestCase):
    def test_time_and_size(self):
        now = [0]
        cache = Cache(size=2, clock=lambda: now[0])
        cache.put(name("a.b"), A, [record("a.b", "A", "1.1.1.1", 100)])
        now[0] = 40
        self.assertEqual(cache.get(name("A.B"), A)[1][0].ttl, 60)
        now[0] = 100
        self.assertIsNone(cache.get(name("a.b"), A))
        for label in "xyz":
            cache.put(name(label), A, [record(label, "A", "1.1.1.1", 100)])
        self.assertIsNone(cache.get(name("x"), A))
        self.assertIsNotNone(cache.get(name("z"), A))


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


SOA_LINE = "$TTL 300\n@ SOA ns root 1 2 3 4 60\n"


class SmallInternet(unittest.IsolatedAsyncioTestCase):
    """The root, .test and .org on their own addresses, each only knowing its own zone."""

    async def asyncSetUp(self):
        self.port = free_port()
        self.servers = {}
        await self.host("127.0.0.11", ".", "@ NS a.root\na.root A 127.0.0.11\ntest NS ns.test\nns.test A 127.0.0.12\n"
                                           "org NS ns.org\nns.org A 127.0.0.13")
        await self.host("127.0.0.12", "test", "shop NS ns1.shop\nns1.shop A 127.0.0.14\n"
                                              "away NS ns.helper.org.\nlame NS ns.lame\nns.lame A 127.0.0.13\n"
                                              "loop1 NS ns.loop2\nloop2 NS ns.loop1\ndead NS ns.dead\n"
                                              "dead NS ns1.shop\nns.dead A 127.0.0.99")
        await self.host("127.0.0.13", "org", "helper NS ns.helper\nns.helper A 127.0.0.14")
        await self.host("127.0.0.14", "shop.test", "www A 10.0.0.1\nimg CNAME www.away.test.\nr1 CNAME r2\nr2 CNAME r1\n"
                                                   + "\n".join(f"big A 10.1.0.{i}" for i in range(200)))
        await self.host("127.0.0.14", "away.test", "www A 10.0.0.2")
        await self.host("127.0.0.14", "helper.org", "ns A 127.0.0.14")
        await self.host("127.0.0.14", "dead.test", "www A 10.0.0.3")
        self.steps = []
        self.resolver = Resolver(["127.0.0.11"], self.port, trace=self.steps.append, timeout=0.5)

    async def host(self, address, origin, text):
        zone = Zone.parse(SOA_LINE + text, origin)
        if address in self.servers:
            self.servers[address].zones[zone.origin] = zone
        else:
            self.servers[address] = await Server([zone]).start(address, self.port)

    async def asyncTearDown(self):
        for server in self.servers.values():
            server.close()

    async def find(self, text, kind=A):
        code, records = await self.resolver.resolve(name(text), kind)
        return code, [show_data(r.type, r.data) for r in records]

    async def test_walks_down_and_remembers(self):
        self.assertEqual(await self.find("www.shop.test"), (0, ["10.0.0.1"]))
        self.assertEqual(len(self.steps), 3)
        self.steps.clear()
        self.assertEqual(await self.find("nothing.shop.test"), (NXDOMAIN, []))
        self.assertEqual(len(self.steps), 1, "the servers of shop.test were known already")
        self.steps.clear()
        self.assertEqual(await self.find("nothing.shop.test"), (NXDOMAIN, []))
        self.assertIn("cache", self.steps[0])

    async def test_alias_into_a_zone_whose_server_must_be_looked_up_first(self):
        self.assertEqual(await self.find("img.shop.test"), (0, ["www.away.test.", "10.0.0.2"]))
        _, records = await self.resolver.resolve(name("img.shop.test"), A)
        self.assertEqual(shown(records)[0].split()[0], "img.shop.test.", "the mixed case is not shown")

    async def test_answer_too_big_for_udp(self):
        code, records = await self.find("big.shop.test")
        self.assertEqual((code, len(records)), (0, 200))

    async def test_dead_server_is_skipped(self):
        self.assertEqual(await self.find("www.dead.test"), (0, ["10.0.0.3"]))

    async def test_gives_up(self):
        for text in ("r1.shop.test", "www.lame.test", "www.loop1.test"):
            with self.subTest(name=text), self.assertRaises(DnsError):
                await self.find(text)

    async def test_ignores_what_a_server_may_not_say(self):
        """The servers of shop.test add a false address for www.away.test to their answers."""
        real = self.servers["127.0.0.14"].zones[name("shop.test")]
        answer = real.answer

        def poisoned(asked, kind):
            reply = answer(asked, kind)
            reply.answers.append(record("www.away.test", "A", "6.6.6.6"))
            reply.authority.append(record("test", "NS", "evil.shop.test."))
            reply.extra.append(record("ns.org", "A", "6.6.6.6"))
            return reply

        real.answer = poisoned
        self.assertEqual(await self.find("www.shop.test"), (0, ["10.0.0.1"]))
        self.assertEqual(await self.find("www.away.test"), (0, ["10.0.0.2"]))

    async def test_forged_replies_are_ignored(self):
        """An attacker answers first but does not know the ID or the letter case of the question."""
        class Forger(asyncio.DatagramProtocol):
            def connection_made(self, transport):
                self.transport = transport

            def datagram_received(self, data, address):
                ask = decode(data)
                lie = [record("www.shop.test", "A", "6.6.6.6")]
                wrong_id = Message(ask.id ^ 1, QR | AA, question=ask.question, answers=lie)
                lower = name(str(ask.question[0]).lower())
                wrong_case = Message(ask.id, QR | AA, question=(lower, A, IN), answers=lie)
                truth = Message(ask.id, QR | AA, question=ask.question, answers=[record("www.shop.test", "A", "10.0.0.1")])
                for packet in (b"noise", encode(wrong_id), encode(wrong_case), encode(truth)):
                    self.transport.sendto(packet, address)

        transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(Forger, ("127.0.0.15", self.port))
        self.addCleanup(transport.close)
        reply = await query("127.0.0.15", name("www.shop.test"), A, self.port)
        self.assertEqual(show_data(A, reply.answers[0].data), "10.0.0.1")

    async def test_network_that_redirects_dns(self):
        """Some networks answer every DNS packet themselves. That is not the root server speaking."""
        class Interceptor(Server):
            async def _reply(self, ask, client):
                return Message(code=NXDOMAIN)

        server = await Interceptor().start("127.0.0.16", self.port)
        self.addCleanup(server.close)
        with self.assertRaisesRegex(DnsError, "redirects DNS"):
            await Resolver(["127.0.0.16"], self.port).resolve(name("www.shop.test"), A)

    async def test_server_in_front_of_the_resolver(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "block.txt")
            path.write_text("# ads\n0.0.0.0 away.test tracker.example\nads.example\n")
            blocked = load_blocklist(path)
        front = await Server([Zone.load(SAMPLE)], self.resolver, blocked=blocked).start("127.0.0.1", 0)
        self.addCleanup(front.close)

        async def ask(text, kind=A):
            return await query("127.0.0.1", name(text), kind, front.port, 5, recurse=True)

        self.assertEqual(len((await ask("www.shop.test")).answers), 1)
        self.assertEqual((await ask("www.away.test")).code, NXDOMAIN)
        self.assertEqual((await ask("campus.test", MX)).extra[0].name, name("mail.campus.test"))
        self.assertEqual((await ask("www.lame.test")).code, SERVFAIL)
        chained = await Server(forward=("127.0.0.1", front.port)).start("127.0.0.1", 0)
        self.addCleanup(chained.close)
        reply = await query("127.0.0.1", name("big.shop.test"), A, chained.port, 5, recurse=True)
        self.assertEqual(len(reply.answers), 200)

    async def test_strangers_get_no_lookups(self):
        server = Server([Zone.load(SAMPLE)], self.resolver)
        for text, client, code in (("www.shop.test", "8.8.8.8", REFUSED), ("campus.test", "8.8.8.8", 0),
                                   ("www.shop.test", "192.168.1.5", 0)):
            ask = Message(1, RD, question=(name(text), A, IN))
            self.assertEqual(decode(await server.handle(encode(ask), client, udp=True)).code, code)
        self.assertTrue(is_local("::ffff:127.0.0.1"))

    @unittest.skipUnless(dns, "dnspython is not installed")
    async def test_dnspython_as_the_client(self):
        def compare():
            theirs = dns.zone.from_text(SAMPLE.read_text(), "campus.test", relativize=False)
            for ask in (dns.query.udp, dns.query.tcp):
                for owner, group in theirs.iterate_rdatasets():
                    if owner.to_text().count("dorm") or owner.is_wild():
                        continue
                    question = dns.message.make_query(owner, group.rdtype, use_edns=0, payload=1232)
                    reply = ask(question, "127.0.0.1", 5, front.port)
                    self.assertEqual(reply.answer[0].to_rdataset(), group)
                    self.assertTrue(reply.flags & dns.flags.AA)

        front = await Server([Zone.load(SAMPLE)]).start("127.0.0.1", 0)
        self.addCleanup(front.close)
        await asyncio.to_thread(compare)


@unittest.skipUnless(os.environ.get("MINIDNS_LIVE"), "set MINIDNS_LIVE=1 to ask the real internet")
class RealInternet(unittest.IsolatedAsyncioTestCase):
    async def test_from_the_real_root(self):
        resolver = Resolver(trace=print)
        for text, kind, expected in (("a.root-servers.net", A, "198.41.0.4"), ("dns.google", A, "8.8.8.8"),
                                     ("one.one.one.one", A, "1.1.1.1"), ("8.8.8.8.in-addr.arpa", 12, "dns.google.")):
            with self.subTest(name=text):
                _, records = await resolver.resolve(name(text), kind)
                self.assertIn(expected, [show_data(r.type, r.data) for r in records])
        for text, kind in (("www.wikipedia.org", A), ("github.com", MX), ("example.com", TXT), ("www.microsoft.com", A)):
            with self.subTest(name=text):
                code, records = await resolver.resolve(name(text), kind)
                self.assertEqual(code, 0)
                self.assertTrue(records)
        code, _ = await resolver.resolve(name("this-name-does-not-exist-48151623.com"), A)
        self.assertEqual(code, NXDOMAIN)


if __name__ == "__main__":
    unittest.main()
