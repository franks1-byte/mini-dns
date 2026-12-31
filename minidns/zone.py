"""Zone files, and answering questions from them the way an authoritative server does."""

from pathlib import Path

from . import DnsError
from .message import (
    AA,
    AAAA,
    ANY,
    CNAME,
    IN,
    MX,
    NS,
    NXDOMAIN,
    SOA,
    SRV,
    A,
    Message,
    Name,
    Record,
    parse_data,
    parse_ttl,
    type_number,
)


def _lines(text):
    """Split into entries of (line number, starts with a space, words). Parentheses join lines."""
    words, depth, first, indented = [], 0, 1, False
    for number, line in enumerate(text.splitlines(), 1):
        if not depth:
            words, first, indented = [], number, line[:1] in (" ", "\t")
        pos = 0
        while pos < len(line):
            char = line[pos]
            if char in " \t":
                pos += 1
            elif char == ";":
                break
            elif char in "()":
                depth += 1 if char == "(" else -1
                if depth < 0:
                    raise DnsError(f"line {number}: ) without (")
                pos += 1
            else:
                quoted = char == '"'
                start = pos = pos + quoted
                while pos < len(line) and (line[pos] != '"' if quoted else line[pos] not in ' \t;()"'):
                    pos += 2 if line[pos] == "\\" else 1
                if quoted and pos >= len(line):
                    raise DnsError(f"line {number}: text without a closing quote")
                words.append((line[start:pos], quoted))
                pos += quoted
        if not depth and words:
            yield first, indented, words
    if depth:
        raise DnsError(f"line {first}: ( without )")


class Zone:
    def __init__(self, origin, records):
        self.origin = origin
        self.nodes = {}
        for record in records:
            if not record.name.is_under(origin):
                raise DnsError(f"{record.name} is outside the zone {origin}")
            sets = self.nodes.setdefault(record.name, {})
            same = sets.setdefault(record.type, [])
            if record.data not in [other.data for other in same]:
                # All records of one name and type share a TTL (RFC 2181). The first one decides.
                same.append(record.with_ttl(same[0].ttl) if same else record)
        for name, sets in self.nodes.items():
            if CNAME in sets and (len(sets) > 1 or len(sets[CNAME]) > 1):
                raise DnsError(f"{name} has a CNAME, so it cannot have other records")
        if len(self.nodes.get(origin, {}).get(SOA, [])) != 1:
            raise DnsError(f"zone {origin} needs exactly one SOA record")
        self.soa = self.nodes[origin][SOA][0]
        # Names in between exist too: a.b.example makes b.example an existing, empty name.
        for name in list(self.nodes):
            while len(name) > len(origin):
                name = name.parent
                self.nodes.setdefault(name, {})

    @classmethod
    def load(cls, path, origin=None):
        try:
            text = Path(path).read_text(encoding="utf-8-sig")
        except UnicodeDecodeError as error:
            raise DnsError(f"{path} is not a text file") from error
        return cls.parse(text, origin or Path(path).name.removesuffix(".zone"))

    @classmethod
    def parse(cls, text, origin):
        zone = origin = Name.parse(str(origin))
        owner, default_ttl, last_ttl, records = None, None, None, []
        for number, indented, words in _lines(text):
            try:
                head = words[0][0].upper()
                if head == "$ORIGIN" and len(words) == 2:
                    origin = Name.parse(words[1][0], origin)
                    continue
                if head == "$TTL" and len(words) == 2:
                    default_ttl = parse_ttl(words[1][0])
                    continue
                if head.startswith("$"):
                    raise DnsError(f"{head} is not supported")
                if not indented:
                    owner = Name.parse(words.pop(0)[0], origin)
                if owner is None:
                    raise DnsError("the first record needs a name")
                ttl = None
                while words:  # TTL and class may come in either order, and both may be missing
                    word = words[0][0]
                    if word.upper() == "IN":
                        words.pop(0)
                    elif ttl is None and word[:1].isdigit():
                        ttl = parse_ttl(words.pop(0)[0])
                    else:
                        break
                if not words:
                    raise DnsError("record without a type")
                kind = type_number(words.pop(0)[0])
                data = parse_data(kind, words, origin)
                if ttl is None:
                    ttl = default_ttl if default_ttl is not None else last_ttl
                if ttl is None and kind == SOA:
                    ttl = int.from_bytes(data[-4:], "big")
                if ttl is None:
                    raise DnsError("no TTL, add a $TTL line at the top")
                last_ttl = ttl
                records.append(Record(owner, kind, ttl, data))
            except DnsError as error:
                raise DnsError(f"line {number}: {error}") from error
        return cls(zone, records)

    def answer(self, name, kind):
        """Fill in a reply. The caller adds the ID and the question."""
        reply = Message(flags=AA)
        seen = set()
        while name.is_under(self.origin):
            cut = self._delegation(name)
            if cut:
                reply.authority += self.nodes[cut][NS]
                if not reply.answers:
                    reply.flags &= ~AA
                self._add_addresses(reply)
                return reply
            sets = self.nodes.get(name)
            if sets is None:
                sets = self._wildcard(name)
            if sets is None:
                reply.code = NXDOMAIN
                break
            if CNAME in sets and kind not in (CNAME, ANY):
                alias = sets[CNAME][0]
                reply.answers.append(alias)
                if name in seen:
                    return reply
                seen.add(name)
                name = alias.target
                continue
            found = [record for number, group in sets.items() if kind in (number, ANY) for record in group]
            reply.answers += found
            if found:
                self._add_addresses(reply)
                return reply
            break
        else:
            return reply  # the alias leads out of this zone, someone else has to answer the rest
        # "Nothing here" comes with the SOA. Its last number says how long that may be remembered.
        reply.authority.append(self.soa.with_ttl(min(self.soa.ttl, int.from_bytes(self.soa.data[-4:], "big"))))
        return reply

    def _delegation(self, name):
        """The highest name between the origin and `name` that was handed over to other servers."""
        for size in range(len(self.origin) + 1, len(name) + 1):
            above = Name(name[len(name) - size:])
            if NS in self.nodes.get(above, {}):
                return above
        return None

    def _wildcard(self, name):
        """*.example answers for names that do not exist. An existing name in between stops the search."""
        above = name.parent
        while above not in self.nodes:
            above = above.parent
        sets = self.nodes.get(Name((b"*", *above)))
        if sets is None:
            return None
        return {kind: [Record(name, kind, r.ttl, r.data, IN) for r in group] for kind, group in sets.items()}

    def _add_addresses(self, reply):
        """Save the client a second question by adding the addresses of the hosts just named."""
        for record in [*reply.answers, *reply.authority]:
            if record.type in (NS, MX, SRV):
                sets = self.nodes.get(record.target, {})
                for extra in sets.get(A, []) + sets.get(AAAA, []):
                    if extra not in reply.extra:
                        reply.extra.append(extra)
