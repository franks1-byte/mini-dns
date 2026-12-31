"""DNS messages as bytes: names with compression pointers, questions, and resource records."""

import base64
import binascii
import ipaddress
import struct
from dataclasses import dataclass, field, replace

from . import DnsError

TYPES = {
    "A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "HINFO": 13, "MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33,
    "DS": 43, "RRSIG": 46, "NSEC": 47, "DNSKEY": 48, "TLSA": 52, "SVCB": 64, "HTTPS": 65, "ANY": 255, "CAA": 257,
}
TYPE_NAMES = {number: name for name, number in TYPES.items()}
A, NS, CNAME, SOA, PTR, MX, TXT, AAAA, SRV, CAA, OPT, ANY = 1, 2, 5, 6, 12, 15, 16, 28, 33, 257, 41, 255
IN = 1

NOERROR, FORMERR, SERVFAIL, NXDOMAIN, NOTIMP, REFUSED = range(6)
CODES = ("NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED")

QR, AA, TC, RD, RA, AD, CD = 0x8000, 0x0400, 0x0200, 0x0100, 0x0080, 0x0020, 0x0010


class Name(tuple):
    """A domain name as a tuple of labels. Upper and lower case are kept, but compare as equal."""

    __slots__ = ()

    @classmethod
    def parse(cls, text, origin=None):
        """Read the written form: "www.example.com", with \\. and \\065 escapes."""
        if text == "@" and origin is not None:
            return origin
        if text in (".", ""):
            return cls()
        labels, label, pos = [], bytearray(), 0
        while pos < len(text):
            char = text[pos]
            if char == "\\":
                digits = text[pos + 1:pos + 4]
                if len(digits) == 3 and digits.isascii() and digits.isdigit() and int(digits) < 256:
                    label.append(int(digits))
                    pos += 4
                elif pos + 1 < len(text) and not text[pos + 1].isdigit():
                    label += text[pos + 1].encode()
                    pos += 2
                else:
                    raise DnsError(f"bad escape in name {text!r}")
                continue
            if char == ".":
                labels.append(bytes(label))
                label.clear()
            else:
                label += char.encode()
            pos += 1
        absolute = not label
        if label:
            labels.append(bytes(label))
        if any(raw != raw.decode("latin-1").encode("ascii", "replace") for raw in labels) and "\\" not in text:
            try:  # names such as "español.example" travel in their xn-- form
                return cls.parse(text.encode("idna").decode(), origin)
            except UnicodeError as error:
                raise DnsError(f"{text!r} is not a domain name") from error
        name = cls(labels)
        if origin is not None and not absolute:
            name = cls(name + origin)
        name.validate()
        return name

    def validate(self):
        if any(not 0 < len(label) < 64 for label in self) or sum(len(label) + 1 for label in self) > 254:
            raise DnsError(f"{self} is not a valid domain name")

    @property
    def key(self):
        return tuple(label.lower() for label in self)

    @property
    def parent(self):
        return Name(self[1:])

    def is_under(self, other):
        return len(self) >= len(other) and self.key[len(self) - len(other):] == other.key

    def __eq__(self, other):
        return isinstance(other, Name) and self.key == other.key

    def __ne__(self, other):
        return not self == other

    def __hash__(self):
        return hash(self.key)

    def __str__(self):
        def show(byte):
            char = chr(byte)
            if char in '.\\"();@$':
                return "\\" + char
            return char if 33 <= byte <= 126 else f"\\{byte:03}"

        return "".join("".join(map(show, label)) + "." for label in self) or "."


@dataclass(frozen=True)
class Record:
    """Names inside `data` are always written out in full, never as pointers into some packet."""

    name: Name
    type: int
    ttl: int
    data: bytes
    klass: int = IN

    def __str__(self):
        return f"{self.name}\t{self.ttl}\tIN\t{type_name(self.type)}\t{show_data(self.type, self.data)}"

    def with_ttl(self, ttl):
        return replace(self, ttl=ttl)

    @property
    def target(self):
        """The name that a CNAME, NS, PTR, MX or SRV record points at."""
        return read_name(self.data, {MX: 2, SRV: 6}.get(self.type, 0))[0]


@dataclass
class Message:
    id: int = 0
    flags: int = 0
    code: int = NOERROR
    opcode: int = 0
    question: tuple | None = None  # (name, type, class)
    answers: list = field(default_factory=list)
    authority: list = field(default_factory=list)
    extra: list = field(default_factory=list)
    udp_size: int | None = None  # set when the sender understands EDNS

    @property
    def records(self):
        return [*self.answers, *self.authority, *self.extra]


def type_name(number):
    return TYPE_NAMES.get(number, f"TYPE{number}")


def type_number(text):
    text = text.upper()
    if text in TYPES:
        return TYPES[text]
    if text.startswith("TYPE") and text[4:].isdigit() and int(text[4:]) < 65536:
        return int(text[4:])
    raise DnsError(f"unknown record type {text}")


# Reading


def read_name(data, pos):
    """Returns the name and where it ended. A pointer continues the name at an earlier place in the packet."""
    labels, end, limit = [], None, pos
    total = 0
    while True:
        if pos >= len(data):
            raise DnsError("name runs past the end of the packet")
        size = data[pos]
        if size & 0xC0 == 0xC0:
            if pos + 1 >= len(data):
                raise DnsError("name runs past the end of the packet")
            if end is None:
                end = pos + 2
            pos = (size & 0x3F) << 8 | data[pos + 1]
            # Every jump must go further back than the one before. Otherwise a packet could make us run in circles.
            if pos >= limit:
                raise DnsError("name has a pointer that does not go back")
            limit = pos
        elif size & 0xC0:
            raise DnsError("name has an unknown label type")
        elif not size:
            return Name(labels), pos + 1 if end is None else end
        else:
            total += size + 1
            if total > 254 or pos + 1 + size > len(data):
                raise DnsError("name is too long")
            labels.append(bytes(data[pos + 1:pos + 1 + size]))
            pos += 1 + size


def plain_name(name):
    return b"".join(bytes([len(label)]) + label for label in name) + b"\0"


def _expand(kind, packet, start, end):
    """Copy record data out of a packet and write out compressed names in it."""
    if kind in (NS, CNAME, PTR):
        name, stop = read_name(packet, start)
        out = plain_name(name)
    elif kind == MX:
        name, stop = read_name(packet, start + 2)
        out = packet[start:start + 2] + plain_name(name)
    elif kind == SRV:
        name, stop = read_name(packet, start + 6)
        out = packet[start:start + 6] + plain_name(name)
    elif kind == SOA:
        first, middle = read_name(packet, start)
        second, middle = read_name(packet, middle)
        stop = middle + 20
        out = plain_name(first) + plain_name(second) + packet[middle:stop]
    else:
        size = {A: 4, AAAA: 16}.get(kind)
        if size and end - start != size:
            raise DnsError(f"{type_name(kind)} record has the wrong size")
        return packet[start:end]
    if stop != end:
        raise DnsError(f"{type_name(kind)} record has the wrong size")
    return out


def decode(packet):
    if len(packet) < 12:
        raise DnsError("packet is too short")
    ident, flags, *counts = struct.unpack(">6H", packet[:12])
    message = Message(ident, flags & 0x87F0, flags & 15, flags >> 11 & 15)
    pos = 12
    if counts[0] > 1:
        raise DnsError("more than one question")
    if counts[0]:
        name, pos = read_name(packet, pos)
        if pos + 4 > len(packet):
            raise DnsError("question is cut off")
        message.question = name, *struct.unpack(">HH", packet[pos:pos + 4])
        pos += 4
    for section, count in zip((message.answers, message.authority, message.extra), counts[1:], strict=True):
        for _ in range(count):
            name, pos = read_name(packet, pos)
            if pos + 10 > len(packet):
                raise DnsError("record is cut off")
            kind, klass, ttl, size = struct.unpack(">HHIH", packet[pos:pos + 10])
            pos += 10
            if pos + size > len(packet):
                raise DnsError("record is cut off")
            if kind == OPT:
                message.udp_size = klass
                message.code |= (ttl >> 24) << 4
            else:
                # A TTL with the top bit set counts as zero (RFC 2181).
                section.append(Record(name, kind, ttl if ttl < 1 << 31 else 0, _expand(kind, packet, pos, pos + size),
                                      klass))
            pos += size
    return message


# Writing


class _Writer:
    def __init__(self):
        self.out = bytearray(12)
        self.seen = {}

    def name(self, name):
        """Write a name, and end it with a pointer if its last part is already in the packet."""
        for start in range(len(name)):
            rest = name[start:]  # exact case, so that the reader gets back what was written
            if rest in self.seen:
                self.out += struct.pack(">H", 0xC000 | self.seen[rest])
                return
            if len(self.out) < 0x4000:
                self.seen[rest] = len(self.out)
            self.out.append(len(name[start]))
            self.out += name[start]
        self.out.append(0)

    def record(self, record):
        self.name(record.name)
        self.out += struct.pack(">HHIH", record.type, record.klass, record.ttl, 0)
        start, data = len(self.out), record.data
        if record.type in (NS, CNAME, PTR, MX):  # only these old types may be compressed (RFC 3597)
            skip = 2 if record.type == MX else 0
            self.out += data[:skip]
            self.name(read_name(data, skip)[0])
        elif record.type == SOA:
            first, middle = read_name(data, 0)
            second, middle = read_name(data, middle)
            self.name(first)
            self.name(second)
            self.out += data[middle:]
        else:
            self.out += data
        self.out[start - 2:start] = struct.pack(">H", len(self.out) - start)


def encode(message, limit=65535):
    """Bytes of a message. Records that do not fit in `limit` are left out and the TC flag is set."""
    writer = _Writer()
    if message.question:
        name, kind, klass = message.question
        writer.name(name)
        writer.out += struct.pack(">HH", kind, klass)
    flags = message.flags | message.opcode << 11 | message.code & 15
    room = limit - (11 if message.udp_size else 0)
    counts = []
    full = False
    for section in (message.answers, message.authority, message.extra):
        written = 0
        for record in section if not full else ():
            mark, seen = len(writer.out), dict(writer.seen) if limit < 65535 else None
            writer.record(record)
            if len(writer.out) > room:
                del writer.out[mark:]
                writer.seen = seen or {}
                full = True
                if section is not message.extra:  # extra records are a courtesy, so losing them is no news
                    flags |= TC
                break
            written += 1
        counts.append(written)
    if message.udp_size:
        writer.out += struct.pack(">BHHIH", 0, OPT, message.udp_size, message.code >> 4 << 24, 0)
        counts[2] += 1
    writer.out[:12] = struct.pack(">6H", message.id, flags, 1 if message.question else 0, *counts)
    return bytes(writer.out)


# Record data as text


def _strings(data):
    out, pos = [], 0
    while pos < len(data):
        size = data[pos]
        if pos + 1 + size > len(data):
            raise DnsError("text is cut off")
        out.append(data[pos + 1:pos + 1 + size])
        pos += 1 + size
    return out


def _quote(raw):
    return '"' + "".join(
        "\\" + chr(byte) if byte in b'"\\' else chr(byte) if 32 <= byte < 127 else f"\\{byte:03}" for byte in raw
    ) + '"'


def show_data(kind, data):
    try:
        if kind == A:
            return str(ipaddress.IPv4Address(data))
        if kind == AAAA:
            return str(ipaddress.IPv6Address(data))
        if kind in (NS, CNAME, PTR):
            return str(read_name(data, 0)[0])
        if kind == MX:
            return f"{int.from_bytes(data[:2], 'big')} {read_name(data, 2)[0]}"
        if kind == SRV:
            return " ".join(map(str, struct.unpack(">HHH", data[:6]))) + f" {read_name(data, 6)[0]}"
        if kind == SOA:
            first, pos = read_name(data, 0)
            second, pos = read_name(data, pos)
            return " ".join(map(str, (first, second, *struct.unpack(">5I", data[pos:]))))
        if kind == TXT and data:
            return " ".join(map(_quote, _strings(data)))
        if kind == CAA and len(data) > 1:
            split = 2 + data[1]
            return f"{data[0]} {data[2:split].decode('ascii')} {_quote(data[split:])}"
    except (DnsError, ValueError, struct.error):
        pass
    return f"\\# {len(data)} {data.hex()}".rstrip()  # the notation for unknown types (RFC 3597)


def parse_data(kind, words, origin):
    """The reverse of show_data. `words` are (text, was quoted) pairs from a zone file."""
    texts = [text for text, _ in words]

    def number(text, bits=16):
        if not text.isdigit() or int(text) >= 1 << bits:
            raise DnsError(f"{text!r} is not a number below {1 << bits}")
        return int(text)

    def need(count):
        if len(texts) != count:
            raise DnsError(f"{type_name(kind)} needs {count} values, found {len(texts)}")

    if texts and texts[0] == r"\#":
        try:
            data = bytes.fromhex("".join(texts[2:]))
        except ValueError as error:
            raise DnsError("record data is not hexadecimal") from error
        if len(texts) < 2 or len(data) != number(texts[1]):
            raise DnsError("record data does not have the stated length")
        return data
    try:
        if kind in (A, AAAA):
            need(1)
            return (ipaddress.IPv4Address if kind == A else ipaddress.IPv6Address)(texts[0]).packed
        if kind in (NS, CNAME, PTR):
            need(1)
            return plain_name(Name.parse(texts[0], origin))
        if kind == MX:
            need(2)
            return struct.pack(">H", number(texts[0])) + plain_name(Name.parse(texts[1], origin))
        if kind == SRV:
            need(4)
            return struct.pack(">HHH", *map(number, texts[:3])) + plain_name(Name.parse(texts[3], origin))
        if kind == SOA:
            need(7)
            names = b"".join(plain_name(Name.parse(text, origin)) for text in texts[:2])
            return names + struct.pack(">5I", number(texts[2], 32), *map(parse_ttl, texts[3:]))
        if kind == TXT:
            if not texts:
                raise DnsError("TXT needs at least one text")
            return b"".join(_counted(unescape(text)) for text in texts)
        if kind == CAA:
            need(3)
            return bytes([number(texts[0], 8)]) + _counted(texts[1].encode("ascii")) + unescape(texts[2])
        if kind == TYPES["DS"]:
            head = struct.pack(">HBB", number(texts[0]), number(texts[1], 8), number(texts[2], 8))
            return head + bytes.fromhex("".join(texts[3:]))
        if kind == TYPES["DNSKEY"]:
            head = struct.pack(">HBB", number(texts[0]), number(texts[1], 8), number(texts[2], 8))
            return head + base64.b64decode("".join(texts[3:]))
    except (ValueError, IndexError, binascii.Error) as error:
        raise DnsError(f"bad {type_name(kind)} record: {error}") from error
    raise DnsError(f"{type_name(kind)} records must be written as \\# length hex")


def _counted(raw):
    if len(raw) > 255:
        raise DnsError("one text can hold 255 bytes, split it into several")
    return bytes([len(raw)]) + raw


def unescape(text):
    out, pos = bytearray(), 0
    while pos < len(text):
        if text[pos] == "\\":
            digits = text[pos + 1:pos + 4]
            if len(digits) == 3 and digits.isascii() and digits.isdigit() and int(digits) < 256:
                out.append(int(digits))
                pos += 4
                continue
            pos += 1
        out += text[pos:pos + 1].encode()
        pos += 1
    return bytes(out)


def parse_ttl(text):
    """Seconds, or the short form 1w2d3h4m5s."""
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
    if text.isascii() and text.isdigit():
        total = int(text)
    else:
        total, digits = 0, ""
        for char in text.lower():
            if char in "0123456789":
                digits += char
            elif char in units and digits:
                total, digits = total + int(digits) * units[char], ""
            else:
                raise DnsError(f"{text!r} is not a time")
        if digits or not text:
            raise DnsError(f"{text!r} is not a time")
    if total >= 1 << 31:
        raise DnsError(f"{text} is too long")
    return total


def reverse_name(address):
    """The name whose PTR record holds the host name of an IP address."""
    return Name.parse(ipaddress.ip_address(address).reverse_pointer)
