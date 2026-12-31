# mini-dns

DNS from the packet up, in plain Python with no dependencies. It finds addresses by itself, starting at the root
servers, without asking your router or 8.8.8.8. It is also a DNS server for your own network.

```console
$ python -m minidns lookup www.wikipedia.org --trace
. server 192.112.36.4 [31 ms]: ask the servers of org. (v0n1.pir-ns.org., v0n0.pir-ns.org., ...)
org. server 199.19.53.1 [67 ms]: ask the servers of wikipedia.org. (ns0.wikimedia.org., ns2.wikimedia.org., ...)
wikipedia.org. server 208.80.153.231 [37 ms]: CNAME dyna.wikimedia.org.
org. server 199.19.56.1 [67 ms]: ask the servers of wikimedia.org. (ns2.wikimedia.org., ns1.wikimedia.org., ...)
wikimedia.org. server 208.80.154.238 [2 ms]: A 208.80.154.224

www.wikipedia.org.      86400   IN      CNAME   dyna.wikimedia.org.
dyna.wikimedia.org.     180     IN      A       208.80.154.224
```

## Run a server

[`sample/campus.test.zone`](sample/campus.test.zone) describes a small school network:

```console
$ python -m minidns serve --listen 127.0.0.1:5353 --zone sample/campus.test.zone
Listening on 127.0.0.1 port 5353, UDP and TCP
zone campus.test. with 16 records
```

In a second terminal:

```console
$ python -m minidns lookup portal.campus.test --server 127.0.0.1:5353
portal.campus.test.     3600    IN      CNAME   library.campus.test.
library.campus.test.    3600    IN      A       10.0.1.20
```

`nslookup` and `dig` work with it too. Names that are not in a zone file are looked up on the internet and kept in
a cache.

## Commands

Needs Python 3.11 or newer. `pip install .` is optional and adds a `minidns` command.

| Command | Result |
| --- | --- |
| `lookup name [type]` | The records of a name. An IP address gives its host name |
| `lookup ... --server 1.1.1.1` | Asks that server instead of starting at the root |
| `serve --zone file` | Answers for your own names. Can be repeated |
| `serve --block file` | Says that listed names do not exist. Reads plain lists and the hosts format |
| `serve --forward 1.1.1.1` | Passes other questions on instead of starting at the root |
| `check file` | Reads a zone file and prints every record |

Port 53 is the default for `serve`. On Linux it needs administrator rights.

## Where the code is

| File | Job |
| --- | --- |
| `message.py` | Packets: names, compression pointers, records |
| `resolver.py` | The walk from the root down, and what to believe on the way |
| `zone.py` | Zone files, aliases, wildcards, referrals |
| `cache.py` | Remembers records until their TTL runs out |
| `server.py` | UDP and TCP server |

## What it does not believe

DNS over UDP has no signature, so anyone can send a false answer. The resolver protects itself in these ways:

- The ID and the port are random, and so is the upper and lower case of the name (`wIKipEdIA.oRg`). Servers copy
  the question back, so a forger has to guess all three.
- A server may only speak about names in its own zone. The servers of `shop.test` cannot put an address for
  another site in the cache.
- Final answers must be marked as authoritative. On a network that redirects all DNS traffic you get an error
  that says so, not a wrong "does not exist".
- The server looks up names for private addresses only. Open resolvers are used to flood other people.

It does not check DNSSEC signatures.

## How it is checked

- 300 random packets from [dnspython](https://www.dnspython.org) must decode to the same records, and dnspython
  must read the packets written here
- the zone file must give the same records as in dnspython
- a small internet with a root, two top-level domains and five zones runs on `127.0.0.11` to `127.0.0.14`. It has a
  dead server, domains that depend on each other, aliases in a circle and a server that lies
- 20,000 damaged packets must give an error, not a crash or a hang
- on GitHub, real names are resolved from the real root servers

```console
$ pip install dnspython       # optional, those tests are skipped without it
$ python -m unittest discover -s tests -v
```

## Details that were easy to get wrong

- A compression pointer can point at another pointer. Without a rule that each jump goes further back, one packet
  of 16 bytes can loop forever.
- "The name does not exist" and "the name has no such record" are different answers. `_tcp.campus.test` exists
  because `_ldap._tcp.campus.test` does.
- A wildcard `*.lab` does not cover `x.pc7.lab` if `pc7.lab` exists.
- How long to remember that something does *not* exist is the last number of the SOA record.

References: [RFC 1034](https://www.rfc-editor.org/rfc/rfc1034), [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035),
[RFC 2308](https://www.rfc-editor.org/rfc/rfc2308) (negative answers),
[RFC 4592](https://www.rfc-editor.org/rfc/rfc4592) (wildcards),
[RFC 6891](https://www.rfc-editor.org/rfc/rfc6891) (EDNS).

MIT license.
