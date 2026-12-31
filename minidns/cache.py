"""What was learned earlier, kept for as long as the TTL allows."""

import time
from collections import OrderedDict

from .message import NOERROR


class Cache:
    def __init__(self, size=10_000, longest=86400, clock=time.monotonic):
        self.size = size
        self.longest = longest
        self.clock = clock
        self.entries = OrderedDict()

    def put(self, name, kind, records, code=NOERROR, ttl=None):
        """Remember a record set, or with no records that there is none (then `ttl` comes from the SOA)."""
        ttl = min([record.ttl for record in records] if ttl is None else [ttl], default=0)
        ttl = min(ttl, self.longest)
        if ttl <= 0:
            return
        self.entries[name, kind] = self.clock() + ttl, code, list(records)
        self.entries.move_to_end((name, kind))
        while len(self.entries) > self.size:
            self.entries.popitem(last=False)

    def get(self, name, kind):
        """Returns (code, records) with the seconds that are left, or None."""
        found = self.entries.get((name, kind))
        left = int(found[0] - self.clock()) if found else 0
        if left <= 0:
            self.entries.pop((name, kind), None)
            return None
        self.entries.move_to_end((name, kind))
        return found[1], [record.with_ttl(left) for record in found[2]]
