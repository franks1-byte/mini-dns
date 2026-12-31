"""DNS from the packet up, using only the Python standard library."""


class DnsError(Exception):
    """A packet, zone file or server broke the rules. The message is meant to be shown to the user."""
