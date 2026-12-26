"""A small DER editor: read a file into a tree, change one thing, and write it back with the outer lengths repaired.

The tree remembers how each length was written, so a file that nobody changes comes back byte for byte.
It is separate from the strict reader on purpose: a mistake in one can't hide in the other.
"""


class Node:
    """One tag-length-value element. "kids" is None for a plain value. "before" holds bytes that come before the kids."""
    __slots__ = ("tag", "value", "kids", "before", "octets", "endless")

    def __init__(self, tag, value=b"", kids=None, before=b"", octets=None, endless=False):
        self.tag = bytes([tag]) if isinstance(tag, int) else tag
        self.value, self.kids, self.before = value, kids, before
        self.octets = octets      # None: shortest length (DER). A number: a long-form length in that many octets.
        self.endless = endless    # BER "indefinite" length: no length at all, two zero octets mark the end.

    def content(self):
        return self.value if self.kids is None else self.before + b"".join(k.encode() for k in self.kids)

    def encode(self):
        body = self.content()
        if self.endless:
            return self.tag + b"\x80" + body + b"\x00\x00"
        return self.tag + length(len(body), self.octets) + body

    def __getitem__(self, i):
        return self.kids[i]

    def open(self, before=0):
        """Look inside a string that itself holds encoded elements (after "before" plain bytes)."""
        if self.kids is None:
            self.before, self.kids, self.value = self.value[:before], parse_all(self.value[before:]), b""
        return self

    def close(self):
        """Forget the inner structure and keep the bytes."""
        if self.kids is not None:
            self.value, self.kids, self.before = self.content(), None, b""
        return self


def length(n, octets=None):
    if octets is None:
        if n < 128:
            return bytes([n])
        octets = (n.bit_length() + 7) // 8
    return bytes([0x80 | octets]) + n.to_bytes(octets, "big")


def shortest(n):
    return 0 if n < 128 else (n.bit_length() + 7) // 8


def parse(data, at=0):
    """Return (node, position after it). Goes into constructed elements only."""
    start = at
    tag = data[at]
    at += 1
    if tag & 0x1F == 0x1F:
        while data[at] & 0x80:
            at += 1
        at += 1
    name = data[start:at]
    first = data[at]
    at += 1
    if first == 0x80:
        kids = []
        while data[at:at + 2] != b"\x00\x00":
            kid, at = parse(data, at)
            kids.append(kid)
        return Node(name, kids=kids, endless=True), at + 2
    octets = None
    size = first
    if first & 0x80:
        n = first & 0x7F
        size = int.from_bytes(data[at:at + n], "big")
        at += n
        octets = None if n == shortest(size) else n
    if at + size > len(data):
        raise ValueError("the length runs past the end of the data")
    body = data[at:at + size]
    if tag & 0x20:
        return Node(name, kids=parse_all(body), octets=octets), at + size
    return Node(name, body, octets=octets), at + size


def parse_all(data):
    kids, at = [], 0
    while at < len(data):
        kid, at = parse(data, at)
        kids.append(kid)
    return kids


def seq(*kids):
    return Node(0x30, kids=list(kids))


def integer(n):
    return Node(0x02, n.to_bytes(n.bit_length() // 8 + 1, "big"))


def octets(value):
    return Node(0x04, value)


def bits(value, unused=0):
    return Node(0x03, bytes([unused]) + value)


def null():
    return Node(0x05)


def oid(dotted):
    a, b, *rest = map(int, dotted.split("."))
    out = b""
    for n in [40 * a + b, *rest]:
        part = [n & 0x7F]
        while n := n >> 7:
            part.append(0x80 | n & 0x7F)
        out += bytes(reversed(part))
    return Node(0x06, out)
