"""The named changes. Each one does a single thing to a valid file; the editor then repairs the lengths around it.

A certificate is signed again after the change, so that the change is the only thing wrong with it.
"""
import hashlib
from . import files
from .der import Node, bits, integer, null, octets, oid, seq, shortest

EDITS = {}


class NotApplicable(Exception):
    """This change makes no sense on this file."""


class Edit:
    def __init__(self, name, group, text, on, change):
        self.name, self.group, self.text, self.on, self.change = name, group, text, on, change

    def fits(self, base):
        """"on" lists places such as "private/ML-DSA/both". One that ends in "/" or stops at the family covers everything below it."""
        kind, alg, form = (base.split("/") + [""])[:3]
        return bool({f"{kind}/", f"{kind}/{alg[:6]}", f"{kind}/{alg[:6]}/{form}"} & set(self.on))


def edit(name, group, text, *on):
    def keep(change):
        EDITS[name] = Edit(name, group, text, on, change)
        return change
    return keep


def spread(form, *families):
    return [f"private/{f}/{form}" for f in families or ("ML-DSA", "ML-KEM")]


DSA, KEM = "ML-DSA", "ML-KEM"
BOTH, SEED, EXPANDED, SEED_PUBLIC = spread("both"), spread("seed"), spread("expanded"), spread("seed+public")
PUBLIC = ["public/", "cert/"]
CONTROL, HALVES, LENGTHS, LABEL, EXTRA, CODING, VERSION, VALUES, CERTS = (
    "Control", "Seed and expanded key", "Lengths", "Algorithm label", "Extra data", "Encoding", "Version and public key field",
    "Values inside the key", "Certificate rules")


def flip(data, at, mask=1):
    data = bytearray(data)
    data[at] ^= mask
    return bytes(data)


def need(condition):
    if not condition:
        raise NotApplicable


def plain(node):
    """The edits below work on a string's bytes, so the string must not be split up already."""
    need(node.kids is None)
    return node


@edit("nothing", CONTROL, "Change nothing", "private/", "public/", "cert/")
def _(f):
    pass


# ---- Seed and expanded key

@edit("seed-of-another-key", HALVES, "The seed belongs to another key, so the two halves don't match", *BOTH)
def _(f):
    plain(f.choice[0]).value = files.seed_for(f.alg, 1)


@edit("only-z-differs", HALVES, "The last 32 bytes of the seed (z) differ. The public key stays the same", "private/ML-KEM/both")
def _(f):
    node = plain(f.choice[0])
    node.value = flip(node.value, 40)


@edit("only-d-differs", HALVES, "The first 32 bytes of the seed (d) differ, and the last 32 (z) still match", "private/ML-KEM/both")
def _(f):
    node = plain(f.choice[0])
    node.value = flip(node.value, 0)


@edit("only-K-differs", HALVES, "The value K in the expanded key differs. The public key stays the same", "private/ML-DSA/both")
def _(f):
    node = plain(f.choice[1])
    node.value = flip(node.value, 40)


@edit("seed-half-missing", HALVES, "The pair holds only the expanded key", *BOTH)
def _(f):
    del f.choice.kids[0]


@edit("expanded-half-missing", HALVES, "The pair holds only the seed", *BOTH)
def _(f):
    del f.choice.kids[1]


@edit("halves-swapped", HALVES, "The expanded key comes first and the seed second", *BOTH)
def _(f):
    f.choice.kids.reverse()


@edit("seed-tagged-inside-pair", HALVES, "Inside the pair, the seed carries the tag [0] that belongs to the seed-only form", *BOTH)
def _(f):
    f.choice[0].tag = b"\x80"


@edit("seed-as-plain-string", HALVES, "A seed-only file whose seed has the tag of an expanded key (0x04)", *SEED)
def _(f):
    f.choice.tag = b"\x04"


@edit("seed-tag-explicit", HALVES, "The tag [0] is wrapped around an OCTET STRING instead of replacing its tag", *SEED)
def _(f):
    f.root[2].kids[0] = Node(0xA0, kids=[octets(plain(f.choice).value)])


@edit("bare-seed", HALVES, "The seed stands in the file without any inner tag", *SEED)
def _(f):
    f.root[2].value, f.root[2].kids = plain(f.choice).value, None


@edit("bare-expanded", HALVES, "The expanded key stands in the file without any inner tag", *EXPANDED)
def _(f):
    f.root[2].value, f.root[2].kids = plain(f.choice).value, None


@edit("bare-expanded-and-public", HALVES, "Expanded key and public key glued together, without any inner tag", *EXPANDED)
def _(f):
    f.root[2].value, f.root[2].kids = plain(f.choice).value + files.pair(f.alg)[0], None


# ---- Lengths

def resize(node, by):
    node = plain(node)
    node.value = node.value[:by] if by < 0 else node.value + bytes(by)


def seed_node(f):
    return f.choice[0] if f.form == "both" else f.choice


def expanded_node(f):
    return f.choice[1] if f.form == "both" else f.choice


@edit("seed-one-short", LENGTHS, "The seed is one byte too short", *SEED, *BOTH)
def _(f):
    resize(seed_node(f), -1)


@edit("seed-one-long", LENGTHS, "The seed is one byte too long", *SEED, *BOTH)
def _(f):
    resize(seed_node(f), 1)


@edit("expanded-one-short", LENGTHS, "The expanded key is one byte too short", *EXPANDED, *BOTH)
def _(f):
    resize(expanded_node(f), -1)


@edit("expanded-one-long", LENGTHS, "The expanded key is one byte too long", *EXPANDED, *BOTH)
def _(f):
    resize(expanded_node(f), 1)


@edit("private-key-empty", LENGTHS, "The private key field is there but empty", *SEED)
def _(f):
    f.root[2].value, f.root[2].kids = b"", None


@edit("public-key-one-short", LENGTHS, "The public key is one byte too short", *PUBLIC)
def _(f):
    resize(f.spki[1], -1)


@edit("public-key-one-long", LENGTHS, "The public key is one byte too long", *PUBLIC)
def _(f):
    resize(f.spki[1], 1)


# ---- Algorithm label

@edit("parameters-null", LABEL, "The algorithm label carries NULL parameters", "private/", *PUBLIC)
def _(f):
    f.algorithm.kids.append(null())


@edit("parameters-string", LABEL, "The algorithm label carries an octet string as parameters", "private/", *PUBLIC)
def _(f):
    f.algorithm.kids.append(octets(b"\x00"))


NEXT = {"ML-DSA-44": "ML-DSA-65", "ML-DSA-65": "ML-DSA-87", "ML-DSA-87": "ML-DSA-44",
        "ML-KEM-512": "ML-KEM-768", "ML-KEM-768": "ML-KEM-1024", "ML-KEM-1024": "ML-KEM-512"}
OTHER = dict(zip(list(files.SIZES)[:3], list(files.SIZES)[3:])) | dict(zip(list(files.SIZES)[3:], list(files.SIZES)[:3]))


@edit("label-of-another-size", LABEL, "The label names another size of the same algorithm", "private/", *PUBLIC)
def _(f):
    f.algorithm.kids[0] = oid(files.SIZES[NEXT[f.alg]][0])


@edit("label-of-other-family", LABEL, "An ML-DSA key is labelled ML-KEM, or the other way round", "private/", *PUBLIC)
def _(f):
    f.algorithm.kids[0] = oid(files.SIZES[OTHER[f.alg]][0])


@edit("label-hash-ml-dsa", LABEL, "The label names the pre-hash version, HashML-DSA", "private/ML-DSA", "public/ML-DSA", "cert/ML-DSA")
def _(f):
    f.algorithm.kids[0] = oid(files.SIZES[f.alg][0][:-2] + {"44": "32", "65": "33", "87": "34"}[f.alg[-2:]])


# ---- Extra data

@edit("byte-after-the-end", EXTRA, "One extra byte after the end of the file's outer structure", "private/", *PUBLIC)
def _(f):
    f.tail += b"\x00"


@edit("byte-after-the-choice", EXTRA, "One extra byte inside the private key field, after the key", "private/")
def _(f):
    need(f.root[2].kids is not None)
    f.root[2].value, f.root[2].kids = f.root[2].content() + b"\x00", None


@edit("third-element-in-pair", EXTRA, "The pair of seed and expanded key has a third element", *BOTH)
def _(f):
    f.choice.kids.append(null())


@edit("unknown-field-at-the-end", EXTRA, "A field with the unknown tag [2] at the end of the private key structure", "private/")
def _(f):
    f.root.kids.append(Node(0x82, b"\x00"))


@edit("attribute-present", EXTRA, "A friendly name in the optional attributes field (allowed)", *SEED, *EXPANDED, *BOTH)
def _(f):
    label = seq(oid("1.2.840.113549.1.9.20"), Node(0x31, kids=[Node(0x1E, "test".encode("utf-16-be"))]))
    f.root.kids.insert(3, Node(0xA0, kids=[label]))


# ---- Encoding

def longer(node):
    size = len(node.content())
    node.octets = shortest(size) + 1


@edit("long-length-outside", CODING, "The outermost length uses one octet more than needed", "private/", *PUBLIC)
def _(f):
    longer(f.root) if f.kind != "cert" else f.later.append(lambda g: longer(g.root))


@edit("long-length-private-key", CODING, "The length of the private key field uses one octet more than needed", "private/")
def _(f):
    longer(f.root[2])


@edit("long-length-inside", CODING, "The length of the key inside the private key field uses one octet more than needed", "private/")
def _(f):
    longer(f.choice)


@edit("long-length-public-key", CODING, "The length of the public key's bit string uses one octet more than needed", *PUBLIC)
def _(f):
    longer(f.spki[1])


@edit("endless-outside", CODING, "The outermost structure has no length, only an end mark (BER)", "private/", *PUBLIC)
def _(f):
    f.root.endless = True


@edit("private-key-in-pieces", CODING, "The private key field is cut into two pieces (BER)", "private/")
def _(f):
    body = f.root[2].content()
    need(len(body) > 1)
    f.root.kids[2] = Node(0x24, kids=[octets(body[:len(body) // 2]), octets(body[len(body) // 2:])])


@edit("version-with-extra-zero", CODING, "The version number is written with a needless leading zero byte", "private/")
def _(f):
    f.root[0].value = b"\x00" + f.root[0].value


@edit("one-unused-bit", CODING, "The public key's bit string says that its last bit is unused, and that bit is 0", *PUBLIC)
def _(f):
    value = plain(f.spki[1]).value
    f.spki[1].value = b"\x01" + value[1:-1] + bytes([value[-1] & 0xFE])


@edit("one-unused-bit-set", CODING, "The public key's bit string says that its last bit is unused, but that bit is 1", *PUBLIC)
def _(f):
    value = plain(f.spki[1]).value
    f.spki[1].value = b"\x01" + value[1:-1] + bytes([value[-1] | 1])


@edit("nine-unused-bits", CODING, "The public key's bit string claims nine unused bits, which can't be", *PUBLIC)
def _(f):
    value = plain(f.spki[1]).value
    f.spki[1].value = b"\x09" + value[1:]


@edit("signature-with-unused-bit", CODING, "The signature's bit string says that its last bit is unused", "cert/")
def _(f):
    def later(g):
        value = g.root[2].value
        g.root[2].value = b"\x01" + value[1:-1] + bytes([value[-1] & 0xFE])
    f.later.append(later)


@edit("true-written-as-01", CODING, "TRUE is written as 01, and DER wants FF", "cert/")
def _(f):
    f.extensions[0][1].value = b"\x01"


@edit("false-written-out", CODING, "A default value (critical = FALSE) is written out, and DER leaves it out", "cert/")
def _(f):
    f.extensions[1].kids.insert(1, Node(0x01, b"\x00"))


# ---- Version and public key field

@edit("version-1-with-public-key", VERSION, "The public key field is there, but the version says 1", *SEED_PUBLIC)
def _(f):
    f.root[0].value = b"\x00"


@edit("version-2-without-public-key", VERSION, "The version says 2, but there is no public key field", *SEED, *EXPANDED, *BOTH)
def _(f):
    f.root[0].value = b"\x01"


@edit("version-unknown", VERSION, "The version number is 6, which no standard defines", "private/")
def _(f):
    f.root[0].value = b"\x05"


@edit("public-field-of-another-key", VERSION, "The public key field holds the public key of another key", *SEED_PUBLIC)
def _(f):
    f.root[3].value = b"\x00" + files.pair(f.alg, 1)[0]


@edit("public-field-one-short", VERSION, "The public key field is one byte too short", *SEED_PUBLIC)
def _(f):
    resize(f.root[3], -1)


# ---- Values inside the key. Offsets follow skEncode (FIPS 204, Algorithm 24) and KeyGen_internal (FIPS 203, Algorithm 16).

def splice(node, at, new):
    node = plain(node)
    need(at + len(new) <= len(node.value))
    node.value = node.value[:at] + new + node.value[at + len(new):]


@edit("s1-out-of-range", VALUES, "The first coefficient of the secret vector s1 is larger than the standard allows", "private/ML-DSA/expanded")
def _(f):
    node = plain(f.choice)
    wide = f.alg == "ML-DSA-65"       # eta = 4: 4 bits a value, 9 to 15 are out of range. eta = 2: 3 bits, 5 to 7 are.
    splice(node, 128, bytes([node.value[128] | (0x0F if wide else 0x07)]))


@edit("public-key-hash-differs", VALUES, "The stored hash of the public key (tr, or H(ek)) is wrong", *EXPANDED)
def _(f):
    node = plain(f.choice)
    at = 64 if not files.is_kem(f.alg) else files.SIZES[f.alg][2] - 64
    splice(node, at, bytes([node.value[at] ^ 1]))


@edit("t0-differs", VALUES, "The stored vector t0 doesn't follow from s1 and s2", "private/ML-DSA/expanded")
def _(f):
    node = plain(f.choice)
    splice(node, len(node.value) - 1, bytes([node.value[-1] ^ 1]))


@edit("secret-differs", VALUES, "One secret value differs, so the private and public halves don't belong together", "private/ML-KEM/expanded")
def _(f):
    node = plain(f.choice)
    splice(node, 0, bytes([node.value[0] ^ 1]))


@edit("public-half-of-another-key", VALUES, "The public key stored inside belongs to another key, with a correct hash", "private/ML-KEM/expanded")
def _(f):
    other = files.pair(f.alg, 1)[0]
    size = files.SIZES[f.alg][2]
    splice(f.choice, size - 64 - len(other), other + hashlib.sha3_256(other).digest())


@edit("secret-value-too-large", VALUES, "A secret coefficient is 4095, and the largest allowed value is 3328", "private/ML-KEM/expanded")
def _(f):
    node = plain(f.choice)
    splice(node, 0, bytes([0xFF, node.value[1] | 0x0F]))


@edit("public-value-too-large", VALUES, "A public key coefficient is 4095, and the largest allowed value is 3328", "public/ML-KEM", "cert/ML-KEM")
def _(f):
    node = plain(f.spki[1])
    splice(node, 1, bytes([0xFF, node.value[2] | 0x0F]))


# ---- Certificate rules

@edit("key-usage-of-other-family", CERTS, "The key usage is right for the other family: encryption for ML-DSA, signing for ML-KEM", "cert/")
def _(f):
    f.extensions[0].kids[-1] = Node(0x04, kids=[files.key_usage(0) if files.is_kem(f.alg) else files.key_usage(2)])


@edit("key-usage-mixed", CERTS, "The key usage allows both signing and encryption", "cert/")
def _(f):
    f.extensions[0].kids[-1] = Node(0x04, kids=[files.key_usage(0, 2) if files.is_kem(f.alg) else files.key_usage(0, 2, 5, 6)])


@edit("key-usage-empty", CERTS, "The key usage is there, but allows nothing", "cert/")
def _(f):
    f.extensions[0].kids[-1] = Node(0x04, kids=[files.key_usage()])


@edit("key-usage-missing", CERTS, "There is no key usage extension (allowed)", "cert/")
def _(f):
    del f.extensions.kids[0]


@edit("signature-labels-null", CERTS, "Both signature labels carry NULL parameters", "cert/")
def _(f):
    f.root[0][2].kids.append(null())
    f.root[1].kids.append(null())


@edit("outer-label-null", CERTS, "Only the outer signature label carries NULL parameters", "cert/")
def _(f):
    f.root[1].kids.append(null())


@edit("labels-differ", CERTS, "The signature label inside the signed part names another size than the one outside", "cert/")
def _(f):
    f.root[0][2].kids[0] = oid(files.SIZES[NEXT[f.signer]][0])


@edit("public-key-wrapped", CERTS, "The public key is wrapped in an OCTET STRING inside the bit string", *PUBLIC)
def _(f):
    node = plain(f.spki[1])
    node.value = b"\x00" + octets(node.value[1:]).encode()


@edit("signature-changed", CERTS, "One bit of the signature is wrong", "cert/ML-DSA")
def _(f):
    def later(g):
        g.root[2].value = flip(g.root[2].value, 100)
    f.later.append(later)


@edit("signature-one-short", CERTS, "The signature is one byte too short", "cert/ML-DSA")
def _(f):
    f.later.append(lambda g: resize(g.root[2], -1))


@edit("version-1-with-extensions", CERTS, "The certificate has extensions, but its version says 1", "cert/")
def _(f):
    need(f.root[0][0].tag == b"\xa0")
    f.root[0][0].kids[0].value = b"\x00"


def make(base, names):
    """Apply the named changes to a valid file, one after the other, and return the bytes."""
    f = files.File(base)
    try:
        for n in names:
            if not EDITS[n].fits(base):
                raise NotApplicable(n)
            EDITS[n].change(f)
        return f.finish()
    except (IndexError, TypeError, AttributeError) as e:   # an earlier change took away the part this one needs
        raise NotApplicable(names) from e
