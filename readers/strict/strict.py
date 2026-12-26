"""The strict reader: a parser written from the text of RFC 9881, RFC 9935, RFC 5958 and RFC 5280.

It refuses every file that isn't what those documents describe, and names the rule (see rules/rules.yaml) that the file breaks.
The lattice arithmetic comes from dilithium-py and kyber-py. This file only reads, compares and checks.
"""
import hashlib, json, socketserver, struct
from importlib.metadata import version
from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87
from kyber_py.ml_kem import ML_KEM_512, ML_KEM_768, ML_KEM_1024

ALGORITHMS = {  # object identifier bytes: name, maths, seed size, expanded size, public size, signature size
    b"\x60\x86\x48\x01\x65\x03\x04\x03\x11": ("ML-DSA-44", ML_DSA_44, 32, 2560, 1312, 2420),
    b"\x60\x86\x48\x01\x65\x03\x04\x03\x12": ("ML-DSA-65", ML_DSA_65, 32, 4032, 1952, 3309),
    b"\x60\x86\x48\x01\x65\x03\x04\x03\x13": ("ML-DSA-87", ML_DSA_87, 32, 4896, 2592, 4627),
    b"\x60\x86\x48\x01\x65\x03\x04\x04\x01": ("ML-KEM-512", ML_KEM_512, 64, 1632, 800, 0),
    b"\x60\x86\x48\x01\x65\x03\x04\x04\x02": ("ML-KEM-768", ML_KEM_768, 64, 2400, 1184, 0),
    b"\x60\x86\x48\x01\x65\x03\x04\x04\x03": ("ML-KEM-1024", ML_KEM_1024, 64, 3168, 1568, 0)}
HASH_ML_DSA = {b"\x60\x86\x48\x01\x65\x03\x04\x03" + bytes([n]) for n in (0x20, 0x21, 0x22)}


class Broken(Exception):
    def __init__(self, rule, why):
        super().__init__(why)
        self.rule = rule


class Unsupported(Exception):
    pass


# ---- Tags and lengths

class Element:
    def __init__(self, tag, body, raw):
        self.tag, self.body, self.raw = tag, body, raw


def read(data, rule, ber=False):
    """Read one element from the front. Return it and what comes after. "ber" allows the looser rules of RFC 5958."""
    if len(data) < 2:
        raise Broken(rule, "an element is missing or cut off")
    tag = data[0]
    if tag & 0x1F == 0x1F:
        raise Broken(rule, "a tag number above 30")
    first, at = data[1], 2
    if first == 0x80:
        if not ber or not tag & 0x20:
            raise Broken(rule, "an indefinite length")
        rest = data[2:]
        while rest[:2] != b"\x00\x00":
            _, rest = read(rest, rule, ber)
        size = len(data) - 2 - len(rest)
        return Element(tag, data[2:2 + size], data[:size + 4]), rest[2:]
    size = first
    if first > 0x80:
        n = first & 0x7F
        size = int.from_bytes(data[2:2 + n], "big")
        at += n
        if not ber and (size < 128 or data[2] == 0):
            raise Broken(rule, "a length written with more octets than needed")
    if at + size > len(data):
        raise Broken(rule, "a length runs past the end")
    return Element(tag, data[at:at + size], data[:at + size]), data[at + size:]


def several(data, rule, ber=False):
    out = []
    while data:
        element, data = read(data, rule, ber)
        out.append(element)
    return out


def string(element, tag, rule, ber=False):
    """The bytes of a string. BER may cut a string into pieces."""
    if element.tag == tag:
        return element.body
    if ber and element.tag == tag | 0x20:
        return b"".join(string(e, 0x04, rule, ber) for e in several(element.body, rule, ber))
    raise Broken(rule, f"tag {element.tag:02x} where {tag:02x} was expected")


def number(element, rule):
    b = element.body
    if element.tag != 0x02 or not b:
        raise Broken(rule, "an INTEGER was expected")
    if len(b) > 1 and (b[0] == 0 and b[1] < 0x80 or b[0] == 0xFF and b[1] >= 0x80):
        raise Broken("integer-shortest", "an INTEGER with a needless leading byte")
    return int.from_bytes(b, "big", signed=True)


def bit_string(body, rule):
    """A bit string that holds whole bytes."""
    if not body or body[0] > 7 or (len(body) == 1 and body[0]):
        raise Broken(rule, "an impossible number of unused bits")
    if body[0]:
        raise Broken(rule, f"{body[0]} unused bits, so this isn't a string of bytes")
    return body[1:]


def label(element, rule, ber=False):
    """An algorithm identifier with nothing but the object identifier."""
    if element.tag != 0x30:
        raise Broken(rule, "the algorithm identifier isn't a SEQUENCE")
    parts = several(element.body, rule, ber)
    if not parts or parts[0].tag != 0x06:
        raise Broken(rule, "no object identifier")
    oid = parts[0].body
    if oid in HASH_ML_DSA:
        raise Broken("no-hash-ml-dsa", "HashML-DSA label") if rule == "label-in-certificate" else Unsupported("HashML-DSA isn't covered by RFC 9881")
    if oid not in ALGORITHMS:
        raise Unsupported(f"object identifier {oid.hex()}")
    if len(parts) > 1:
        raise Broken("parameters-kem" if oid[7] == 4 else "parameters-dsa", "parameters are present")
    return ALGORITHMS[oid]


# ---- Keys

def public_key(raw, alg, rule):
    name, _, _, _, size, _ = alg
    if len(raw) != size:
        raise Broken(rule, f"the public key has {len(raw)} bytes and {name} needs {size}")
    if name.startswith("ML-KEM"):
        values = raw[:-32]
        for i in range(0, len(values), 3):
            a, b, c = values[i:i + 3]
            if a | (b & 15) << 8 > 3328 or b >> 4 | c << 4 > 3328:
                raise Broken("modulus-check", "a public key coefficient is larger than 3328")
    return raw


def from_expanded(key, alg):
    """Work the public key out from an expanded key, and check that every stored part follows from the others."""
    name, maths, _, _, size, _ = alg
    if name.startswith("ML-KEM"):
        ek, stored = key[-64 - size:-64], key[-64:-32]
        if hashlib.sha3_256(ek).digest() != stored:
            raise Broken("hash-check", "the stored hash H(ek) is wrong")
        public_key(ek, alg, "sizes")
        secret, box = maths.encaps(ek)
        if maths.decaps(key, box) != secret:
            raise Broken("derived-from-seed", "the private and public halves don't belong together")
        return ek
    width, most = (4, 8) if name == "ML-DSA-65" else (3, 4)      # bits for each value, and largest value (2 * eta)
    vectors = int.from_bytes(key[128:len(key) - 416 * maths.k], "little")
    for _ in range((maths.k + maths.l) * 256):
        if vectors & (1 << width) - 1 > most:
            raise Broken("range-of-s", "a coefficient of s1 or s2 is out of range")
        vectors >>= width
    rho, k, tr, s1, s2, t0 = maths._unpack_sk(key)
    t = (maths._expand_matrix_from_seed(rho) @ s1.to_ntt()).from_ntt() + s2
    t1, low = t.power_2_round(maths.d)
    public = maths._pack_pk(rho, t1)
    if maths._pack_sk(rho, k, maths._h(public, 64), s1, s2, low) != key:
        raise Broken("derived-from-seed", "tr or t0 doesn't follow from the rest of the key")
    return public


def private(data):
    outer, rest = read(data, "one-structure", ber=True)
    if outer.tag != 0x30:
        raise Broken("one-structure", "the file isn't a SEQUENCE")
    if rest:
        raise Broken("nothing-after", f"{len(rest)} bytes after the end")
    fields = several(outer.body, "one-structure", ber=True)
    if len(fields) < 3:
        raise Broken("one-structure", "fewer than three fields")
    version_number = number(fields[0], "one-structure")
    alg = label(fields[1], "label", ber=True)
    name, maths, seed_size, expanded_size, _, _ = alg
    choice = string(fields[2], 0x04, "one-structure", ber=True)
    own, seen = None, 0
    for field in fields[3:]:
        n = field.tag & 0x1F
        if field.tag < 0x80 or n < seen:
            raise Broken("one-structure", f"tag {field.tag:02x} isn't expected here")
        seen = n + 1
        if n == 1:
            own = bit_string(string(field, 0x81, "public-field", ber=True), "public-field")
        # RFC 5958 ends the type with "...", so a field with a higher number may come from a later version.
    if version_number != (1 if own is not None else 0):
        raise Broken("version", f"version field is {version_number}, public key field is {'present' if own is not None else 'absent'}")

    if not choice:
        raise Broken("choice", "the private key field is empty")
    if choice[0] not in (0x80, 0x04, 0x30):
        raise Broken("choice", f"tag {choice[0]:02x} is none of the three forms")
    inner, rest = read(choice, "choice")
    if rest:
        raise Broken("choice", f"{len(rest)} bytes after the key")
    seed = expanded = None
    if inner.tag == 0x80:
        seed = inner.body
    elif inner.tag == 0x04:
        expanded = inner.body
    else:
        parts = several(inner.body, "choice")
        if [p.tag for p in parts] != [0x04, 0x04]:
            raise Broken("choice", "the pair must be two OCTET STRINGs, seed first")
        seed, expanded = parts[0].body, parts[1].body
    if seed is not None and len(seed) != seed_size:
        raise Broken("sizes", f"the seed has {len(seed)} bytes and needs {seed_size}")
    if expanded is not None and len(expanded) != expanded_size:
        raise Broken("sizes", f"the expanded key has {len(expanded)} bytes and {name} needs {expanded_size}")

    if seed is not None:
        public, again = maths.key_derive(seed)
        if expanded is not None and expanded != again:
            raise Broken("seed-mismatch", "the seed and the expanded key don't match")
    else:
        public = from_expanded(expanded, alg)
    if own is not None and own != public:
        raise Broken("public-field", "the public key field isn't the public key of this private key")
    return name, public, True


def public(data, der_rule="one-structure"):
    """On its own a public key may be BER (RFC 7468, section 13). Inside a certificate it must be DER."""
    ber = der_rule == "one-structure"
    outer, rest = read(data, der_rule, ber)
    if rest:
        raise Broken("nothing-after", f"{len(rest)} bytes after the end")
    parts = several(outer.body, der_rule, ber)
    if outer.tag != 0x30 or len(parts) != 2:
        raise Broken(der_rule, "not a SubjectPublicKeyInfo")
    alg = label(parts[0], "label" if ber else "label-in-certificate", ber)
    if parts[1].tag != 0x03:
        raise Broken(der_rule, "the public key isn't a BIT STRING")
    raw = public_key(bit_string(parts[1].body, "raw-public-key"), alg, "raw-public-key")
    return alg, raw


# ---- Certificates

def certificate(data):
    R = "der-certificate"
    outer, rest = read(data, R)
    if rest:
        raise Broken("nothing-after", f"{len(rest)} bytes after the end")
    parts = several(outer.body, R)
    if outer.tag != 0x30 or len(parts) != 3 or parts[0].tag != 0x30 or parts[2].tag != 0x03:
        raise Broken(R, "not a Certificate")
    tbs, outer_label, signature = parts
    fields = several(tbs.body, R)
    version_number = 0
    if fields and fields[0].tag == 0xA0:
        version_number = number(several(fields[0].body, R)[0], R)
        if version_number == 0:
            raise Broken("x509-version" if fields[-1].tag == 0xA3 else R, "version 1 is written out")
        fields = fields[1:]
    if len(fields) < 6:
        raise Broken(R, "a certificate field is missing")
    number(fields[0], R)
    if fields[1].raw != outer_label.raw:
        raise Broken("same-label", "the two signature labels differ")
    try:
        signer = label(fields[1], "label-in-certificate")
    except Broken as e:
        raise Broken("signature-label" if e.rule == "parameters-dsa" else e.rule, str(e))
    alg, raw = public(fields[5].raw, R)
    name, maths = alg[:2]
    usage = None
    for field in fields[6:]:
        if field.tag != 0xA3:
            continue
        if version_number != 2:
            raise Broken("x509-version", "extensions need version 3")
        for extension in several(several(field.body, R)[0].body, R):
            items = several(extension.body, R)
            if len(items) == 3 and (items[1].tag, items[1].body) != (0x01, b"\xff"):
                raise Broken(R, "a BOOLEAN that DER writes differently or leaves out")
            if items[0].body == b"\x55\x1d\x0f":
                usage, _ = read(string(items[-1], 0x04, R), R)
    if usage is not None:
        body = usage.body
        if len(body) < 1 or body[0] > 7:
            raise Broken(R, "the key usage isn't a BIT STRING")
        on = {8 * i + b for i, byte in enumerate(body[1:]) for b in range(8) if byte & 0x80 >> b}
        if not on:
            raise Broken("usage-one-bit", "no key usage bit is set")
        if name.startswith("ML-KEM") and on != {2}:
            raise Broken("usage-kem", "ML-KEM allows keyEncipherment and nothing else")
        if name.startswith("ML-DSA") and on & {2, 3, 4, 7, 8}:
            raise Broken("usage-dsa", "ML-DSA doesn't allow encryption or key agreement")
    sig = bit_string(signature.body, R)
    if name.startswith("ML-DSA"):                               # self-signed in this project, so it can be checked
        if len(sig) != signer[5] or not maths.verify(raw, tbs.raw, sig):
            raise Broken("signature-valid", "the signature does not verify")
    return name, raw, True if name.startswith("ML-DSA") else None


def judge(kind, data):
    a = {"verdict": "accept", "step": "done", "alg": "", "fp": "", "pair": None, "rest": 0, "error": "", "rule": ""}
    try:
        if kind == 1:
            name, raw, pair = private(data)
        elif kind == 2:
            alg, raw = public(data)
            name, pair = alg[0], None
        else:
            name, raw, pair = certificate(data)
        a.update(alg=name, fp=hashlib.sha256(raw).hexdigest(), pair=pair)
    except Broken as e:
        a.update(verdict="reject", step="load", error=str(e), rule=e.rule)
    except Unsupported as e:
        a.update(verdict="unsupported", step="load", error=str(e))
    except Exception as e:                                       # a mistake in this reader, not an opinion about the file
        a.update(verdict="no_answer", step="load", error=f"crashed: {type(e).__name__}: {e}")
    return a


class Reader(socketserver.StreamRequestHandler):
    disable_nagle_algorithm = True

    def handle(self):
        while len(head := self.rfile.read(5)) == 5:
            size, kind = struct.unpack(">IB", head)
            if size > 1 << 20:
                return
            data = self.rfile.read(size)
            out = {"library": "Strict reader", "version": f"1.0 (dilithium-py {version('dilithium-py')}, kyber-py {version('kyber-py')})"} if kind == 0 else judge(kind, data)
            self.wfile.write(json.dumps(out).encode() + b"\n")


class Server(socketserver.ForkingTCPServer):
    allow_reuse_address = True


if __name__ == "__main__":
    Server(("", 7000), Reader).serve_forever()
