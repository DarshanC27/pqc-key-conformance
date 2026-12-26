"""Valid keys and certificates to start from, in every size and form.

Every key comes from the seed 00 01 02 …, the same public example seed that RFC 9881 and RFC 9935 use, so the private key
files can be compared with the examples printed there. These are test keys. Never use them for anything real.
"""
import functools, hashlib
from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87
from kyber_py.ml_kem import ML_KEM_512, ML_KEM_768, ML_KEM_1024
from . import der
from .der import Node, bits, integer, null, octets, oid, seq

SIZES = {  # name: (object identifier, seed bytes, expanded key bytes, public key bytes, signature bytes)
    "ML-DSA-44": ("2.16.840.1.101.3.4.3.17", 32, 2560, 1312, 2420),
    "ML-DSA-65": ("2.16.840.1.101.3.4.3.18", 32, 4032, 1952, 3309),
    "ML-DSA-87": ("2.16.840.1.101.3.4.3.19", 32, 4896, 2592, 4627),
    "ML-KEM-512": ("2.16.840.1.101.3.4.4.1", 64, 1632, 800, 0),
    "ML-KEM-768": ("2.16.840.1.101.3.4.4.2", 64, 2400, 1184, 0),
    "ML-KEM-1024": ("2.16.840.1.101.3.4.4.3", 64, 3168, 1568, 0)}
MATHS = {"ML-DSA-44": ML_DSA_44, "ML-DSA-65": ML_DSA_65, "ML-DSA-87": ML_DSA_87,
         "ML-KEM-512": ML_KEM_512, "ML-KEM-768": ML_KEM_768, "ML-KEM-1024": ML_KEM_1024}
FORMS = ("seed", "expanded", "both", "seed+public")
KINDS = {"private": 1, "public": 2, "cert": 3}
ISSUER = "ML-DSA-65"  # signs the ML-KEM certificates, because an ML-KEM key can't sign


def is_kem(alg):
    return alg.startswith("ML-KEM")


def seed_for(alg, which=0):
    """Key 0 is the example key of the RFCs. Key 1 is a second key, used when an edit needs "another key"."""
    return bytes((i + 100 * which) % 256 for i in range(SIZES[alg][1]))


@functools.lru_cache(maxsize=None)
def pair(alg, which=0):
    """(public key, expanded private key), computed from the seed by dilithium-py or kyber-py."""
    return MATHS[alg].key_derive(seed_for(alg, which))


@functools.lru_cache(maxsize=4096)
def sign(alg, message):
    return MATHS[alg].sign(pair(alg)[1], message, deterministic=True)


def algorithm(alg):
    return seq(oid(SIZES[alg][0]))


def private(alg, form):
    public, expanded = pair(alg)
    seed = seed_for(alg)
    choice = {"seed": Node(0x80, seed), "seed+public": Node(0x80, seed), "expanded": octets(expanded),
              "both": seq(octets(seed), octets(expanded))}[form]
    parts = [integer(1 if form == "seed+public" else 0), algorithm(alg), Node(0x04, kids=[choice])]
    if form == "seed+public":
        parts.append(Node(0x81, b"\x00" + public))
    return seq(*parts)


def public(alg):
    return seq(algorithm(alg), bits(pair(alg)[0]))


def name(text):
    return seq(Node(0x31, kids=[seq(oid("2.5.4.3"), Node(0x0C, text.encode()))]))


def extension(number, value, critical=False):
    return seq(oid(number), *([Node(0x01, b"\xff")] if critical else []), Node(0x04, kids=[value]))


def key_usage(*named):
    """digitalSignature 0, nonRepudiation 1, keyEncipherment 2, dataEncipherment 3, keyAgreement 4, keyCertSign 5, cRLSign 6"""
    if not named:
        return Node(0x03, b"\x00")
    value = sum(0x80 >> n for n in named)
    return Node(0x03, bytes([7 - max(named), value]))


def cert(alg):
    """The certificate without its signature. Signing comes last, after the edits."""
    signer = ISSUER if is_kem(alg) else alg
    key_id = lambda a: hashlib.sha256(pair(a)[0]).digest()[:20]
    extensions = [extension("2.5.29.15", key_usage(2) if is_kem(alg) else key_usage(0, 5, 6), critical=True),
                  extension("2.5.29.14", octets(key_id(alg)))]
    if is_kem(alg):
        extensions.append(extension("2.5.29.35", seq(Node(0x80, key_id(signer)))))
    else:
        extensions.append(extension("2.5.29.19", seq(Node(0x01, b"\xff")), critical=True))
    tbs = seq(Node(0xA0, kids=[integer(2)]), integer(0x1000 + list(SIZES).index(alg)), algorithm(signer),
              name(f"Test {signer}"), seq(Node(0x17, b"260101000000Z"), Node(0x17, b"360101000000Z")), name(f"Test {alg}"),
              public(alg), Node(0xA3, kids=[seq(*extensions)]))
    return seq(tbs, algorithm(signer), Node(0x03, b"\x00"))


class File:
    """One file on its way through the editor: a tree, plus what to do after signing."""

    def __init__(self, base):
        self.base = base
        self.kind, self.alg, self.form = (base.split("/") + [""])[:3]
        self.root = {"private": lambda: private(self.alg, self.form), "public": lambda: public(self.alg), "cert": lambda: cert(self.alg)}[self.kind]()
        self.signer = ISSUER if is_kem(self.alg) else self.alg
        self.later, self.tail, self.keep = [], b"", None

    # Names for the parts, so that the edits read like what they do.
    @property
    def spki(self): return self.root if self.kind == "public" else self.root[0][6]
    @property
    def algorithm(self): return self.root[1] if self.kind == "private" else self.spki[0]
    @property
    def choice(self): return self.root[2][0]
    @property
    def extensions(self): return self.root[0][7][0]

    def finish(self):
        if self.kind == "cert":
            signature = sign(self.signer, self.root[0].encode())
            self.root.kids[2] = bits(signature)
        for step in self.later:
            step(self)
        return (self.keep or self.root.encode()) + self.tail


def every_base():
    for alg in SIZES:
        for form in FORMS:
            yield f"private/{alg}/{form}"
        yield f"public/{alg}"
        yield f"cert/{alg}"


@functools.lru_cache(maxsize=None)
def valid(base):
    return File(base).finish()
