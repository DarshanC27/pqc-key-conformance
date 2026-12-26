"""Python cryptography reader: loads one key or certificate, uses it once, answers with one line of JSON.

Request: 4-byte big-endian length, 1 kind byte (0 who are you, 1 private key, 2 public key, 3 certificate), the file.
"""
import hashlib, json, socketserver, struct
import cryptography
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.backends.openssl import backend
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
from cryptography.hazmat.primitives.serialization import load_der_private_key, load_der_public_key

MESSAGE = b"pqc-key-conformance"
SIGNATURE_SIZE = {1312: 2420, 1952: 3309, 2592: 4627}
SIGN = {mldsa.MLDSA44PublicKey: "ML-DSA-44", mldsa.MLDSA65PublicKey: "ML-DSA-65", mldsa.MLDSA87PublicKey: "ML-DSA-87"}
KEM = {getattr(mlkem, f"MLKEM{n}PublicKey"): f"ML-KEM-{n}" for n in (512, 768, 1024) if hasattr(mlkem, f"MLKEM{n}PublicKey")}


def name_of(public):
    for kinds in (SIGN, KEM):
        for kind, name in kinds.items():
            if isinstance(public, kind):
                return name
    raise UnsupportedAlgorithm(f"loaded a {type(public).__name__}")


def judge(kind, data):
    a = {"verdict": "accept", "step": "load", "alg": "", "fp": "", "pair": None, "rest": 0, "error": ""}
    try:
        private = cert = None
        if kind == 1:
            private = load_der_private_key(data, None)
            public = private.public_key()
        elif kind == 2:
            public = load_der_public_key(data)
        else:
            cert = x509.load_der_x509_certificate(data)
            public = cert.public_key()
        a["alg"] = name_of(public)
        raw = public.public_bytes_raw()
        a["fp"] = hashlib.sha256(raw).hexdigest()
        a["step"] = "use"
        if a["alg"].startswith("ML-KEM"):
            secret, box = public.encapsulate()
            if private:
                a["pair"] = private.decapsulate(box) == secret
        elif private:
            try:
                public.verify(private.sign(MESSAGE), MESSAGE)
                a["pair"] = True
            except InvalidSignature:
                a["pair"] = False
        elif cert:
            cert.verify_directly_issued_by(cert)
            a["pair"] = True
        else:
            try:
                public.verify(bytes(SIGNATURE_SIZE[len(raw)]), MESSAGE)
                a["error"] = "a signature of zeros was accepted"
            except InvalidSignature:
                pass
        a["step"] = "done"
    except UnsupportedAlgorithm as e:
        a.update(verdict="unsupported", error=f"UnsupportedAlgorithm: {e}")
    except Exception as e:
        a.update(verdict="reject", error=f"{type(e).__name__}: {e}")
    except BaseException as e:  # the library's Rust part reports a crash this way
        a.update(verdict="no_answer", error=f"crashed: {type(e).__name__}: {e}")
    a["error"] = a["error"][:500]
    return a


class Reader(socketserver.StreamRequestHandler):
    disable_nagle_algorithm = True

    def handle(self):
        while len(head := self.rfile.read(5)) == 5:
            size, kind = struct.unpack(">IB", head)
            if size > 1 << 20:
                return
            data = self.rfile.read(size)
            if kind == 0:
                out = {"library": "Python cryptography", "version": f"{cryptography.__version__} ({backend.openssl_version_text()})"}
            else:
                out = judge(kind, data)
            self.wfile.write(json.dumps(out).encode() + b"\n")


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = daemon_threads = True


if __name__ == "__main__":
    Server(("", 7000), Reader).serve_forever()
