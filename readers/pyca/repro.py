"""Read one file with Python cryptography and print what it says. Usage: python repro.py private|public|cert < file.der"""
import sys
from cryptography import x509
from cryptography.hazmat.primitives.serialization import load_der_private_key, load_der_public_key

file = sys.stdin.buffer.read()
try:
    if sys.argv[1] == "private":
        load_der_private_key(file, None).public_key()
    elif sys.argv[1] == "public":
        load_der_public_key(file)
    else:
        cert = x509.load_der_x509_certificate(file)
        cert.public_key()
        if "KEM" not in type(cert.public_key()).__name__.upper():
            cert.verify_directly_issued_by(cert)
    print("accepted")
except Exception as e:
    sys.exit(f"refused: {type(e).__name__}: {e}")
