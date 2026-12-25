"""Someone with the stolen key of a CA (LES-14), who makes a certificate for the
server's host. A program of its own, in a container without a network.

It reads JSON from standard input: the CA's certificate, with any intermediates
above it, its key, and the certificate that the real server shows. Only the key
is a secret. It makes a new key, and a certificate for it that says the same as
the server's, signed by the CA. Only the key, the number and the signature
differ, and if the root signed it, the issuer. The new certificate and key go
out as JSON on standard output.

It tells what it does as lab/eavesdropper.py does, on standard error.
"""

from __future__ import annotations

import json
import sys

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from eavesdropper import tell
from make_certificates import digest, pem, pem_key


def alike(key):
    """A new key of the same kind."""
    if isinstance(key, rsa.RSAPublicKey):
        return rsa.generate_private_key(public_exponent=65537, key_size=key.key_size)
    return ec.generate_private_key(key.curve)


def forged(real: x509.Certificate, key, issuer: x509.Certificate, signer) -> x509.Certificate:
    builder = (
        x509.CertificateBuilder(extensions=list(real.extensions))
        .subject_name(real.subject)
        .issuer_name(issuer.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(real.not_valid_before_utc)
        .not_valid_after(real.not_valid_after_utc)
    )
    return builder.sign(signer, digest(signer))


def number(certificate: x509.Certificate) -> str:
    """Its serial number, as Mbed TLS writes it."""
    n = certificate.serial_number
    return n.to_bytes((n.bit_length() + 7) // 8).hex(":").upper()


def main() -> None:
    tell("lab.started", format=1)
    given = json.loads(sys.stdin.read())
    chain = x509.load_pem_x509_certificates(given["issuers"].encode())
    signer = load_pem_private_key(given["key"].encode(), None)
    issuer, whose = chain[0], "intermediate"
    if signer.public_key() != issuer.public_key():
        sys.exit("The key isn't that of the CA.")
    if issuer.issuer == issuer.subject:
        chain, whose = [], "root"  # nobody sends the root: the client has it, or doesn't trust it
    tell("lab.stolen", whose=whose, subject=issuer.subject.rfc4514_string())
    real = x509.load_pem_x509_certificate(given["shown"].encode())
    key = alike(real.public_key())
    made = forged(real, key, issuer, signer)
    tell("lab.forged", subject=made.subject.rfc4514_string(), issuer=made.issuer.rfc4514_string(),
         number=number(made), real=number(real))  # fmt: skip
    json.dump({"certificate": pem(made, *chain), "key": pem_key(key)}, sys.stdout)


if __name__ == "__main__":
    main()
