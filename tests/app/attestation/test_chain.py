"""``webauthn.attestation.chain``: which keys a certificate may be issued with."""

from __future__ import annotations

import hashlib
import math

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, padding, rsa

from server.app.webauthn.attestation import chain
from tests.app.characterization import material


def _rsa_key(exponent_bits: int) -> rsa.RSAPrivateKey:
    """An RSA-2048 key whose public exponent is ``exponent_bits`` long."""

    numbers = material.rsa_key("chain-issuer").private_numbers()
    p, q = numbers.p, numbers.q
    totient = (p - 1) * (q - 1)
    e = next(e for e in range((1 << exponent_bits) - 1, 0, -2) if math.gcd(e, totient) == 1)
    d = pow(e, -1, totient)
    public = rsa.RSAPublicNumbers(e, p * q)
    return rsa.RSAPrivateNumbers(p, q, d, d % (p - 1), d % (q - 1), numbers.iqmp, public).private_key()


def _der(tag: int, *parts: bytes) -> bytes:
    content = b"".join(parts)
    return bytes([tag, 0x82]) + len(content).to_bytes(2, "big") + content  # every length here is over 255


def _issued_with_rsa_of(bits: int) -> list[bytes]:
    """A certificate signed with an RSA key ``bits`` long, and its issuer's, which verify as cryptography has it.

    The modulus is made to divide the cube of the signature less the padded digest: to generate a
    key this long takes seconds.
    """

    signed = material.certificate(
        material.ec_key("chain-leaf").public_key(), common_name="Leaf", serial=1,
        signing_key=material.rsa_key("chain-issuer"), algorithm=hashes.SHA256(), rsa_padding=padding.PKCS1v15(),
    )
    to_sign = x509.load_der_x509_certificate(signed).tbs_certificate_bytes
    digest = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(to_sign).digest()
    length = (bits + 7) // 8
    padded = int.from_bytes(b"\x00\x01" + b"\xff" * (length - len(digest) - 3) + b"\x00" + digest, "big")
    signature = 3 << bits // 3 - 2  # its cube is 27/64 to 27/32 of 2**bits
    while (signature**3 - padded).bit_length() < bits:
        signature = signature * 9 // 8
    signature += 1 - (signature + padded) % 2  # an odd modulus
    issuer_key = rsa.RSAPublicNumbers(3, signature**3 - padded).public_key()
    assert issuer_key.key_size == bits
    algorithm = bytes.fromhex("300d06092a864886f70d01010b0500")  # sha256WithRSAEncryption
    leaf = _der(0x30, to_sign, algorithm, _der(0x03, b"\x00", signature.to_bytes(length, "big")))
    issuer = material.certificate(issuer_key, common_name="", subject=material.CA_NAME, serial=2)
    x509.load_der_x509_certificate(leaf).verify_directly_issued_by(x509.load_der_x509_certificate(issuer))
    return [leaf, issuer]


def _issued_with(key) -> list[bytes]:
    """A certificate ``key`` signed, and its issuer's, which verify as cryptography has it."""

    options = {"signing_key": key, "algorithm": hashes.SHA256()}
    if isinstance(key, rsa.RSAPrivateKey):
        options["rsa_padding"] = padding.PKCS1v15()
    leaf = material.certificate(material.ec_key("chain-leaf").public_key(), common_name="Leaf", serial=1, **options)
    issuer = material.certificate(key.public_key(), common_name="", subject=material.CA_NAME, serial=2, **options)
    x509.load_der_x509_certificate(leaf).verify_directly_issued_by(x509.load_der_x509_certificate(issuer))
    return [leaf, issuer]


@pytest.mark.parametrize(
    ("make_chain", "reason"),
    [
        (lambda: _issued_with(dsa.generate_private_key(1024)), "a DSA key"),
        (lambda: _issued_with(_rsa_key(33)), "an RSA key whose exponent is longer than 32 bits"),
        (lambda: _issued_with_rsa_of(8193), "an RSA key longer than 8192 bits"),
    ],
    ids=["dsa", "rsa-33-bit-exponent", "rsa-8193-bits"],
)
def test_a_certificate_issued_with_a_key_no_authenticators_chain_has_does_not_verify(make_chain, reason):
    with pytest.raises(ValueError, match=f"^Unsupported issuer key: {reason}$"):
        chain.verify_certificate_chain(make_chain())


@pytest.mark.parametrize(
    "make_chain", [lambda: _issued_with(_rsa_key(32)), lambda: _issued_with_rsa_of(8192)], ids=["rsa-32-bit-exponent", "rsa-8192-bits"]
)
def test_a_certificate_issued_with_the_longest_rsa_key_or_exponent_taken_verifies(make_chain):
    chain.verify_certificate_chain(make_chain())
