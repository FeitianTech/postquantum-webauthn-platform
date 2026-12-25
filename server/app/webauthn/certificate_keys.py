"""A certificate's public key: the one place the app loads one (``tests/app/tooling/test_certificate_keys.py``)."""
from __future__ import annotations

from typing import Any

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm

# PKCS #3's dhKeyAgreement and X9.42's dhpublicnumber.
_DIFFIE_HELLMAN_OIDS = frozenset({"1.2.840.113549.1.3.1", "1.2.840.10046.2.1"})


class DiffieHellmanKeyError(UnsupportedAlgorithm):
    """A Diffie-Hellman key, which is not loaded."""


def public_key(certificate: x509.Certificate) -> Any:
    """``certificate.public_key()``, but for a Diffie-Hellman key: a ``DiffieHellmanKeyError``.

    OpenSSL tests whether that key's prime is one as it loads it, 13 seconds for 8,192 bits,
    and no thread of the process runs meanwhile. No certificate that signs has such a key.
    """

    if certificate.public_key_algorithm_oid.dotted_string in _DIFFIE_HELLMAN_OIDS:
        raise DiffieHellmanKeyError("The certificate's key is a Diffie-Hellman key, which signs nothing")
    return certificate.public_key()
