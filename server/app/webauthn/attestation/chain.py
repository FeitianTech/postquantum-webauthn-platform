"""Certificate chain signatures, ML-DSA included.

fido2's ``verify_x509_chain`` verifies RSA (PKCS#1 v1.5) and ECDSA issuers only.
This is its walk with cryptography's ``verify_directly_issued_by`` for each link,
which also verifies RSA-PSS, EdDSA and ML-DSA signatures and checks that the
issuer's name is the one the certificate names: each certificate is checked
against the next, the leaf first and the root last. Whether each of those issuers
may issue certificates is asked apart (``check_issuers``), once the anchor is known.
"""
from __future__ import annotations

from collections.abc import Sequence

from cryptography import x509
from cryptography.exceptions import InvalidSignature as _InvalidSignature
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import dsa, rsa
from fido2.attestation import InvalidSignature

from .. import certificate_keys
from .certificate_names import subject_text

__all__ = ["check_issuers", "verify_certificate_chain"]

# FIDO's metadata has RSA keys of at most 4,096 bits, with the exponents 3, 37 and 65537, of 17 bits at
# most. A long key or exponent, like a long DSA key (WebAuthn has none), takes a millisecond or more a
# signature, and a registration can have some 35 verified: its chain twice, and each root of its issuer's name.
MAX_RSA_ISSUER_BITS = 8192
MAX_RSA_EXPONENT_BITS = 32


def _verify_issued_by(child: x509.Certificate, issuer: x509.Certificate) -> None:
    try:
        key = certificate_keys.public_key(issuer)  # verify_directly_issued_by loads it again
        if isinstance(key, dsa.DSAPublicKey):
            raise ValueError("a DSA key")
        if isinstance(key, rsa.RSAPublicKey) and key.key_size > MAX_RSA_ISSUER_BITS:
            raise ValueError(f"an RSA key longer than {MAX_RSA_ISSUER_BITS} bits")
        if isinstance(key, rsa.RSAPublicKey) and key.public_numbers().e.bit_length() > MAX_RSA_EXPONENT_BITS:
            raise ValueError(f"an RSA key whose exponent is longer than {MAX_RSA_EXPONENT_BITS} bits")
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise ValueError(f"Unsupported issuer key: {exc}") from None
    try:
        child.verify_directly_issued_by(issuer)
    except (_InvalidSignature, ValueError):
        # A signature that does not verify, a name that is not the issuer's, or a
        # signature of another key type: the certificate was not issued by it.
        raise InvalidSignature() from None


def verify_certificate_chain(chain: Sequence[bytes]) -> None:
    """Check that each DER certificate in ``chain`` is signed by the next.

    Raises fido2's ``InvalidSignature`` for a certificate the next did not issue and
    ``ValueError`` for a certificate that does not parse or an issuer key that does
    not load or is not supported.
    """

    certificates = [x509.load_der_x509_certificate(bytes(der)) for der in chain]
    for child, issuer in zip(certificates, certificates[1:]):
        _verify_issued_by(child, issuer)


def _extension(certificate: x509.Certificate, kind: type[x509.ExtensionType]) -> x509.ExtensionType | None:
    try:
        return certificate.extensions.get_extension_for_class(kind).value
    except x509.ExtensionNotFound:
        return None


def _is_self_issued(certificate: x509.Certificate) -> bool:
    return certificate.subject == certificate.issuer


def _ca_constraints(certificate: x509.Certificate) -> x509.BasicConstraints:
    constraints = _extension(certificate, x509.BasicConstraints)
    if constraints is None or not constraints.ca:
        raise InvalidSignature(f"{subject_text(certificate)} is not a CA (Basic Constraints)")
    return constraints


def _check_issuer(certificate: x509.Certificate, cas_below: int) -> None:
    limit = _ca_constraints(certificate).path_length
    if limit is not None and cas_below > limit:
        raise InvalidSignature(f"{subject_text(certificate)} has more CAs below it than its path length allows ({limit})")
    usage = _extension(certificate, x509.KeyUsage)
    if usage is not None and not usage.key_cert_sign:
        raise InvalidSignature(f"{subject_text(certificate)} may not sign certificates (Key Usage)")
    for extension in certificate.extensions:
        if extension.critical and isinstance(extension.value, x509.UnrecognizedExtension):
            oid = extension.oid.dotted_string
            raise InvalidSignature(f"{subject_text(certificate)} has a critical extension this server does not know ({oid})")


def check_issuers(chain: Sequence[bytes]) -> None:
    """Check that each certificate of ``chain`` that issued another may issue certificates (RFC 5280, 6.1.4).

    ``chain`` is one that verifies, from the leaf to the trust anchor it ends in.
    Nothing is asked of a self-issued anchor: some that FIDO's metadata lists are no
    CAs by their own extensions, which RFC 5280 leaves aside. Any other anchor must be
    a CA: the metadata lists attestation certificates too, which vouch for no other.
    Name constraints are not checked.

    Raises fido2's ``InvalidSignature``, naming the certificate and what it lacks, and
    what cryptography raises for extensions it cannot read.
    """

    issuers = [x509.load_der_x509_certificate(bytes(der)) for der in chain[1:]]
    if not issuers:
        return
    anchor = issuers.pop()
    cas_below = 0
    for certificate in issuers:
        self_issued = _is_self_issued(certificate)
        if self_issued and certificate.subject == anchor.subject and certificate_keys.public_key(certificate) == certificate_keys.public_key(anchor):
            # An anchor is a name and a key: this is the anchor, in another edition, and the chain ends here.
            break
        _check_issuer(certificate, cas_below)
        cas_below += not self_issued
    if not _is_self_issued(anchor):
        _ca_constraints(anchor)
