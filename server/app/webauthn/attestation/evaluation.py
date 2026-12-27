"""How an attestation's trust path fares against the FIDO metadata: the statement, the entry, the root, the chain.

``MdsAttestationVerifier.verify_attestation`` answers trusted or not. The
registration views say more: which step failed and why, the root the chain was
checked against, the metadata entry and whether it was found by AAGUID or by the
attestation certificate's key identifier. This walks the verifier's steps with
its public lookups and reports each, and checks the chain with
``chain.verify_certificate_chain``, so an ML-DSA chain verifies too. "Root" here is
any trust anchor the entry lists: a root, an intermediate CA or the attestation
certificate itself; the verifier takes only the first whose name fits.
"""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from itertools import islice
from typing import Any

from cryptography import x509
from fido2.attestation import Attestation, AttestationResult, UnsupportedType
from fido2.mds3 import MdsAttestationVerifier, filter_attestation_key_compromised

from . import aaguid as attestation_aaguid
from . import error_codes
from .chain import check_issuers, verify_certificate_chain

__all__ = ["MdsEvaluation", "TrustPathEvaluation", "certificates_below", "evaluate_attestation"]

# FIDO's metadata lists at most 4 roots of one name. A visitor's upload can list thousands, and
# the visitor also chooses the certificate each is tried on, at milliseconds a try.
MAX_ROOTS_OF_ONE_NAME = 16
# cryptography builds an object for each part of a name, and an upload can list roots with thousands.
# The longest root FIDO's metadata lists is 5,554 bytes.
MAX_ROOT_BYTES = 8 * 1024


@dataclass
class TrustPathEvaluation:
    """The attestation statement's result, the root found for it, and whether its chain verified."""

    attestation_result: AttestationResult | None
    ca_certificate: bytes | None
    chain_valid: bool | None
    errors: list[str]


@dataclass
class MdsEvaluation:
    """A trust path evaluation, the metadata entry whose root it used, and how the entry was found."""

    trust_path: TrustPathEvaluation
    metadata_entry: Any | None
    metadata_lookup_source: str | None


@dataclass
class _Lookup:
    entry: Any | None = None
    source: str | None = None
    root: bytes | None = None


def _issuer_name(trust_path: Sequence[bytes]) -> x509.Name | None:
    try:
        return x509.load_der_x509_certificate(trust_path[-1]).issuer
    except Exception:
        return None


def _is_named(root: bytes, name: x509.Name) -> bool:
    try:
        return x509.load_der_x509_certificate(root).subject == name
    except Exception:
        return False


def _issued(root: bytes, certificate: bytes) -> bool:
    try:
        verify_certificate_chain([certificate, root])
    except Exception:
        return False
    return True


def _matching_root(roots: Sequence[bytes], trust_path: Sequence[bytes]) -> bytes | None:
    """The first certificate of the trust path that is listed, byte for byte, else the root that issued its last.

    Of the roots of at most ``MAX_ROOT_BYTES`` that hold the issuer's name, the first
    ``MAX_ROOTS_OF_ONE_NAME`` are tried. When none of them issued it, the first whose
    subject it is is kept, so that the chain is reported as one that does not verify.
    """

    listed = set(roots)
    for certificate in trust_path:
        if isinstance(certificate, bytes) and certificate in listed:
            return certificate
    # Only a certificate names its issuer. Without one (a self attestation, or a
    # trust path that does not parse) no root can vouch for the key, so there is none.
    issuer = _issuer_name(trust_path)
    if issuer is None:
        return None
    name = issuer.public_bytes()
    holding = list(islice((root for root in roots if len(root) <= MAX_ROOT_BYTES and name in root), MAX_ROOTS_OF_ONE_NAME))
    issued = next((root for root in holding if _issued(root, trust_path[-1])), None)
    return issued or next((root for root in holding if _is_named(root, issuer)), None)


def certificates_below(trust_path: Sequence[bytes], root: bytes | None) -> list[bytes]:
    """The trust path's certificates before ``root``: all of them when it was not sent, or none was found."""

    path = list(trust_path)
    return path[: path.index(root)] if root in path else path


def _find_root(
    verifier: MdsAttestationVerifier, result: AttestationResult, attestation_object: Any, lookup: _Lookup
) -> None:
    """Fill ``lookup`` with the authenticator's metadata entry and the root of it the trust path ends in.

    The entry is looked up by AAGUID, or by the trust path's key identifiers when
    the attestation gives none. It is kept only once a root is chosen; the source
    is recorded as soon as an entry is found.
    """

    trust_path = list(result.trust_path or [])
    aaguid = attestation_aaguid.given_aaguid(attestation_object.fmt, attestation_object.auth_data.credential_data.aaguid)
    if aaguid:
        entry = verifier.find_entry_by_aaguid(aaguid)
        lookup.source = "aaguid" if entry is not None else None
    else:
        entry = verifier.find_entry_by_chain(trust_path)
        lookup.source = "chain" if entry is not None else None

    if not entry or not filter_attestation_key_compromised(entry, trust_path) or not entry.metadata_statement:
        return
    lookup.root = _matching_root(entry.metadata_statement.attestation_root_certificates, trust_path)
    if lookup.root is not None:
        lookup.entry = entry


def _statement_result(attestation_object: Any, client_data_hash: bytes) -> AttestationResult:
    fmt = attestation_object.fmt
    if fmt == "none":
        # The verifier's formats leave "none" out: nothing in it can be trusted.
        raise UnsupportedType(attestation_object.auth_data, fmt)
    return Attestation.for_type(fmt)().verify(attestation_object.att_stmt, attestation_object.auth_data, client_data_hash)


def evaluate_attestation(
    verifier: MdsAttestationVerifier, attestation_object: Any, client_data_hash: bytes
) -> MdsEvaluation:
    """Each step of verifying ``attestation_object`` against ``verifier``'s metadata.

    An unsupported format raises ``UnsupportedType``; every other failure is
    reported in the trust path's ``errors`` by its code (``error_codes``).
    """

    errors: list[str] = []
    try:
        result = _statement_result(attestation_object, client_data_hash)
    except UnsupportedType:
        raise
    except Exception as exc:
        errors.append(error_codes.statement_error(exc))
        return MdsEvaluation(TrustPathEvaluation(None, None, False, errors), None, None)

    lookup = _Lookup()
    try:
        _find_root(verifier, result, attestation_object, lookup)
    except Exception as exc:
        errors.append(error_codes.with_reason("metadata_lookup_failed", exc))
        return MdsEvaluation(TrustPathEvaluation(result, None, False, errors), None, lookup.source)

    if not lookup.root:
        errors.append("attestation_root_not_found")
        if lookup.source is None:
            errors.append("metadata_entry_missing")
        return MdsEvaluation(TrustPathEvaluation(result, None, False, errors), None, lookup.source)

    trust_path = list(result.trust_path or [])
    try:
        # All that was sent must be one chain, past a root among it too.
        verify_certificate_chain(trust_path if lookup.root in trust_path else [*trust_path, lookup.root])
        check_issuers([*certificates_below(trust_path, lookup.root), lookup.root])
    except Exception as exc:
        errors.append(error_codes.chain_error(exc))
        chain_valid = False
    else:
        chain_valid = True
    return MdsEvaluation(TrustPathEvaluation(result, lookup.root, chain_valid, errors), lookup.entry, lookup.source)
