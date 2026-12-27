"""The attestation statement: its signature as fido2 verifies it, its trust path, and the root it chains to."""
from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa
from fido2.attestation import (
    Attestation,
    InvalidData,
    UnsupportedAttestation,
    UnsupportedType,
)
from fido2.utils import websafe_decode

from ...mds import verifier as mds_verifier
from .. import certificate_keys
from . import classical, error_codes, trust
from .constants import AAGUID_EXTENSION_OID, MAX_ATTESTATION_CHAIN_LENGTH

# The longest RSA modulus OpenSSL verifies with. fido2 writes an RSA key's numbers in time
# quadratic in their length: seconds for one that fills a certificate.
MAX_RSA_MODULUS_BITS = 16384
# A TPM statement's pubArea holds such a key's numbers too: with one of that length it takes about 2,100 bytes.
MAX_TPM_PUBLIC_AREA_BYTES = 4096


def format_name(fmt: Any) -> str:
    """An attestation object's fmt as text: fido2 keeps any CBOR value there, and one that
    is not text names no format, so it is named by its type, never by what it holds."""

    return fmt if isinstance(fmt, str) else f"({type(fmt).__name__})"


def _is_certified(public_key: Any, certificate: x509.Certificate) -> bool:
    """Whether ``certificate`` is for the credential's ``public_key``, a fido2 ``CoseKey``."""

    try:
        return public_key.from_cryptography_key(certificate_keys.public_key(certificate)) == public_key
    except (AssertionError, NotImplementedError):  # a key of another type, or of an algorithm fido2 does not know
        return False


def _check_cost(fmt: str, statement: Mapping[str, Any]) -> None:
    """Refuse, with fido2's ``InvalidData`` or a ``DiffieHellmanKeyError``, a statement no authenticator makes,
    which would hold fido2 for seconds. The first certificate's key is the only one fido2 loads.

    One that does not read here is left to fido2, which says why.
    """

    try:
        if fmt == "android-safetynet":
            header, _payload, _signature = statement["response"].split(b".")
            x5c = json.loads(websafe_decode(header).decode("utf8"))["x5c"]
        else:
            x5c = statement["x5c"]
        # Each certificate is verified against the next, and again up to a metadata root. fido2 reads an
        # object or a text in SafetyNet's JSON as it does a list; in CBOR, one that is no list is left to it.
        if (isinstance(x5c, list) or fmt == "android-safetynet") and len(x5c) > MAX_ATTESTATION_CHAIN_LENGTH:
            raise InvalidData(f"x5c holds more than {MAX_ATTESTATION_CHAIN_LENGTH} certificates")
        if fmt == "android-safetynet":
            first = next(iter(x5c))
            if isinstance(first, int):  # fido2 makes a number that many zero bytes: no certificate
                return
            certificate = websafe_decode(first)  # as fido2 does: text, or the byte values of one in a list
        else:
            certificate = x5c[0]
        key = certificate_keys.public_key(x509.load_der_x509_certificate(certificate))
    except (InvalidData, certificate_keys.DiffieHellmanKeyError):
        raise
    except Exception:
        return
    if isinstance(key, rsa.RSAPublicKey) and key.key_size > MAX_RSA_MODULUS_BITS:
        raise InvalidData(f"The certificate's RSA key is longer than {MAX_RSA_MODULUS_BITS} bits")
    public_area = statement.get("pubArea") if fmt == "tpm" else None
    if isinstance(public_area, bytes) and len(public_area) > MAX_TPM_PUBLIC_AREA_BYTES:
        raise InvalidData(f"pubArea is longer than {MAX_TPM_PUBLIC_AREA_BYTES} bytes")


def _check_steps_fido2_omits(fmt: str, statement: Mapping[str, Any], auth_data: Any) -> None:
    """The steps of WebAuthn L3 section 8 that fido2 2.2.1 leaves out, for a statement it has verified.

    A step that does not hold raises fido2's ``InvalidData``, as fido2's own steps do.
    """

    credential = auth_data.credential_data
    x5c = statement.get("x5c")
    if "x5c" in statement and not (isinstance(x5c, list) and x5c):
        # fido2 takes an empty one for a self attestation, and a map with the key 0 for a list.
        raise InvalidData("x5c is not a list that holds a certificate")
    if fmt == "tpm":
        if statement.get("ver") != "2.0":
            raise InvalidData('ver is not "2.0"')
        # The one encoding of the credential's AAGUID, so an extension that reads as none is no match either.
        aaguid = b"\x04\x10" + credential.aaguid
        for extension in x509.load_der_x509_certificate(x5c[0]).extensions:
            if extension.oid == AAGUID_EXTENSION_OID and extension.value.value != aaguid:
                raise InvalidData("AAGUID in Authenticator data does not match attestation certificate!")
    elif fmt == "apple":
        if not _is_certified(credential.public_key, x509.load_der_x509_certificate(x5c[0])):
            raise InvalidData("The certificate's public key is not the credential's")
    elif fmt == "fido-u2f":
        if len(x5c) != 1:
            raise InvalidData("x5c does not hold exactly one certificate")
        key = credential.public_key
        if key.get(-1) != 1 or (len(key[-2]), len(key[-3])) != (32, 32):
            raise InvalidData("The credential's key is not a P-256 key with 32-byte coordinates")


def resolve_signature_validation(
    attestation_object: Any,
    client_data_hash: bytes,
) -> dict[str, Any]:
    # As written: a format's name is case-sensitive (L3 section 7.1).
    fmt = format_name(attestation_object.fmt)
    attestation_result = None
    attestation_errors: list[str] = []
    signature_valid: bool | None = None

    try:
        attestation = Attestation.for_type(fmt)()
        if not isinstance(attestation, UnsupportedAttestation):
            _check_cost(fmt, attestation_object.att_stmt)
        verified = attestation.verify(
            attestation_object.att_stmt,
            attestation_object.auth_data,
            client_data_hash,
        )
        # "none" holds nothing to verify but that it is empty, which fido2 checks.
        if fmt != "none":
            _check_steps_fido2_omits(fmt, attestation_object.att_stmt, attestation_object.auth_data)
            attestation_result = verified
            signature_valid = True
    except UnsupportedType as exc:
        # A format fido2 cannot verify (compound, or one it does not know): its
        # signature was not checked, so it is neither valid nor invalid.
        attestation_errors.append(error_codes.statement_error(exc))
    except Exception as exc:
        attestation_errors.append(error_codes.statement_error(exc))
        signature_valid = None if fmt == "none" else False

    return {
        "attestation_format_value": fmt,
        "signature_valid": signature_valid,
        "attestation_result": attestation_result,
        "attestation_errors": attestation_errors,
    }


def record_signature_result(results: dict[str, Any], signature_ctx: Mapping[str, Any]) -> None:
    for error_message in signature_ctx["attestation_errors"]:
        results["errors"].append(error_message)

    results["signature_valid"] = signature_ctx["signature_valid"]


def _collect_attestation_trust_path(
    attestation_result: Any,
    attestation_object: Any,
) -> list[bytes]:
    attestation_trust_path: list[bytes] = []
    if attestation_result is not None:
        trust_path_candidate = getattr(attestation_result, "trust_path", None)
        if trust_path_candidate:
            attestation_trust_path = list(trust_path_candidate)
    if not attestation_trust_path and isinstance(attestation_object.att_stmt, Mapping):
        attestation_trust_path = trust._collect_trust_path_entries(
            attestation_object.att_stmt.get("x5c")
        )
    return attestation_trust_path


def evaluate_root_validation(
    results: dict[str, Any],
    *,
    attestation_object: Any,
    attestation_result: Any,
    client_data_hash: bytes,
    signature_valid: bool | None,
    attestation_format_value: str,
) -> dict[str, Any]:
    attestation_trust_path = _collect_attestation_trust_path(
        attestation_result,
        attestation_object,
    )

    certificate_aaguid_bytes = b""
    if attestation_trust_path:
        certificate_aaguid_bytes = trust._extract_certificate_aaguid(attestation_trust_path[0])

    metadata_entry = None
    metadata_lookup_source: str | None = None
    now = datetime.now(timezone.utc)
    root_valid: bool | None = None
    verifier = None
    root_check_details: dict[str, bool | None] | None = None

    if signature_valid and attestation_result is not None:
        verifier = mds_verifier.get_mds_verifier()
        classical_outcome = classical._evaluate_classical_attestation_root(
            attestation_object,
            attestation_result,
            client_data_hash,
            verifier,
            now,
        )
        root_valid = classical_outcome.get("root_valid")
        if classical_outcome.get("metadata_entry") is not None:
            metadata_entry = classical_outcome.get("metadata_entry")
            metadata_lookup_source = classical_outcome.get("metadata_lookup_source")
        elif classical_outcome.get("metadata_lookup_source"):
            metadata_lookup_source = classical_outcome.get("metadata_lookup_source")
        root_check_details = classical_outcome.get("checks")
        class_errors = classical_outcome.get("errors") or []
        class_warnings = classical_outcome.get("warnings") or []
        if class_errors:
            results["errors"].extend(str(err) for err in class_errors)
        if class_warnings:
            results["warnings"].extend(str(warn) for warn in class_warnings)
    elif signature_valid is False and attestation_format_value != "none":
        results["errors"].append("attestation_signature_invalid")
        root_valid = False

    return {
        "root_valid": root_valid,
        "metadata_entry": metadata_entry,
        "metadata_lookup_source": metadata_lookup_source,
        "root_check_details": root_check_details,
        "verifier": verifier,
        "certificate_aaguid_bytes": certificate_aaguid_bytes,
    }
