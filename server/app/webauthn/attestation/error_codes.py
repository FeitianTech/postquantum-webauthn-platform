"""The codes the attestation and assertion checks report, and the ones that refuse a Simple
registration or sign-in.

An error or warning is a code (``trust_path_missing``), or a code and the
message of the exception behind it, after ": " (``cose_key_error: …``). An
exception without a message gives the bare code, so no finding is empty and
none ends in ": ".
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from fido2.attestation import InvalidData, InvalidSignature, UnsupportedType

# The errors that say the ceremony itself did not hold: the response is not the
# one the request asked for, or its attestation statement does not verify. The
# Simple tab refuses a registration, or a sign-in, on these alone. Every other
# error says what the attestation proves about the authenticator (its chain, its
# root, its metadata), which a relying party that asked for no attestation does
# not hold against the registration.
INTEGRITY_ERRORS = frozenset(
    {
        "registration_response_invalid",
        "registration_parse_error",
        "client_data_type_invalid",
        "challenge_mismatch",
        "origin_mismatch",
        "cross_origin_not_allowed",
        "rp_id_hash_mismatch",
        "user_presence_missing",
        "user_verification_required_not_satisfied",
        "attested_credential_data_missing",
        "backup_state_without_eligibility",
        "credential_id_too_long",
        "algorithm_not_allowed",
        "cose_key_error",
        "cose_key_invalid",
        "unsupported_attestation",
        "attestation_invalid",
        "attestation_error",
        "attestation_signature_invalid",
        "user_handle_mismatch",
    }
)


# The MDS statuses that say the authenticator is not to be trusted: each is a
# finding, with the status as its reason (``unsafe_status``). The other statuses
# and the certification levels are shown with the registration, not reported.
UNSAFE_STATUSES = frozenset(
    {
        "USER_VERIFICATION_BYPASS",
        "ATTESTATION_KEY_COMPROMISE",
        "USER_KEY_REMOTE_COMPROMISE",
        "USER_KEY_PHYSICAL_COMPROMISE",
    }
)


def unsafe_status(status: str) -> str:
    """The finding of an MDS status that says the authenticator is not to be trusted (``UNSAFE_STATUSES``)."""

    return f"metadata_status_unsafe: {status}"


def invalid_cose_key(reason: str) -> str:
    """The finding of a credential key that reads but cannot be used for its algorithm, and why (``public_key_checks``)."""

    return f"cose_key_invalid: {reason}"


def short_rsa_modulus(bits: int) -> str:
    """The warning of an RSA credential key whose modulus is under 2048 bits, with its size (``public_key_checks``)."""

    return f"rsa_modulus_too_short: {bits} bits"


def changed_backup_eligibility(registered: bool) -> str:
    """The warning of an assertion whose BE is not the one its registration kept, and how it changed (``assertion_checks``)."""

    how = "set at registration, not set now" if registered else "not set at registration, set now"
    return f"backup_eligibility_changed: {how}"


def with_reason(code: str, exc: BaseException) -> str:
    """``code``, followed by ``exc``'s message when it has one."""

    return f"{code}: {exc}" if str(exc).strip() else code


def statement_error(exc: Exception) -> str:
    """The code of an attestation statement fido2 refused: a format it does not read, a statement that does not verify, or another failure."""

    if isinstance(exc, UnsupportedType):
        return with_reason("unsupported_attestation", exc)
    if isinstance(exc, (InvalidSignature, InvalidData)):
        return with_reason("attestation_invalid", exc)
    return with_reason("attestation_error", exc)


def chain_error(exc: Exception) -> str:
    """The code of a certificate chain that did not verify: one certificate not issued by the next, an issuer that may not issue, or a certificate that does not read."""

    if isinstance(exc, InvalidSignature):
        return with_reason("certificate_chain_invalid", exc)
    return with_reason("certificate_chain_unreadable", exc)


def error_code(finding: str) -> str:
    """A finding's code: the text before its reason."""

    return finding.split(":", 1)[0]


def integrity_errors_only(results: Mapping[str, Any]) -> dict[str, Any]:
    """``results`` with only its integrity errors left as errors; every other one follows its warnings, in order."""

    errors = results.get("errors")
    if not isinstance(errors, list):
        return dict(results)
    warnings = results.get("warnings")
    kept = [error for error in errors if error_code(str(error)) in INTEGRITY_ERRORS]
    moved = [error for error in errors if error_code(str(error)) not in INTEGRITY_ERRORS]
    return {**results, "errors": kept, "warnings": [*(warnings if isinstance(warnings, list) else []), *moved]}
