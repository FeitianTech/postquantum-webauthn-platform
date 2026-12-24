"""Advanced authentication complete: fido2's verification and what the answer reports.

An assertion whose signature does not verify is never reported as OK. The one
distinction made on failure is diagnostic: whether this server can verify the
credential's algorithm at all (``UNSUPPORTED_ALGORITHM``) or it could and the
signature is wrong (``VERIFICATION_FAILED``). The signature counter is reported,
never enforced: the stored value is whatever the request editor sent.
"""
from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import Any

from fido2.cose import CoseKey, UnsupportedKey
from flask import jsonify

from ...challenge_registry import CHALLENGE_FRESH
from ...config import relying_party
from ...encoding import encode_base64url
from ...webauthn import assertion_checks, assertion_hash, client_binary, pqc
from ...webauthn.sign_count import sign_count_status
from .. import ceremony_errors
from . import algorithms

logger = logging.getLogger(__name__)


def _credential_cose_algorithm(record: Mapping[str, Any] | None) -> int | None:
    """Return the algorithm the credential's own COSE key declares (label 3).

    This is deliberately read from the parsed COSE key rather than from the
    client-supplied ``algorithm``/``publicKeyAlgorithm`` field, which is an
    independent, attacker-controlled value.
    """

    if not isinstance(record, Mapping):
        return None
    credential_data = record.get("data")
    public_key = getattr(credential_data, "public_key", None)
    if public_key is None:
        return None
    try:
        algorithm = public_key[3]
    except Exception:
        try:
            algorithm = public_key.get(3)  # type: ignore[union-attr]
        except Exception:
            return None
    return algorithm if isinstance(algorithm, int) else None


def _server_supports_algorithm(algorithm: int | None) -> bool:
    """Return ``True`` when this server can actually verify ``algorithm``."""

    if not isinstance(algorithm, int):
        return False
    # fido2 compares the number with each key class's: it does not raise.
    return CoseKey.for_alg(algorithm) is not UnsupportedKey


def _verification_failure(exc: Exception, response: Any, lookup: Mapping[bytes, Any], trace: Mapping[str, Any]) -> Any:
    """The 400 for an assertion fido2 refused: UNSUPPORTED_ALGORITHM or VERIFICATION_FAILED."""

    response_mapping = response if isinstance(response, Mapping) else {}
    credential_id = client_binary.extract_assertion_credential_id(response_mapping)
    record = lookup.get(credential_id) if credential_id else None
    reason = ceremony_errors.answer_text(exc, ceremony_errors.AUTHENTICATION_FAILED)

    # Read the algorithm from the credential's own COSE key, not from
    # the client-supplied "algorithm" field next to it.
    credential_alg = _credential_cose_algorithm(record)
    failed_credential_id = None
    if credential_id:
        failed_credential_id = (
            encode_base64url(credential_id)
        )

    if credential_alg is not None and not _server_supports_algorithm(credential_alg):
        # The refusal's WARNING line is answer_text's; this says which algorithm.
        logger.info(
            "Assertion uses COSE algorithm %d which this server cannot verify; "
            "no signature verification was performed.",
            credential_alg,
        )
        unsupported_payload: dict[str, Any] = {
            "status": "UNSUPPORTED_ALGORITHM",
            "verified": False,
            "signatureVerified": False,
            "error": (
                f"COSE algorithm {credential_alg} is not supported by this server. "
                "No signature verification was performed, so this assertion is "
                "NOT verified."
            ),
            "algorithm": credential_alg,
            "algorithmDescription": pqc.describe_algorithm(credential_alg),
            "challengeSource": trace["challengeSource"],
            "challengeStatus": trace["challengeStatus"],
            "verificationError": reason,
        }
        if failed_credential_id is not None:
            unsupported_payload["failedCredentialId"] = failed_credential_id
        return jsonify(unsupported_payload), 400

    signature_payload: dict[str, Any] = {
        "status": "VERIFICATION_FAILED",
        "verified": False,
        "signatureVerified": False,
        "error": reason,
        "challengeSource": trace["challengeSource"],
        "challengeStatus": trace["challengeStatus"],
    }
    if credential_alg is not None:
        signature_payload["algorithm"] = credential_alg
        signature_payload["algorithmDescription"] = pqc.describe_algorithm(
            credential_alg
        )
    if failed_credential_id is not None:
        signature_payload["failedCredentialId"] = failed_credential_id
    return jsonify(signature_payload), 400


def _result_algorithm(auth_result: Any) -> Any:
    try:
        result_public_key = getattr(auth_result, "public_key", None)
        if isinstance(result_public_key, Mapping):
            return result_public_key.get(3)
        return getattr(result_public_key, "get", lambda *_: None)(3)
    except Exception:
        return None


def _assertion_findings(response: Any, parts: assertion_checks.AssertionParts, selected_record: Any) -> dict[str, Any]:
    """What the assertion's checks found, as the answer reports them: ``userHandleStatus``
    against the saved record's user handle, and ``assertionErrors`` and ``warnings``, each
    only when there are any. The Advanced tab refuses none of them."""

    record = selected_record if isinstance(selected_record, Mapping) else {}
    errors = assertion_checks.client_data_findings(response)
    backup_errors, warnings = (
        assertion_checks.backup_findings(parts.auth_data, record.get("backupEligible"))
        if parts.auth_data is not None
        else ([], [])
    )
    errors.extend(backup_errors)
    user_handle_status = assertion_checks.user_handle_status(parts.user_handle, record.get("userHandle"))
    errors.extend(assertion_checks.user_handle_findings(user_handle_status))
    reported: dict[str, Any] = {"userHandleStatus": user_handle_status}
    if errors:
        reported["assertionErrors"] = errors
    if warnings:
        reported["warnings"] = warnings
    return reported


def _verified_payload(
    *,
    auth_alg: Any,
    public_key: Mapping[str, Any],
    response: Any,
    credential_id_bytes: bytes | None,
    selected_record: Any,
    trace: Mapping[str, Any],
) -> dict[str, Any]:
    debug_info: dict[str, Any] = {"hintsUsed": public_key.get("hints", [])}

    authenticated_id = None
    if credential_id_bytes:
        authenticated_id = encode_base64url(credential_id_bytes)

    parts = assertion_checks.assertion_parts(response)
    sign_count_value = parts.auth_data.counter if parts.auth_data is not None else None

    if auth_alg is not None:
        debug_info["algorithm"] = auth_alg
        debug_info["algorithmDescription"] = pqc.describe_algorithm(auth_alg)

    findings = _assertion_findings(response, parts, selected_record)
    response_payload: dict[str, Any] = {
        "status": "OK",
        "verified": "assertionErrors" not in findings and trace["challengeStatus"] == CHALLENGE_FRESH,
        "signatureVerified": True,
        "challengeSource": trace["challengeSource"],
        "challengeStatus": trace["challengeStatus"],
        **debug_info,
    }
    if authenticated_id is not None:
        response_payload["authenticatedCredentialId"] = authenticated_id
    if sign_count_value is not None:
        response_payload["signCount"] = sign_count_value
        stored_sign_count = (
            selected_record.get("signCount", 0) if isinstance(selected_record, Mapping) else 0
        )
        response_payload["signCountStatus"] = sign_count_status(
            stored_sign_count, sign_count_value
        )
    response_payload.update(findings)
    return response_payload


def verify_assertion(
    *,
    data: Mapping[str, Any],
    state: Any,
    public_key: Mapping[str, Any],
    response: Any,
    credentials: list[Any],
    lookup: Mapping[bytes, Any],
    credential_id_bytes: bytes | None,
    selected_record: Any,
    trace: Mapping[str, Any],
    rp_id: Any,
) -> Any:
    """Have fido2 verify the assertion for the RP ID its begin used, and answer with what it concluded."""

    auth_server = relying_party.create_fido_server(rp_id=relying_party.determine_rp_id(rp_id))

    derived_algorithms = algorithms._derive_algorithms_from_credentials(credentials)
    if derived_algorithms:
        auth_server.allowed_algorithms = derived_algorithms

    hash_algorithm = data.get("__hash_algorithm", "SHA-256")
    if not isinstance(hash_algorithm, str):
        hash_algorithm = "SHA-256"

    try:
        auth_result = auth_server.authenticate_complete(
            state,
            credentials,
            assertion_hash.response_hashed_with(response, hash_algorithm),
        )
    except Exception as exc:
        return _verification_failure(exc, response, lookup, trace)

    auth_alg = _result_algorithm(auth_result)
    pqc.log_algorithm_selection("authentication", auth_alg)
    return jsonify(
        _verified_payload(
            auth_alg=auth_alg,
            public_key=public_key,
            response=response,
            credential_id_bytes=credential_id_bytes,
            selected_record=selected_record,
            trace=trace,
        )
    )
