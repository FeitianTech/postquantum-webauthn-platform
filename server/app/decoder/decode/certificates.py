"""A certificate as the decoder's answer shows it: its DER in hex, its PEM, its parsed fields.

``convert_attestation_entry`` shows an attestation object's format and
statement, each certificate in its ``x5c`` converted and every other value with
its bytes as hex (``values.make_hex_only``).
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from ... import encoding
from ...encoding import encode_base64
from ...webauthn.attestation import certificates as attestation_certificates
from .. import values


def convert_certificate_payload(
    entry: Mapping[str, Any], cert_bytes: bytes | None = None
) -> dict[str, Any]:
    if not isinstance(entry, Mapping):
        return {}

    payload: dict[str, Any] = {}

    if cert_bytes is None:
        der_base64 = entry.get("derBase64")
        if isinstance(der_base64, str):
            cert_bytes = encoding.try_decode_base64(der_base64)

    if cert_bytes is not None:
        payload["raw"] = cert_bytes.hex()

    pem_value = entry.get("pem")
    if isinstance(pem_value, str) and pem_value.strip():
        payload["pem"] = pem_value

    parsed_entry = {key: value for key, value in entry.items() if key != "summary"}
    payload["parsedX5c"] = values.make_hex_only(parsed_entry)

    return payload


def convert_certificate_bytes(value: Any) -> dict[str, Any]:
    cert_bytes: bytes | None = None
    if isinstance(value, (bytes, bytearray)):
        cert_bytes = bytes(value)
    elif isinstance(value, str):
        cert_bytes = encoding.try_decode_base64(value)
    elif isinstance(value, Mapping):
        return convert_certificate_payload(value, cert_bytes)

    if cert_bytes is None:
        return {}

    parsed = attestation_certificates.serialize_attestation_certificate(cert_bytes)
    if not isinstance(parsed, Mapping):
        reason = "it holds no bytes"
        parsed = {"error": f"Unable to parse attestation certificate: {reason}", "parseError": reason}

    parsed_copy = dict(parsed)
    parsed_copy["derBase64"] = parsed.get("derBase64") or encode_base64(cert_bytes)
    return convert_certificate_payload(parsed_copy, cert_bytes)


def convert_certificate_chain(value: Any) -> list[Any]:
    """Each entry of ``x5c`` in its place: a certificate as read, or why it would not read; anything else as sent."""

    if not isinstance(value, list):
        return []
    return [convert_certificate_bytes(item) or values.make_hex_only(item) for item in value]


def convert_attestation_statement(details: Any) -> dict[str, Any]:
    if not isinstance(details, Mapping):
        return {}

    statement = details.get("attestationStatement") if isinstance(details.get("attestationStatement"), Mapping) else None
    if statement is None:
        cbor_section = details.get("cbor") if isinstance(details.get("cbor"), Mapping) else None
        if isinstance(cbor_section, Mapping):
            possible = cbor_section.get("attStmt")
            if isinstance(possible, Mapping):
                statement = possible

    if not isinstance(statement, Mapping):
        return {}

    payload: dict[str, Any] = {}
    for key, value in statement.items():
        if key == "x5c":
            payload["x5c"] = convert_certificate_chain(value)
        else:
            payload[key] = values.make_hex_only(value)
    return payload


def convert_attestation_entry(entry: Any) -> dict[str, Any]:
    if not isinstance(entry, Mapping):
        return {}

    details = entry.get("details") if isinstance(entry.get("details"), Mapping) else entry
    payload: dict[str, Any] = {}

    fmt = None
    if isinstance(details, Mapping):
        fmt = details.get("attestationFormat") or details.get("fmt")
        cbor_section = details.get("cbor") if isinstance(details.get("cbor"), Mapping) else None
        if fmt is None and isinstance(cbor_section, Mapping):
            fmt = cbor_section.get("fmt")
    if fmt:
        payload["fmt"] = fmt

    raw_value = entry.get("raw")
    if isinstance(raw_value, str) and raw_value:
        payload["raw"] = raw_value

    att_stmt = convert_attestation_statement(details)
    if att_stmt:
        if "x5c" in att_stmt and not att_stmt["x5c"]:
            certificate_detail = None
            if isinstance(details, Mapping):
                certificate_detail = details.get("attestationCertificate")
                if certificate_detail is None:
                    certificates_list = details.get("attestationCertificates")
                    if isinstance(certificates_list, list) and certificates_list:
                        certificate_detail = certificates_list[0]
            if certificate_detail is not None:
                converted = convert_certificate_payload(certificate_detail, None)
                if converted:
                    att_stmt["x5c"] = [converted]
        payload["attStmt"] = att_stmt

    return payload
