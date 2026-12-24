"""Advanced authentication: which stored credentials an assertion may use.

Begin picks the credentials to offer (the allow list, else every stored or every
discoverable credential, filtered by the attachments the hints allow) and says
why when none qualify. Complete restores the credentials the request carries
and checks the one that answered: listed when the request has an allow list,
discoverable when it has none.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from fido2.webauthn import PublicKeyCredentialDescriptor, PublicKeyCredentialType
from flask import jsonify

from ...encoding import encode_base64url
from ...webauthn import client_binary, client_credentials
from . import parsing

_CREDENTIAL_FIELDS = ("__storedCredentials", "storedCredentials", "credentials")


def credential_list_input(data: Mapping[str, Any]) -> list[Any] | None:
    """The first credential list the request carries, under any of its accepted names."""

    for field in _CREDENTIAL_FIELDS:
        candidate = data.get(field)
        if isinstance(candidate, list):
            return candidate
    return None


def credential_lookup(stored_records: Iterable[Mapping[str, Any]]) -> dict[bytes, Any]:
    return {
        bytes(record["id"]): record
        for record in stored_records
        if isinstance(record.get("id"), (bytes, bytearray, memoryview))
    }


def _pick_records(records: Iterable[Mapping[str, Any]], allowed_attachment_values: list[str]) -> list[Any]:
    """Each record's credential once, keeping only attachments the hints allow."""

    picked: list[Any] = []
    seen_ids: set[bytes] = set()
    for record in records:
        cred_id = record.get("id")
        if not isinstance(cred_id, (bytes, bytearray, memoryview)):
            continue
        cred_id_bytes = bytes(cred_id)
        if cred_id_bytes in seen_ids:
            continue
        attachment_value = record.get("attachment")
        if allowed_attachment_values and attachment_value not in allowed_attachment_values:
            continue
        picked.append(record["data"])
        seen_ids.add(cred_id_bytes)
    return picked


def listed_ids(public_key: Mapping[str, Any]) -> dict[bytes, None] | None:
    """The credential IDs the request's allow list names, once each, in its order; ``None`` without a list, or with an empty one.

    An entry that does not read is passed over.
    """

    allow_credentials = public_key.get("allowCredentials")
    if not isinstance(allow_credentials, list) or not allow_credentials:
        return None
    listed: dict[bytes, None] = {}
    for allow_cred in allow_credentials:
        if not isinstance(allow_cred, dict) or allow_cred.get("type") != "public-key":
            continue
        try:
            cred_id_bytes = client_binary.read_request_bytes(allow_cred.get("id", ""))
        except (ValueError, TypeError):
            continue
        if cred_id_bytes:
            listed[cred_id_bytes] = None
    return listed


def _pick_allowed(
    listed: Iterable[bytes], lookup: Mapping[bytes, Any], allowed_attachment_values: list[str]
) -> list[Any]:
    """The credentials the request lists, saved or not, less the saved ones of an attachment the hints do not allow."""

    picked: list[Any] = []
    for cred_id_bytes in listed:
        record = lookup.get(cred_id_bytes)
        if record is None:
            picked.append(PublicKeyCredentialDescriptor(type=PublicKeyCredentialType.PUBLIC_KEY, id=cred_id_bytes))
        elif not allowed_attachment_values or record.get("attachment") in allowed_attachment_values:
            picked.append(record["data"])
    return picked


def select_begin_credentials(
    stored_records: list[dict[str, Any]], public_key: Mapping[str, Any], allowed_attachment_values: list[str]
) -> tuple[list[Any], list[dict[str, Any]], dict[bytes, None] | None]:
    """The credentials to offer, the discoverable records, and ``listed_ids``: without a list, only a discoverable one may answer."""

    listed = listed_ids(public_key)
    resident_records: list[dict[str, Any]] = []

    if listed is not None:
        credentials_for_begin = _pick_allowed(listed, credential_lookup(stored_records), allowed_attachment_values)
    else:
        resident_records = [record for record in stored_records if record.get("resident") is True]
        candidate_records = resident_records or stored_records
        credentials_for_begin = _pick_records(candidate_records, allowed_attachment_values)
    return credentials_for_begin, resident_records, listed


def begin_selection_error(
    credentials_for_begin: list[Any],
    resident_records: list[Any],
    listed: Mapping[bytes, None] | None,
    allowed_attachment_values: list[str],
) -> Any:
    """The 404 when no credential qualifies to be offered, else ``None``."""

    if not credentials_for_begin and listed is not None:
        # Every listed ID is offered but a saved one the hints rule out.
        if listed:
            return jsonify(
                {
                    "error": (
                        "No credentials matched the selected hints. "
                        "Please adjust your hints or select different credentials."
                    )
                }
            ), 404
        return jsonify(
            {
                "error": (
                    "None of the entries in allowCredentials can be offered. Each needs the type \"public-key\" "
                    "and an ID written as hex text or a $hex, $base64 or $base64url value."
                )
            }
        ), 404

    if listed is None and resident_records and not credentials_for_begin:
        if allowed_attachment_values:
            return jsonify(
                {
                    "error": (
                        "No resident key credentials matched the selected hints. "
                        "Please adjust your hints or register a discoverable credential."
                    )
                }
            ), 404
        return jsonify(
            {
                "error": (
                    "No resident key credentials are available. "
                    "Please register a discoverable credential first."
                )
            }
        ), 404
    return None


def restore_complete_credentials(data: Mapping[str, Any]) -> tuple[list[dict[str, Any]], tuple[dict[str, Any], int] | None]:
    """The stored credentials for complete, or the failure payload and status to answer."""

    raw_credentials_input = credential_list_input(data)
    if client_credentials.too_many(raw_credentials_input):
        return [], ({"error": client_credentials.TOO_MANY_CREDENTIALS}, 400)

    stored_records: list[dict[str, Any]] = []
    if isinstance(raw_credentials_input, list):
        stored_records = parsing._parse_client_supplied_credentials(raw_credentials_input)

    if not stored_records:
        if isinstance(raw_credentials_input, list) and raw_credentials_input:
            return [], (
                {
                    "error": (
                        "None of the saved credentials sent with this authentication could be read. "
                        "Please register a credential and try again."
                    )
                },
                400,
            )
        return [], ({"error": "No credentials found"}, 404)

    return stored_records, None


def non_discoverable_error(
    resident_key_only: bool, selected_record: Mapping[str, Any] | None, credential_id_bytes: bytes | None
) -> dict[str, Any] | None:
    """The failure when a discoverable-only ceremony was answered by a credential its record says is not discoverable.

    A record that does not say (no credProps.rk was reported) is not refused: the
    authenticator found the credential without an allow list.
    """

    if not (resident_key_only and selected_record is not None and selected_record.get("resident") is False):
        return None
    response_payload = {
        "error": (
            "The credential used is not discoverable. Please register a resident key credential to "
            "authenticate without allowCredentials."
        )
    }
    if credential_id_bytes:
        response_payload["failedCredentialId"] = (
            encode_base64url(credential_id_bytes)
        )
    return response_payload


def answering_credentials(stored_records: Iterable[Mapping[str, Any]], listed: Mapping[bytes, None] | None) -> list[Any]:
    """The saved credentials fido2 may verify the answer with: those the request lists, or every one when it has no list.

    fido2 reads the answer's ID more leniently than the app, so ``unlisted_error`` can miss one that fido2 would find.
    """

    return [
        record["data"]
        for record in stored_records
        if record.get("data") is not None and (listed is None or record["id"] in listed)
    ]


def unlisted_error(
    listed: Mapping[bytes, None] | None, selected_record: Mapping[str, Any] | None, credential_id_bytes: bytes | None
) -> dict[str, Any] | None:
    """The failure when a saved credential the request's allow list does not name answered it.

    One nobody saved is left to fido2, which says it is unknown.
    """

    if listed is None or selected_record is None or credential_id_bytes in listed:
        return None
    return {
        "error": (
            "The credential used is not one the request's allowCredentials lists. "
            "Please use a listed credential, or add this one to the list."
        ),
        "failedCredentialId": encode_base64url(credential_id_bytes),
    }
