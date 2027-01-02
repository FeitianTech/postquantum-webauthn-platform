"""Metadata entry payload normalisation and expansion helpers."""
from __future__ import annotations

import json
import logging
import sys
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

from fido2.mds3 import MetadataBlobPayload, MetadataBlobPayloadEntry

from ..webauthn import byte_members

logger = logging.getLogger(__name__)

# An uploaded entry fido2 cannot read as MDS3 metadata: why is logged, not answered.
UNREADABLE_ENTRY = "It is not a FIDO metadata entry or statement this server can read."


class MetadataRefused(ValueError):
    """Why uploaded metadata is refused, in a sentence written to be shown: the upload
    answers it after the file's name (``routes/mds.py``). Any other exception's text is
    not shown."""


# What an uploaded statement is given for a required member it lacks.
_METADATA_STATEMENT_REQUIRED_DEFAULTS: Mapping[str, Any] = {
    "description": "",
    "authenticatorVersion": 0,
    "schema": 3,
    "upv": [],
    "attestationTypes": [],
    "userVerificationDetails": [],
    "keyProtection": [],
    "matcherProtection": [],
    "attachmentHint": [],
    "tcDisplay": [],
    "attestationRootCertificates": [],
}


# A statement's lists in whose place fido2 takes a text, read letter by letter. An uploaded one
# is the list's one item, written without its brackets.
_LISTS_READ_FROM_TEXT = ("authenticationAlgorithms", "publicKeyAlgAndEncodings", "attestationCertificateKeyIdentifiers")


def _read_text_as_list(mapping: dict[str, Any], *names: str) -> None:
    for name in names:
        value = mapping.get(name)
        if value and isinstance(value, str):
            mapping[name] = [value]


def _clone_json_value(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, (str, int, float, bool)):
        return value
    try:
        return json.loads(json.dumps(value))
    except (TypeError, ValueError):
        return None


def _normalise_status_reports(raw: Mapping[str, Any]) -> list[dict[str, Any]]:
    reports: list[dict[str, Any]] = []
    value = raw.get("statusReports")
    if not isinstance(value, list):
        return reports

    for entry in value:
        cloned = _clone_json_value(entry)
        if isinstance(cloned, dict):
            _read_text_as_list(cloned, "certificationProfiles")
            reports.append(cloned)
    return reports


def _is_hex(text: str) -> bool:
    try:
        bytes.fromhex(text)
    except ValueError:
        return False
    return True


def _normalise_attestation_identifiers(raw: Mapping[str, Any]) -> list[str] | None:
    identifiers = raw.get("attestationCertificateKeyIdentifiers")
    if isinstance(identifiers, str) and _is_hex(identifiers):
        identifiers = [identifiers]
    if not isinstance(identifiers, list):
        return None

    filtered: list[str] = []
    for identifier in identifiers:
        if isinstance(identifier, str):
            trimmed = identifier.strip()
            if trimmed:
                filtered.append(trimmed)
    return filtered or None


def _normalise_metadata_statement(raw: Mapping[str, Any]) -> tuple[dict[str, Any], str | None]:
    legal_header: str | None = None
    raw_legal_header = raw.get("legalHeader")
    if isinstance(raw_legal_header, str):
        legal_header = raw_legal_header.strip() or None

    metadata_source: Mapping[str, Any] = raw
    nested_statement = raw.get("metadataStatement")
    if isinstance(nested_statement, Mapping):
        metadata_source = nested_statement

    excluded_keys = {
        "statusReports",
        "timeOfLastStatusChange",
        "attestationCertificateKeyIdentifiers",
        "aaid",
        "aaguid",
    }

    metadata_statement: dict[str, Any] = {}
    for key, value in metadata_source.items():
        if metadata_source is raw and key in excluded_keys:
            continue

        cloned = _clone_json_value(value)
        if cloned is not None:
            metadata_statement[key] = cloned

    if legal_header and "legalHeader" not in metadata_statement:
        metadata_statement["legalHeader"] = legal_header

    description = metadata_statement.get("description")
    if not isinstance(description, str):
        metadata_statement["description"] = _METADATA_STATEMENT_REQUIRED_DEFAULTS["description"]

    authenticator_version = metadata_statement.get("authenticatorVersion")
    if not isinstance(authenticator_version, int):
        metadata_statement["authenticatorVersion"] = _METADATA_STATEMENT_REQUIRED_DEFAULTS["authenticatorVersion"]

    schema = metadata_statement.get("schema")
    if not isinstance(schema, int):
        metadata_statement["schema"] = _METADATA_STATEMENT_REQUIRED_DEFAULTS["schema"]

    for key in (
        "upv",
        "attestationTypes",
        "userVerificationDetails",
        "keyProtection",
        "matcherProtection",
        "attachmentHint",
        "tcDisplay",
        "attestationRootCertificates",
    ):
        value = metadata_statement.get(key)
        if not isinstance(value, list):
            default_value = _METADATA_STATEMENT_REQUIRED_DEFAULTS[key]
            metadata_statement[key] = list(default_value) if isinstance(default_value, list) else default_value
    _read_text_as_list(metadata_statement, *_LISTS_READ_FROM_TEXT)

    return metadata_statement, legal_header


# fido2 2.2.1 reads a biometric status report's ``effectiveDate`` as an integer,
# where MDS3 writes a date ("2026-02-01"), so it refuses an entry that has one.
# Nothing reads those reports from fido2's dataclasses (they are shown from the
# entry's JSON), so they are left out of what fido2 parses.
_FIDO2_MISREADS = ("biometricStatusReports",)

# fido2 2.2.1 requires a statement's ``userVerificationDetails`` and
# ``attachmentHint``, which MDS leaves out of a passkey provider's statement
# (Dashlane's, from no. 290), so it refuses the entry and with it the payload.
# Neither is read from fido2's dataclasses; what fido2 parses has them empty.
_FIDO2_REQUIRED_LISTS = ("userVerificationDetails", "attachmentHint")


def _fido2_readable(entry: Mapping[str, Any]) -> dict[str, Any]:
    readable = {key: value for key, value in entry.items() if key not in _FIDO2_MISREADS}
    statement = readable.get("metadataStatement")
    if isinstance(statement, Mapping) and any(key not in statement for key in _FIDO2_REQUIRED_LISTS):
        readable["metadataStatement"] = {**{key: [] for key in _FIDO2_REQUIRED_LISTS}, **statement}
    return readable


def parse_entry(raw: Mapping[str, Any]) -> MetadataBlobPayloadEntry:
    """An entry's JSON as fido2's ``MetadataBlobPayloadEntry``, as ``_fido2_readable`` gives it."""

    return MetadataBlobPayloadEntry.from_dict(_fido2_readable(raw))


def parse_payload(raw: Mapping[str, Any]) -> MetadataBlobPayload:
    """A BLOB payload's JSON as fido2's ``MetadataBlobPayload``, each entry as ``parse_entry`` reads it."""

    entries = raw.get("entries")
    readable = [
        _fido2_readable(entry) if isinstance(entry, Mapping) else entry
        for entry in (entries if isinstance(entries, list) else [])
    ]
    return MetadataBlobPayload.from_dict({**raw, "entries": readable} if isinstance(entries, list) else raw)


# An uploaded BLOB entry's fields that are read, trimmed and checked below; the
# statement and the BLOB's legal header go into the statement.
_READ_BELOW = frozenset(
    {
        "metadataStatement",
        "legalHeader",
        "statusReports",
        "timeOfLastStatusChange",
        "attestationCertificateKeyIdentifiers",
        "aaid",
        "aaguid",
    }
)


def build_metadata_entry_components(raw: Mapping[str, Any]) -> tuple[
    MetadataBlobPayloadEntry,
    str | None,
    dict[str, Any],
]:
    if not isinstance(raw, Mapping):
        raise TypeError("Metadata JSON must be an object.")

    payload: dict[str, Any] = {}
    if isinstance(raw.get("metadataStatement"), Mapping):
        # A BLOB entry: every entry-level field it has (its biometric reports, its
        # rogue list, one no MDS3 version defines yet), as it has it; those below
        # are read as fido2 needs them.
        for key, value in raw.items():
            cloned = _clone_json_value(value) if key not in _READ_BELOW else None
            if cloned is not None:
                payload[key] = cloned
    payload["statusReports"] = _normalise_status_reports(raw)

    time_of_last_status_change = raw.get("timeOfLastStatusChange")
    if isinstance(time_of_last_status_change, str) and time_of_last_status_change.strip():
        payload["timeOfLastStatusChange"] = time_of_last_status_change.strip()
    else:
        payload["timeOfLastStatusChange"] = datetime.now(timezone.utc).date().isoformat()

    identifiers = _normalise_attestation_identifiers(raw)
    if identifiers:
        payload["attestationCertificateKeyIdentifiers"] = identifiers

    if isinstance(raw.get("aaid"), str) and raw["aaid"].strip():
        payload["aaid"] = raw["aaid"].strip()

    if isinstance(raw.get("aaguid"), str) and raw["aaguid"].strip():
        payload["aaguid"] = raw["aaguid"].strip()

    metadata_statement, legal_header = _normalise_metadata_statement(raw)
    payload["metadataStatement"] = metadata_statement

    number = byte_members.number_refusal(MetadataBlobPayloadEntry, payload)
    if number is not None:
        raise MetadataRefused(number)
    try:
        entry = parse_entry(payload)
    except Exception as exc:  # fido2 reads each field as its type: a wrong one raises what that type raises
        logger.info("fido2 could not read an uploaded metadata entry", exc_info=exc)
        raise MetadataRefused(UNREADABLE_ENTRY) from exc
    payload_clone = json.loads(json.dumps(payload))
    return entry, legal_header, payload_clone


def object_count(value: Any) -> int:
    """How many JSON objects ``value`` holds, itself included."""

    if isinstance(value, dict):
        return 1 + sum(map(object_count, value.values()))
    return sum(map(object_count, value)) if isinstance(value, list) else 0


def memory_held(value: Any) -> int:
    """How many bytes ``value``, read from JSON, takes in memory; what it holds twice counts twice."""

    size = sys.getsizeof(value)
    if isinstance(value, dict):
        return size + sum(map(sys.getsizeof, value)) + sum(map(memory_held, value.values()))
    return size + sum(map(memory_held, value)) if isinstance(value, list) else size


def indented_length(value: Any) -> int:
    """How many bytes ``json.dumps(value, indent=2)`` writes of ``value``, read from JSON, without
    writing them: that writer is slow, and a short value in many lists grows many times over."""

    return len(json.dumps(value, separators=(",", ":"))) + _indentation(value, 1)


def _indentation(value: Any, depth: int) -> int:
    # A line break and its spaces before each member and before the closing bracket, a space after each key.
    if not isinstance(value, (dict, list)) or not value:
        return 0
    members = value.values() if isinstance(value, dict) else value
    spaces = len(value) * (1 + 2 * depth + isinstance(value, dict)) + 1 + 2 * (depth - 1)
    return spaces + sum(_indentation(member, depth + 1) for member in members if isinstance(member, (dict, list)))


def expand_metadata_entry_payloads(raw: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """Expand a JSON payload into individual metadata entries.

    The FIDO Metadata BLOB contains an ``entries`` list with metadata
    statements. Uploaded JSON snippets may either provide a single metadata
    entry object or a structure mirroring the BLOB shape. This helper
    normalises both cases into a list of per-entry payload mappings that can be
    handed to :func:`build_metadata_entry_components`.
    """

    if not isinstance(raw, Mapping):
        raise TypeError("Metadata JSON must be an object.")

    entries_value = raw.get("entries")
    if not isinstance(entries_value, list):
        return [raw]

    if not entries_value:
        raise MetadataRefused("Metadata JSON does not contain any entries.")

    legal_header: str | None = None
    raw_legal_header = raw.get("legalHeader")
    if isinstance(raw_legal_header, str) and raw_legal_header.strip():
        legal_header = raw_legal_header.strip()

    expanded: list[Mapping[str, Any]] = []
    for index, entry in enumerate(entries_value):
        if not isinstance(entry, Mapping):
            raise MetadataRefused(f"Entry {index + 1} is not a JSON object.")

        cloned = _clone_json_value(entry)
        if not isinstance(cloned, dict):
            raise MetadataRefused(f"Entry {index + 1} could not be cloned into a JSON object.")

        if legal_header and "legalHeader" not in cloned:
            cloned["legalHeader"] = legal_header

        expanded.append(cloned)

    return expanded


def _normalise_aaguid(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip().replace("-", "").lower()
    return cleaned or None


def _extract_entry_aaguid(entry: MetadataBlobPayloadEntry) -> str | None:
    direct = _normalise_aaguid(getattr(entry, "aaguid", None))
    if direct:
        return direct

    statement = getattr(entry, "metadata_statement", None)
    if statement is None:
        statement = getattr(entry, "metadataStatement", None)
    if isinstance(statement, Mapping):
        return _normalise_aaguid(statement.get("aaguid"))
    return None
