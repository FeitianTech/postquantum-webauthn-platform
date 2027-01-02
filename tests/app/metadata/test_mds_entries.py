"""``mds.entries``: an uploaded metadata statement read into a MetadataBlobPayloadEntry."""

from __future__ import annotations

import dataclasses
import json
import typing
from collections.abc import Sequence
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from fido2.mds3 import MetadataBlobPayloadEntry
from hypothesis import given
from hypothesis import strategies as st

from server.app.mds import entries as mds_entries
from tests.app.metadata.upload_entries import _entry_payload

AAGUID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"


def test_an_entry_keeps_its_fields_trimmed_and_drops_blank_ones():
    entry, legal_header, payload = mds_entries.build_metadata_entry_components(
        {
            "timeOfLastStatusChange": " 2026-01-01 ",
            "attestationCertificateKeyIdentifiers": ["ab", "   ", 42],
            "aaid": " id#1 ",
            "aaguid": "   ",
            "statusReports": [{"status": "NOT_FIDO_CERTIFIED"}, None],
            "metadataStatement": {"description": "demo", "icon": None},
        }
    )

    assert legal_header is None
    assert payload["timeOfLastStatusChange"] == "2026-01-01"
    assert payload["attestationCertificateKeyIdentifiers"] == ["ab"]
    assert payload["aaid"] == "id#1"
    assert "aaguid" not in payload
    assert payload["statusReports"] == [{"status": "NOT_FIDO_CERTIFIED"}]
    assert "icon" not in payload["metadataStatement"]
    assert entry.metadata_statement.description == "demo"


def test_an_entry_without_a_status_change_time_is_dated_today():
    _, _, payload = mds_entries.build_metadata_entry_components({"timeOfLastStatusChange": "   ", "metadataStatement": {}})

    assert payload["timeOfLastStatusChange"] == datetime.now(timezone.utc).date().isoformat()


def test_a_statement_given_without_its_entry_is_read_as_its_own_statement():
    _, legal_header, payload = mds_entries.build_metadata_entry_components(
        {"aaguid": AAGUID, "description": "flat", "legalHeader": " Legal ", "timeOfLastStatusChange": "2026-01-01"}
    )

    assert payload["aaguid"] == AAGUID
    assert legal_header == "Legal"
    assert payload["metadataStatement"]["description"] == "flat"
    # The statement is the upload itself, so it keeps the header as it was given.
    assert payload["metadataStatement"]["legalHeader"] == " Legal "
    # The entry's own fields are not the statement's.
    assert "aaguid" not in payload["metadataStatement"]
    assert "timeOfLastStatusChange" not in payload["metadataStatement"]


def test_an_upload_that_is_no_object_is_refused():
    with pytest.raises(TypeError, match="must be an object"):
        mds_entries.build_metadata_entry_components("not-a-mapping")
    with pytest.raises(TypeError, match="must be an object"):
        mds_entries.expand_metadata_entry_payloads("not-a-mapping")


def test_an_entry_fido2_cannot_read_is_refused_with_a_sentence_of_its_own():
    with pytest.raises(mds_entries.MetadataRefused) as refused:
        mds_entries.build_metadata_entry_components({"metadataStatement": {"aaguid": [5]}})

    assert str(refused.value) == mds_entries.UNREADABLE_ENTRY
    assert isinstance(refused.value.__cause__, AttributeError)


def test_an_entry_with_a_number_where_fido2_reads_bytes_is_refused_by_that_members_name():
    with pytest.raises(mds_entries.MetadataRefused) as refused:
        mds_entries.build_metadata_entry_components({"rogueListHash": 5, "metadataStatement": {"description": "demo"}})

    assert str(refused.value) == "rogueListHash must be text, not a number."


def test_text_in_the_place_of_a_list_is_read_as_the_one_item_it_holds():
    names = ("authenticationAlgorithms", "publicKeyAlgAndEncodings", "attestationCertificateKeyIdentifiers")

    entry, _, payload = mds_entries.build_metadata_entry_components(
        {
            "statusReports": [{"status": "FIDO_CERTIFIED", "certificationProfiles": "ab12"}],
            "metadataStatement": dict.fromkeys(names, "ab12"),
        }
    )

    assert [payload["metadataStatement"][name] for name in names] == [["ab12"]] * 3
    assert payload["statusReports"] == [{"status": "FIDO_CERTIFIED", "certificationProfiles": ["ab12"]}]
    assert entry.metadata_statement.authentication_algorithms == ["ab12"]
    assert entry.metadata_statement.attestation_certificate_key_identifiers == [b"\xab\x12"]
    assert entry.status_reports[0].certification_profiles == ["ab12"]


@pytest.mark.parametrize("beside", [{"description": "Bare"}, {"metadataStatement": {}}], ids=["bare-statement", "entry"])
@pytest.mark.parametrize(("text", "kept"), [(" ab12 ", ["ab12"]), ("not hex", None), ("  ", None)])
def test_an_entrys_one_key_identifier_given_as_text_is_read_and_text_that_is_not_hex_dropped(beside, text, kept):
    entry, _, payload = mds_entries.build_metadata_entry_components({"attestationCertificateKeyIdentifiers": text, **beside})

    assert payload.get("attestationCertificateKeyIdentifiers") == kept
    assert entry.attestation_certificate_key_identifiers == (kept and [bytes.fromhex(*kept)])


def _list_members(cls: type, path: tuple = ()) -> list[tuple]:
    """Where ``cls`` declares a list, in itself, its lists and the classes they hold: each a path into its JSON."""

    hints = typing.get_type_hints(cls)
    return [found for field in dataclasses.fields(cls) for found in _lists_in(hints[field.name], (*path, cls._get_field_key(field)))]


def _lists_in(declared, path: tuple) -> list[tuple]:
    if typing.get_origin(declared) in (typing.Union, type(int | None)):
        declared = typing.get_args(declared)[0]
    origin = typing.get_origin(declared)
    if origin is not None and issubclass(origin, Sequence):
        return [path, *_lists_in(typing.get_args(declared)[0], (*path, 0))]
    return _list_members(declared, path) if dataclasses.is_dataclass(declared) else []


@pytest.mark.parametrize("path", _list_members(MetadataBlobPayloadEntry), ids=lambda path: ".".join(map(str, path)))
def test_no_list_fido2_declares_is_read_from_text_letter_by_letter(path):
    # Letters that each read as a text, as a number and, in hex, as no bytes.
    for text in ("xyz", "123", "   "):
        value = text
        for part in reversed(path):
            value = [value] if part == 0 else {part: value}
        value.setdefault("metadataStatement", {})
        if path[:2] == ("statusReports", 0):
            value["statusReports"][0]["status"] = "FIDO_CERTIFIED"
        try:
            read = mds_entries.build_metadata_entry_components(value)[0]
        except mds_entries.MetadataRefused:
            continue
        for part in path:
            read = read[part] if part == 0 else read.get(part, ())
        assert len(read) < len(text)


def test_a_single_entry_upload_is_one_entry_and_a_blob_shaped_one_its_entries():
    single = {"metadataStatement": {"description": "single-entry"}}
    blob_shaped = {"legalHeader": "L", "entries": [{"metadataStatement": {}}, {"metadataStatement": {}, "legalHeader": "own"}]}

    assert mds_entries.expand_metadata_entry_payloads(single) == [single]
    assert [entry["legalHeader"] for entry in mds_entries.expand_metadata_entry_payloads(blob_shaped)] == ["L", "own"]


@pytest.mark.parametrize(
    ("raw", "error"),
    [
        ({"entries": []}, "does not contain any entries"),
        ({"entries": ["not-a-mapping"]}, "Entry 1 is not a JSON object"),
        # What JSON never holds: only a direct call gives the reader one.
        ({"entries": [{"metadataStatement": object()}]}, "Entry 1 could not be cloned into a JSON object"),
    ],
)
def test_a_blob_shaped_upload_without_readable_entries_is_refused(raw, error):
    with pytest.raises(ValueError, match=error):
        mds_entries.expand_metadata_entry_payloads(raw)


@pytest.mark.parametrize(
    ("entry", "aaguid"),
    [
        (SimpleNamespace(aaguid=AAGUID), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        (SimpleNamespace(aaguid=None, metadata_statement={"aaguid": AAGUID.upper()}), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        (SimpleNamespace(aaguid=None, metadata_statement=None, metadataStatement="not-a-mapping"), None),
        (SimpleNamespace(aaguid=123, metadata_statement=None), None),
    ],
)
def test_an_entrys_aaguid_is_its_own_or_else_its_statements(entry, aaguid):
    assert mds_entries._extract_entry_aaguid(entry) == aaguid


BIOMETRIC_REPORT = {
    "certLevel": 1,
    "modality": "fingerprint_internal",
    "effectiveDate": "2026-02-01",
    "certificationDescriptor": "Fixture Fingerprint",
    "certificateNumber": "FIDO-BIO-001",
    "certificationPolicyVersion": "1.0.4",
    "certificationRequirementsVersion": "1.1",
}


def _entry_with_a_biometric_report() -> dict:
    return {
        "aaguid": "b10b10b1-0000-4000-8000-000000000001",
        "statusReports": [],
        "timeOfLastStatusChange": "2026-02-01",
        "biometricStatusReports": [BIOMETRIC_REPORT],
    }


def test_an_entry_with_a_biometric_report_as_mds3_writes_it_is_read_without_it():
    with pytest.raises(ValueError):
        MetadataBlobPayloadEntry.from_dict(_entry_with_a_biometric_report())

    entry = mds_entries.parse_entry(_entry_with_a_biometric_report())

    assert str(entry.aaguid) == "b10b10b1-0000-4000-8000-000000000001"
    assert entry.biometric_status_reports is None


def test_a_payload_whose_entry_has_a_biometric_report_is_read():
    payload = {"legalHeader": "", "no": 1, "nextUpdate": "2026-12-01", "entries": [_entry_with_a_biometric_report()]}

    assert len(mds_entries.parse_payload(payload).entries) == 1
    assert payload["entries"][0]["biometricStatusReports"] == [BIOMETRIC_REPORT]


def _passkey_provider_entry() -> dict:
    """A passkey provider's entry as MDS no. 290 has Dashlane's: no
    ``userVerificationDetails`` and no ``attachmentHint``."""

    return {
        "aaguid": "531126d6-e717-415c-9320-3d9aa6981239",
        "metadataStatement": {
            "aaguid": "531126d6-e717-415c-9320-3d9aa6981239",
            "description": "Passkey provider",
            "authenticatorVersion": 1,
            "protocolFamily": "fido2",
            "schema": 3,
            "upv": [{"major": 1, "minor": 0}],
            "authenticationAlgorithms": ["secp256r1_ecdsa_sha256_raw"],
            "publicKeyAlgAndEncodings": ["cose"],
            "attestationTypes": ["none"],
            "keyProtection": ["software"],
            "matcherProtection": ["software"],
            "tcDisplay": [],
            "attestationRootCertificates": [],
            "multiDeviceCredentialSupport": "explicit",
        },
        "statusReports": [{"status": "NOT_FIDO_CERTIFIED", "effectiveDate": "2026-09-30"}],
        "timeOfLastStatusChange": "2026-09-30",
    }


def test_a_passkey_providers_statement_without_verification_details_or_attachment_hint_is_read():
    with pytest.raises(TypeError):
        MetadataBlobPayloadEntry.from_dict(_passkey_provider_entry())

    entry = mds_entries.parse_entry(_passkey_provider_entry())

    assert entry.metadata_statement.user_verification_details == []
    assert entry.metadata_statement.attachment_hint == []


def test_a_payload_with_a_passkey_providers_entry_is_read_and_left_as_it_was():
    payload = {"legalHeader": "", "no": 290, "nextUpdate": "2026-11-01", "entries": [_passkey_provider_entry()]}

    assert len(mds_entries.parse_payload(payload).entries) == 1
    assert "attachmentHint" not in payload["entries"][0]["metadataStatement"]


def test_an_uploaded_blob_entry_keeps_every_entry_level_field():
    raw = {
        **_entry_with_a_biometric_report(),
        "rogueListURL": "https://upload.example/rogue.json",
        "rogueListHash": "00" * 32,
        "fixtureFutureField": {"kept": True},
        "legalHeader": "Upload Legal",
        "metadataStatement": {"description": "Uploaded"},
    }

    entry, legal_header, payload = mds_entries.build_metadata_entry_components(raw)

    assert payload["biometricStatusReports"] == [BIOMETRIC_REPORT]
    assert (payload["rogueListURL"], payload["rogueListHash"]) == ("https://upload.example/rogue.json", "00" * 32)
    assert payload["fixtureFutureField"] == {"kept": True}
    assert "legalHeader" not in payload and legal_header == "Upload Legal"
    assert entry.rogue_list_url == "https://upload.example/rogue.json"


def test_an_uploaded_statement_on_its_own_has_only_the_entry_fields_it_names():
    _entry, _legal_header, payload = mds_entries.build_metadata_entry_components(
        {"description": "Flat", "aaguid": "b10b10b1-0000-4000-8000-000000000001", "rogueListURL": "https://x.example"}
    )

    assert set(payload) == {"statusReports", "timeOfLastStatusChange", "aaguid", "metadataStatement"}
    assert payload["metadataStatement"]["rogueListURL"] == "https://x.example"


def test_status_reports_keep_only_the_objects():
    reports = mds_entries._normalise_status_reports(
        {
            "statusReports": [
                {"status": "NOT_FIDO_CERTIFIED"},
                "skip",
                {"status": "FIDO_CERTIFIED"},
            ]
        }
    )
    assert reports == [
        {"status": "NOT_FIDO_CERTIFIED"},
        {"status": "FIDO_CERTIFIED"},
    ]


def test_attestation_key_identifiers_keep_only_trimmed_text():
    identifiers = mds_entries._normalise_attestation_identifiers(
        {"attestationCertificateKeyIdentifiers": [" id-1 ", "", 1, "id-2"]}
    )
    assert identifiers == ["id-1", "id-2"]


def test_a_statement_gets_the_legal_header_and_defaults_for_fields_that_do_not_read():
    statement, legal = mds_entries._normalise_metadata_statement(
        {
            "legalHeader": " Demo legal ",
            "metadataStatement": {
                "description": 123,
                "authenticatorVersion": "bad",
                "schema": "bad",
            },
        }
    )
    assert legal == "Demo legal"
    assert statement["legalHeader"] == "Demo legal"
    assert statement["description"] == ""
    assert statement["authenticatorVersion"] == 0
    assert statement["schema"] == 3
    assert isinstance(statement["attestationRootCertificates"], list)


def test_entry_aaguids_are_normalized_and_read_from_a_statement():
    session_payload = _entry_payload(aaguid='AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA', description='Session metadata')
    session_entry = MetadataBlobPayloadEntry.from_dict(session_payload)
    assert mds_entries._normalise_aaguid(' AAAA-BBBB-CCCC-DDDD-EEEEFFFF0000 ') == 'aaaabbbbccccddddeeeeffff0000'
    assert mds_entries._extract_entry_aaguid(session_entry) is None

    class _MappingBackedEntry:
        aaguid = None
        metadata_statement = {'aaguid': 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'}
    assert mds_entries._extract_entry_aaguid(_MappingBackedEntry()) == 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'


def test_json_clone_copies_values_and_refuses_non_json_values(metadata_state, monkeypatch):
    assert mds_entries._clone_json_value({'a': [1, 2]}) == {'a': [1, 2]}
    assert mds_entries._clone_json_value(object()) is None


@given(st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False, allow_infinity=False) | st.text(),
    lambda values: st.lists(values) | st.dictionaries(st.text(), values),
))
def test_an_entrys_length_once_written_out_is_what_the_writer_gives(value):
    assert mds_entries.indented_length(value) == len(json.dumps(value, indent=2, sort_keys=True))


def test_the_memory_an_entry_holds_counts_wide_texts_as_they_are_kept_and_shared_ones_each_time():
    plain, wide = "a" * 100_000, "\U0001F600" + "a" * 100_000

    def held(value):
        return round(mds_entries.memory_held(value) / 100_000)

    assert [held(value) for value in (plain, {"key": plain}, {plain: None}, [[plain]], wide, [wide, {"key": wide}])] == [1, 1, 1, 1, 4, 8]
    assert mds_entries.memory_held([0] * 1_000) >= 1_000 * 28


def test_build_metadata_entry_components_and_expand_payloads(metadata_state):
    raw = {
        "legalHeader": "Demo legal",
        "aaguid": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        "metadataStatement": {
            "description": "Demo authenticator",
        },
        "statusReports": [{"status": "NOT_FIDO_CERTIFIED"}],
    }

    entry, legal_header, payload = mds_entries.build_metadata_entry_components(raw)

    assert legal_header == "Demo legal"
    assert payload["metadataStatement"]["description"] == "Demo authenticator"
    assert payload["metadataStatement"]["attestationRootCertificates"] == []
    assert payload["statusReports"][0]["status"] == "NOT_FIDO_CERTIFIED"
    assert entry["metadataStatement"]["description"] == "Demo authenticator"

    expanded = mds_entries.expand_metadata_entry_payloads(
        {
            "legalHeader": "Bulk legal",
            "entries": [
                {"metadataStatement": {"description": "First"}},
                {"metadataStatement": {"description": "Second"}},
            ],
        }
    )
    assert len(expanded) == 2
    assert all(item.get("legalHeader") == "Bulk legal" for item in expanded)

    with pytest.raises(ValueError, match="does not contain any entries"):
        mds_entries.expand_metadata_entry_payloads({"entries": []})

    with pytest.raises(ValueError, match="is not a JSON object"):
        mds_entries.expand_metadata_entry_payloads({"entries": ["bad-entry"]})
