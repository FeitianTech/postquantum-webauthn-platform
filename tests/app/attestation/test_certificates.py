"""``webauthn.attestation.certificates``: an attestation certificate as the views show it,
and the attestation details a registration response gives."""

from __future__ import annotations

import base64
import hashlib
import time
import tracemalloc
from types import SimpleNamespace

import pytest
from cryptography import x509
from fido2 import cbor

from server.app.webauthn.attestation import certificates as attestation_certificates
from server.app.webauthn.attestation import constants as attestation_constants
from tests.app.characterization import material
from tests.app.security import ceremony_helpers

EC_PUBLIC_KEY_OID = bytes.fromhex("06072a8648ce3d0201")  # id-ecPublicKey
UNKNOWN_KEY_OID = bytes.fromhex("06072a8648ce3d0209")  # 1.2.840.10045.2.9, which nothing names
CERTIFICATE = material.certificate(material.ec_key("certificates-test").public_key(), common_name="Leaf", serial=0x5E)
PADDING_OID = x509.ObjectIdentifier("1.3.6.1.4.1.99999.2")


def _registration_with_x5c(x5c):
    authenticator = ceremony_helpers.Authenticator()
    payload = ceremony_helpers.registration_payload(authenticator, challenge=b"challenge")
    attestation = ceremony_helpers.attestation_object(
        authenticator.authenticator_data(), fmt="packed", att_stmt={"x5c": x5c}
    )
    payload["response"]["attestationObject"] = ceremony_helpers.b64u(attestation)
    return payload


def _certificate_of(size: int) -> bytes:
    """A real certificate, padded with an extension of its own to exactly ``size`` bytes of DER."""

    padding = 0
    while True:
        certificate = material.certificate(
            material.ec_key("certificates-test").public_key(),
            common_name="Padded",
            serial=0x61,
            extensions=[(x509.UnrecognizedExtension(PADDING_OID, bytes(padding)), False)],
        )
        if len(certificate) == size:
            return certificate
        padding += size - len(certificate)


def test_a_certificate_whose_key_cryptography_cannot_load_is_described_from_its_key_info():
    certificate = CERTIFICATE.replace(EC_PUBLIC_KEY_OID, UNKNOWN_KEY_OID)

    serialized = attestation_certificates.serialize_attestation_certificate(certificate)

    assert serialized["publicKeyInfo"] == {"type": "Unknown", "algorithm": {"name": "Unknown", "oid": "1.2.840.10045.2.9"}}
    assert "    Type: Unknown\n    Algorithm OID: 1.2.840.10045.2.9" in serialized["summary"]


# The subject's common name written as an INTEGER: cryptography loads the
# certificate, and refuses the subject only when it is read.
MALFORMED_SUBJECT = CERTIFICATE.replace(b"\x0c\x04Leaf", b"\x02\x04Leaf")


@pytest.mark.parametrize(
    ("certificate", "parse_error"),
    [
        pytest.param(MALFORMED_SUBJECT, 'location: ["subject"]', id="malformed-subject"),
        # A BIT STRING common name: cryptography reads it, then will not type it.
        pytest.param(
            material.with_unreadable_subject(CERTIFICATE, "Leaf"), "X500_UNIQUE_IDENTIFIER", id="unreadable-subject"
        ),
        pytest.param(
            material.with_extension_twice(material.ec_key("certificates-test").public_key(), common_name="Twice", serial=0x5F),
            "Duplicate 1.3.6.1.4.1.99999.1 extension found",
            id="extension-twice",
        ),
        pytest.param(
            material.with_x400_alternative_name(material.ec_key("certificates-test").public_key(), common_name="X400", serial=0x60),
            "x400Address/EDIPartyName are not supported types",
            id="x400-alternative-name",
        ),
    ],
)
def test_a_certificate_malformed_past_its_load_is_reported_as_what_went_wrong(certificate, parse_error):
    serialized = attestation_certificates.serialize_attestation_certificate(certificate)

    assert serialized["error"].startswith("Unable to parse attestation certificate: ")
    assert parse_error in serialized["parseError"]
    assert serialized["raw"] == certificate.hex()
    assert serialized["summary"].startswith("Unable to parse attestation certificate using cryptography.x509.")


def test_an_attestation_statement_that_is_no_map_has_no_certificates():
    authenticator = ceremony_helpers.Authenticator()
    payload = ceremony_helpers.registration_payload(authenticator, challenge=b"challenge")
    attestation = cbor.encode({"fmt": "none", "attStmt": [1], "authData": authenticator.authenticator_data()})
    payload["response"]["attestationObject"] = ceremony_helpers.b64u(attestation)

    fmt, _client_data, _extensions, chain = attestation_certificates.extract_attestation_details(payload)

    assert (fmt, chain) == ("none", [])


def test_each_x5c_entry_is_serialised_or_reported_as_what_went_wrong():
    details = attestation_certificates.extract_attestation_details(
        _registration_with_x5c(["%%%", b"", b"junk", CERTIFICATE])
    )
    fmt, _client_data, _extensions, chain = details

    assert fmt == "packed"
    assert chain[0] == {"error": "Unable to decode attestation certificate bytes."}
    assert chain[1] == {"error": "Unable to parse attestation certificate."}
    assert chain[2]["error"].startswith("Unable to parse attestation certificate: ")
    assert chain[3]["subject"] == "CN=Leaf,OU=Authenticator Attestation,O=Characterization Test,C=SE"


def _without(mapping, *keys):
    return {key: value for key, value in mapping.items() if key not in keys}


def test_a_registration_keeps_each_certificate_value_in_one_form():
    generated = material.generated_certificates()
    chain = [generated["generated-ml-dsa-44"], generated["generated-ed25519"], CERTIFICATE, b"junk"]
    full = [attestation_certificates.serialize_attestation_certificate(der) for der in chain]

    *_, kept = attestation_certificates.extract_attestation_details(_registration_with_x5c(chain))

    mldsa, ed25519, ec, junk = full
    assert kept[0] == {
        **_without(mldsa, "pem", "summary"),
        "signature": _without(mldsa["signature"], "colon", "lines"),
        "publicKeyInfo": _without(mldsa["publicKeyInfo"], "publicKeyHex", "publicKeyHexLines"),
    }
    # An EdDSA key's hex is its only raw form: it stays.
    assert kept[1] == {**_without(ed25519, "pem", "summary"), "signature": _without(ed25519["signature"], "colon", "lines")}
    assert "publicKeyHex" in kept[1]["publicKeyInfo"]
    assert kept[2] == {**_without(ec, "pem", "summary"), "signature": _without(ec["signature"], "colon", "lines")}
    # One cryptography could not read keeps its DER once too, and the error.
    assert kept[3] == _without(junk, "pem", "raw", "summary")
    assert kept[3]["derBase64"] == base64.b64encode(b"junk").decode()


@pytest.mark.parametrize("entry", [5, [0x30, 0x00], True], ids=["int", "list", "bool"])
def test_an_x5c_entry_that_is_no_byte_string_text_or_view_is_undecodable(entry):
    *_, chain = attestation_certificates.extract_attestation_details(_registration_with_x5c([entry]))

    assert chain == [{"error": "Unable to decode attestation certificate bytes."}]


def test_an_integer_x5c_entry_allocates_nothing_for_its_value():
    payload = _registration_with_x5c([10**9])

    tracemalloc.start()
    try:
        *_, chain = attestation_certificates.extract_attestation_details(payload)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert chain == [{"error": "Unable to decode attestation certificate bytes."}]
    assert peak < 1_000_000


def test_a_certificate_at_the_size_limit_is_read():
    certificate = _certificate_of(attestation_constants.MAX_ATTESTATION_CERTIFICATE_BYTES)

    *_, chain = attestation_certificates.extract_attestation_details(_registration_with_x5c([certificate]))

    assert chain[0]["subject"] == "CN=Padded,OU=Authenticator Attestation,O=Characterization Test,C=SE"


def test_a_certificate_one_byte_over_the_size_limit_is_refused_unparsed(monkeypatch):
    parsed = []
    monkeypatch.setattr(attestation_certificates, "serialize_attestation_certificate", parsed.append)
    certificate = _certificate_of(attestation_constants.MAX_ATTESTATION_CERTIFICATE_BYTES + 1)

    *_, chain = attestation_certificates.extract_attestation_details(_registration_with_x5c([certificate]))

    assert chain == [{"error": "Certificate is larger than 65536 bytes."}]
    assert parsed == []


def _certificate_with_extensions(count: int) -> bytes:
    return material.certificate(
        material.ec_key("certificates-test").public_key(),
        common_name="Many",
        serial=0x62,
        extensions=[(x509.UnrecognizedExtension(x509.ObjectIdentifier(f"1.3.6.1.4.1.99999.3.{n}"), b""), False) for n in range(count)],
    )


def test_a_certificate_of_a_hundred_extensions_is_written_out_and_one_of_more_shown_unread():
    limit = attestation_constants.MAX_CERTIFICATE_EXTENSIONS
    over = _certificate_with_extensions(limit + 1)

    written_out = attestation_certificates.serialize_attestation_certificate(_certificate_with_extensions(limit))
    unread = attestation_certificates.serialize_attestation_certificate(over)

    assert limit == len(written_out["extensions"]) == 100
    assert unread["parseError"] == "the certificate holds 101 extensions, and at most 100 are written out"
    assert unread["raw"] == over.hex()
    assert "extensions" not in unread


def test_a_chain_over_the_length_limit_keeps_its_first_ten_certificates():
    *_, chain = attestation_certificates.extract_attestation_details(_registration_with_x5c([CERTIFICATE] * 10 + [b"junk"]))

    assert [entry["subject"] for entry in chain[:10]] == [
        "CN=Leaf,OU=Authenticator Attestation,O=Characterization Test,C=SE"
    ] * 10
    assert chain[10:] == [{"error": "Chain is longer than 10 certificates; the rest were not read."}]


@pytest.mark.parametrize("response", [["not-a-mapping"], {"not": "a registration"}])
def test_a_response_that_is_no_registration_has_no_attestation_details(response):
    assert attestation_certificates.extract_attestation_details(response) == ("none", None, {}, [])


@pytest.mark.parametrize(
    ("entry", "expected"),
    [
        (base64.b64encode(b"\xfb\xef\xbe").decode("ascii"), b"\xfb\xef\xbe"),
        # Standard base64 first, then base64url; each exact, so neither reads a shorter certificate.
        (base64.urlsafe_b64encode(b"\xfb\xef\xbe").decode("ascii").rstrip("="), b"\xfb\xef\xbe"),
        ("not a certificate!", None),
        ({"derBase64": "A"}, None),
        # A PEM body of "@@@" is nothing, not b"" from a decoder that dropped every character.
        ({"pem": "-----BEGIN CERTIFICATE-----\n@@@\n-----END CERTIFICATE-----"}, None),
    ],
)
def test_an_x5c_entry_is_read_from_base64_base64url_or_the_views_own_fields(entry, expected):
    assert attestation_certificates._coerce_attestation_certificate_bytes(entry) == expected


# What cryptography and fido2 never hand over only a direct call reaches.


def test_a_signature_hash_without_a_name_is_named_by_its_class():
    class Sha3Hash:
        pass

    certificate = SimpleNamespace(signature_hash_algorithm=Sha3Hash())

    assert attestation_certificates._signature_hash(certificate) == {"name": "Sha3Hash"}


def test_the_pem_holds_the_base64_in_lines_of_64_characters():
    pem = attestation_certificates.serialize_attestation_certificate(bytes(100))["pem"]

    lines = pem.split("\n")
    assert lines[0] == "-----BEGIN CERTIFICATE-----"
    assert lines[-1] == "-----END CERTIFICATE-----"
    # 100 bytes are 136 base64 characters.
    assert [len(line) for line in lines[1:-1]] == [64, 64, 8]
    assert "".join(lines[1:-1]) == base64.b64encode(bytes(100)).decode("ascii")


def test_a_long_pem_body_is_wrapped_in_time_linear_in_its_length():
    # textwrap, given one word of 6 million characters, takes about 5 s. Processor time: a busy machine adds none.
    body = "A" * 6_000_000

    start = time.process_time()
    pem = attestation_certificates._pem(body)
    elapsed = time.process_time() - start

    lines = pem.split("\n")
    assert len(lines) == 6_000_000 // 64 + 2
    assert {len(line) for line in lines[1:-1]} == {64}
    assert elapsed < 1


def test_serialize_attestation_certificate_returns_none_for_empty_bytes():
    assert attestation_certificates.serialize_attestation_certificate(b"") is None


def test_serialize_attestation_certificate_returns_fallback_shape_for_malformed_der():
    malformed_der = b"\x30\x82\x01\x00"

    result = attestation_certificates.serialize_attestation_certificate(malformed_der)

    assert isinstance(result, dict)
    assert result["error"].startswith("Unable to parse attestation certificate:")
    assert isinstance(result["parseError"], str)
    assert result["raw"] == malformed_der.hex()
    assert result["derBase64"] == base64.b64encode(malformed_der).decode("ascii")
    assert result["pem"].startswith("-----BEGIN CERTIFICATE-----")
    assert result["pem"].strip().endswith("-----END CERTIFICATE-----")
    assert result["fingerprints"] == {
        "sha256": hashlib.sha256(malformed_der).hexdigest(),
        "sha1": hashlib.sha1(malformed_der).hexdigest(),
        "md5": hashlib.md5(malformed_der).hexdigest(),
    }
    assert isinstance(result["publicKeyInfo"], dict)
    assert "summary" in result
