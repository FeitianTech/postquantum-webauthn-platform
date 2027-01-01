"""``decoder.decode.attestation_object``: an attestation object's certificate, as the decoder reads it."""
from __future__ import annotations

import datetime
import json
import tracemalloc

import cbor2
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtensionOID, NameOID

from server.app.decoder.decode import attestation_object as decode_attestation_object
from server.app.decoder.decode.text import decode_payload_text
from tests.app.characterization import material
from tests.app.security import ceremony_helpers


def test_the_first_x5c_entry_is_serialised_even_when_it_is_not_a_certificate():
    certificate = decode_attestation_object.extract_certificate({"x5c": ["AQI="]})

    assert certificate["error"].startswith("Unable to parse attestation certificate: ")
    assert certificate["raw"] == "0102"


@pytest.mark.parametrize(
    "statement",
    [
        "not-a-map",
        {},
        {"x5c": []},
        {"x5c": ["A"]},
        {"x5c": ["%%"]},
        {"x5c": [{"not": "bytes"}]},
        {"x5c": [{1: 2}]},
        {"x5c": [[48, 130]]},
        {"x5c": [True]},
        {"x5c": [7]},
    ],
)
def test_a_statement_without_a_readable_first_certificate_has_none(statement):
    assert decode_attestation_object.extract_certificate(statement) is None


def test_an_integer_first_x5c_entry_allocates_nothing_for_its_value():
    attestation = cbor2.dumps(
        {"fmt": "packed", "authData": bytes(32) + b"\x01" + bytes(4), "attStmt": {"alg": -7, "sig": b"s", "x5c": [10**6]}}
    )

    tracemalloc.start()
    try:
        details, _node, _end = decode_attestation_object.read(attestation)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    # The statement is shown as sent; no certificate is read from a number.
    assert details["attestationStatement"]["x5c"] == [10**6]
    assert "attestationCertificate" not in details
    assert peak < 100_000


def test_a_certificate_whose_extensions_cannot_be_read_is_shown_as_unparsed():
    # It loads, but reading its extensions fails: basic constraints holding no valid DER.
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Unreadable extension")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(datetime.datetime(2020, 1, 1))
        .not_valid_after(datetime.datetime(2030, 1, 1))
        .add_extension(x509.UnrecognizedExtension(ExtensionOID.BASIC_CONSTRAINTS, b"\x00\x01"), critical=False)
        .sign(key, hashes.SHA256())
    )

    der = certificate.public_bytes(serialization.Encoding.DER)

    shown = decode_attestation_object.extract_certificate({"x5c": [der]})

    # As one that does not load is: what failed, and the bytes as sent.
    assert shown["error"].startswith("Unable to parse attestation certificate: ")
    assert shown["raw"] == der.hex()


def _certificates(count: int) -> list[bytes]:
    key = material.ec_key("attestation-object-chain").public_key()
    return [material.certificate(key, common_name=f"Certificate {number}", serial=number + 1) for number in range(count)]


def _shown_chains(chain: list) -> list[list]:
    """What ``attStmt.x5c`` shows for ``chain``, in an attestation object and in a registration's JSON."""

    attestation = ceremony_helpers.b64u(
        cbor2.dumps(
            {
                "fmt": "packed",
                "attStmt": {"alg": -7, "sig": b"s", "x5c": chain},
                "authData": ceremony_helpers.Authenticator().authenticator_data(),
            }
        )
    )
    registration = {"id": "AQ", "rawId": "AQ", "type": "public-key", "response": {"attestationObject": attestation}}
    answers = [decode_payload_text(attestation), decode_payload_text(json.dumps(registration))]
    return [answer["data"]["attestationObject"]["attStmt"]["x5c"] for answer in answers]


@pytest.mark.parametrize("count", [2, 3, 10])
def test_a_chain_is_shown_whole_and_in_order(count):
    chain = _certificates(count)

    for shown in _shown_chains(chain):
        assert [entry["raw"] for entry in shown] == [der.hex() for der in chain]
        assert [entry["parsedX5c"]["subjectCommonNames"] for entry in shown] == [[f"Certificate {n}"] for n in range(count)]


def test_what_does_not_read_in_a_chain_keeps_its_place_and_says_so():
    first, last = _certificates(2)

    for shown in _shown_chains([first, b"\x30\xff\xfe", b"", 7, last]):
        assert [entry if entry == 7 else entry["raw"] for entry in shown] == [first.hex(), "30fffe", "", 7, last.hex()]
        assert ["parseError" in entry["parsedX5c"] for entry in shown if entry != 7] == [False, True, True, False]
