"""``attestation.evaluation``: each step of checking an attestation against FIDO metadata.

The metadata and the registrations are the MDS characterization record's (a
P-256 root that signed the attestation certificate, one of the same name with
another key, an entry found by key identifier); the tests here reach the steps
that record does not show on its own.
"""
from __future__ import annotations

import base64
import hashlib
import itertools
import json

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from fido2 import cbor
from fido2.attestation import UnsupportedType
from fido2.mds3 import MdsAttestationVerifier, MetadataBlobPayload
from fido2.webauthn import RegistrationResponse

from server.app.webauthn.attestation import evaluation
from tests.app.characterization import material
from tests.app.characterization import (
    test_attestation_mds_characterization as mds_record,
)
from tests.app.metadata import mds_fixture
from tests.app.security.ceremony_helpers import b64u


def _attestation(name: str):
    registration = RegistrationResponse.from_dict(mds_record._cases()[name])
    client_data = registration.response.client_data
    return registration.response.attestation_object, hashlib.sha256(client_data).digest()


def _evaluate(name: str, verifier=None) -> evaluation.MdsEvaluation:
    attestation_object, client_data_hash = _attestation(name)
    return evaluation.evaluate_attestation(verifier or mds_record._verifier(), attestation_object, client_data_hash)


def _verifier_with(*, roots: list[bytes], status_reports: list[dict] | None = None) -> MdsAttestationVerifier:
    template = json.loads(mds_fixture.CUSTOM_METADATA_PATH.read_text(encoding="utf-8"))["entries"][0]
    entry = mds_record._entry(template, aaguid=mds_record.AAGUID, roots=roots)
    if status_reports is not None:
        entry["statusReports"] = status_reports
    payload = {"legalHeader": "Evaluation metadata", "no": 1, "nextUpdate": "2099-12-31", "entries": [entry]}
    return MdsAttestationVerifier(MetadataBlobPayload.from_dict(payload))


def test_a_trust_path_that_ends_in_the_entrys_root_verifies():
    outcome = _evaluate("x5c-listed")

    assert outcome.trust_path.errors == []
    assert outcome.trust_path.chain_valid is True
    assert outcome.trust_path.ca_certificate == mds_record._root("mds-root")
    assert outcome.metadata_entry.metadata_statement.description == f"Characterization {mds_record.AAGUID.hex()}"
    assert outcome.metadata_lookup_source == "aaguid"


def test_a_root_of_the_same_name_with_another_key_does_not():
    outcome = _evaluate("x5c-wrong-root")

    assert outcome.trust_path.chain_valid is False
    assert outcome.trust_path.errors == ["certificate_chain_invalid"]
    assert outcome.metadata_lookup_source == "aaguid"


def test_an_authenticator_without_an_aaguid_is_found_by_key_identifier():
    outcome = _evaluate("x5c-by-key-identifier")

    assert outcome.trust_path.chain_valid is True
    assert outcome.metadata_lookup_source == "chain"


def test_an_authenticator_the_metadata_does_not_list_has_no_root():
    outcome = _evaluate("x5c-unlisted")

    assert outcome.trust_path.errors == ["attestation_root_not_found", "metadata_entry_missing"]
    assert outcome.metadata_entry is None
    assert outcome.metadata_lookup_source is None


def test_a_trust_path_issued_by_a_root_the_entry_does_not_list_has_no_root():
    # Issued by the characterization CA, whose name no root of the entry has.
    outcome = _evaluate("x5c-listed-ed25519-ca")

    assert outcome.trust_path.errors == ["attestation_root_not_found"]
    assert outcome.metadata_entry is None
    assert outcome.metadata_lookup_source == "aaguid"


def test_an_entry_found_by_key_identifier_that_lists_no_root_is_not_reported_as_missing():
    payload = mds_record._payload()
    payload["entries"][-1]["metadataStatement"]["attestationRootCertificates"] = []

    outcome = _evaluate("x5c-by-key-identifier", MdsAttestationVerifier(MetadataBlobPayload.from_dict(payload)))

    assert outcome.trust_path.errors == ["attestation_root_not_found"]
    assert outcome.metadata_lookup_source == "chain"


def test_the_none_format_is_not_one_metadata_can_vouch_for():
    with pytest.raises(UnsupportedType, match='Attestation format "none" is not supported'):
        _evaluate("none-listed")


def test_a_statement_that_does_not_verify_stops_before_the_metadata():
    outcome = _evaluate("x5c-listed-tampered")

    assert outcome.trust_path.attestation_result is None
    assert outcome.trust_path.chain_valid is False
    assert outcome.trust_path.errors == ["attestation_invalid"]
    assert (outcome.metadata_entry, outcome.metadata_lookup_source) == (None, None)


def test_a_lookup_that_fails_is_reported_as_an_error():
    class _Unreachable:
        def find_entry_by_aaguid(self, _aaguid):
            raise RuntimeError("metadata unreachable")

    outcome = _evaluate("x5c-listed", _Unreachable())

    assert outcome.trust_path.errors == ["metadata_lookup_failed: metadata unreachable"]
    assert outcome.trust_path.attestation_result is not None
    assert outcome.metadata_lookup_source is None


def test_a_trust_path_with_a_certificate_that_does_not_parse_is_unreadable():
    leaf = mds_record._leaf(mds_record.AAGUID)
    payload = mds_record._cases()["x5c-listed"]
    attestation_object = cbor.decode(base64.urlsafe_b64decode(payload["response"]["attestationObject"] + "=="))
    attestation_object["attStmt"]["x5c"] = [leaf, b"not a certificate", leaf]
    registration = RegistrationResponse.from_dict(
        {**payload, "response": {**payload["response"], "attestationObject": b64u(cbor.encode(attestation_object))}}
    )

    outcome = evaluation.evaluate_attestation(
        mds_record._verifier(),
        registration.response.attestation_object,
        hashlib.sha256(registration.response.client_data).digest(),
    )

    assert outcome.trust_path.chain_valid is False
    assert [error.split(": ")[0] for error in outcome.trust_path.errors] == ["certificate_chain_unreadable"]


def test_roots_that_do_not_parse_are_passed_over():
    verifier = _verifier_with(roots=[b"not a certificate", mds_record._root("mds-root")])

    outcome = _evaluate("x5c-listed", verifier)

    assert outcome.trust_path.chain_valid is True
    assert outcome.trust_path.ca_certificate == mds_record._root("mds-root")


def test_a_root_that_holds_the_issuers_name_but_does_not_parse_is_no_root():
    outcome = _evaluate("x5c-listed", _verifier_with(roots=[mds_record._root("mds-root") + b"more"]))

    assert outcome.trust_path.errors == ["attestation_root_not_found"]


def _root_of(size: int) -> bytes:
    """The root that issued the attestation certificate, padded with an extension to exactly ``size`` bytes of DER."""

    key, padding = material.ec_key("mds-root"), 0
    for serial in itertools.count(0x100):  # another each time: the signature's length changes with what is signed
        root = material.certificate(
            key.public_key(), common_name="", subject=mds_record.ROOT_NAME, issuer=mds_record.ROOT_NAME, serial=serial,
            signing_key=key, algorithm=hashes.SHA256(), ecdsa_deterministic=True,
            extensions=[
                (x509.BasicConstraints(ca=True, path_length=None), True),
                (x509.UnrecognizedExtension(x509.ObjectIdentifier("1.3.6.1.4.1.99999.2"), bytes(padding)), False),
            ],
        )
        if len(root) == size:
            return root
        padding += size - len(root)


def test_a_root_longer_than_any_real_one_is_not_looked_at():
    found = _evaluate("x5c-listed", _verifier_with(roots=[_root_of(8192)]))
    passed_over = _evaluate("x5c-listed", _verifier_with(roots=[_root_of(8193)]))

    assert found.trust_path.errors == []
    assert passed_over.trust_path.errors == ["attestation_root_not_found"]


def test_only_sixteen_roots_that_hold_the_issuers_name_are_tried(monkeypatch):
    tried = []
    issued = evaluation._issued
    monkeypatch.setattr(evaluation, "_issued", lambda root, certificate: tried.append(root) or issued(root, certificate))
    elsewhere = material.certificate(material.ec_key("elsewhere").public_key(), common_name="Elsewhere", serial=1)
    same_name = [mds_record._root(f"same-name-{number}") for number in range(20)]

    outcome = _evaluate("x5c-listed", _verifier_with(roots=[elsewhere] * 20 + same_name))

    assert tried == same_name[:16]
    assert outcome.trust_path.ca_certificate == same_name[0]
    assert outcome.trust_path.errors == ["certificate_chain_invalid"]


def test_no_name_is_read_of_a_root_that_issued_the_certificate_nor_of_one_that_does_not_hold_its_issuers(monkeypatch):
    read = []
    is_named = evaluation._is_named
    monkeypatch.setattr(evaluation, "_is_named", lambda root, name: read.append(root) or is_named(root, name))
    elsewhere = material.certificate(material.ec_key("elsewhere").public_key(), common_name="Elsewhere", serial=1)
    another_key, root = mds_record._root("another-authority"), mds_record._root("mds-root")

    found = _evaluate("x5c-listed", _verifier_with(roots=[elsewhere, another_key, root]))
    assert (found.trust_path.ca_certificate, found.trust_path.errors, read) == (root, [], [])

    not_found = _evaluate("x5c-listed", _verifier_with(roots=[elsewhere, another_key]))
    assert (not_found.trust_path.ca_certificate, not_found.trust_path.errors) == (another_key, ["certificate_chain_invalid"])
    assert read == [another_key]


def test_a_compromised_attestation_key_gets_no_root():
    leaf = mds_record._leaf(mds_record.AAGUID)
    report = {
        "status": "ATTESTATION_KEY_COMPROMISE",
        "effectiveDate": "2024-01-01",
        "certificate": base64.b64encode(leaf).decode(),
    }
    verifier = _verifier_with(roots=[mds_record._root("mds-root")], status_reports=[report])

    outcome = _evaluate("x5c-listed", verifier)

    assert outcome.trust_path.errors == ["attestation_root_not_found"]
    assert outcome.metadata_entry is None
    assert outcome.metadata_lookup_source == "aaguid"


def test_a_self_attestation_gets_no_root_even_when_its_aaguid_is_listed():
    """Nothing but the credential's own key signed it; a root of the entry vouches for nothing here."""

    outcome = _evaluate("self-listed")

    assert outcome.trust_path.errors == ["attestation_root_not_found"]
    assert outcome.trust_path.ca_certificate is None
    assert outcome.trust_path.chain_valid is False
    assert outcome.metadata_entry is None
    assert outcome.metadata_lookup_source == "aaguid"


def test_the_record_and_these_tests_share_one_attestation_certificate():
    # _leaf is material's attestation certificate issued by another root: same key.
    leaf = x509.load_der_x509_certificate(mds_record._leaf(mds_record.AAGUID))
    material_leaf = x509.load_der_x509_certificate(material.attestation_leaf_certificate(mds_record.AAGUID))
    assert leaf.public_key() == material_leaf.public_key()
