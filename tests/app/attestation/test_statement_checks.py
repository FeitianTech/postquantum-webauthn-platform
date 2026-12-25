"""``webauthn.attestation.statement_checks``: an attestation statement, its trust path and the certificate it names."""
from __future__ import annotations

import json
import tracemalloc

import pytest
from fido2.utils import websafe_encode
from fido2.webauthn import AttestationObject

from server.app.webauthn.attestation import checks as attestation_checks
from server.app.webauthn.attestation import statement_checks
from tests.app.characterization import material
from tests.app.decoder import real_vectors
from tests.app.security import ceremony_helpers


@pytest.mark.parametrize(
    ("fmt", "vector", "added"),
    [
        ("tpm", "TPM_WINDOWS_HELLO", {"ver": "2.0"}),  # python-fido2's test leaves ver out
        ("fido-u2f", "FIDO_U2F", {}),
        ("packed", "PACKED", {}),
        ("android-safetynet", "ANDROID_SAFETYNET", {}),
        ("apple", "APPLE", {}),
        ("none", "NONE_WINDOWS_HELLO", {}),
    ],
)
def test_a_real_statement_of_each_format_is_accepted(fmt, vector, added):
    statement = {**getattr(real_vectors, f"{vector}_ATT_STMT"), **added}
    attestation_object = AttestationObject(
        real_vectors.attestation_object(fmt, statement, getattr(real_vectors, f"{vector}_AUTH_DATA"))
    )
    client_data_hash = getattr(real_vectors, f"{vector}_CLIENT_DATA_HASH", bytes(32))

    result = statement_checks.resolve_signature_validation(attestation_object, client_data_hash)

    assert result["signature_valid"] is (None if fmt == "none" else True)
    assert result["attestation_errors"] == []


def test_a_number_among_a_safetynet_statements_certificates_is_not_made_bytes():
    # fido2 refuses this payload before it reads the header, so what is allocated is the check's own.
    parts = {"x5c": [50_000_000]}, {"ctsProfileMatch": False}
    response = ".".join([*(websafe_encode(json.dumps(part).encode()) for part in parts), "c2ln"]).encode()
    auth_data = ceremony_helpers.Authenticator().authenticator_data()
    attestation_object = AttestationObject(real_vectors.attestation_object("android-safetynet", {"response": response}, auth_data))

    tracemalloc.start()
    try:
        result = statement_checks.resolve_signature_validation(attestation_object, bytes(32))
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert result["attestation_errors"] == ["attestation_invalid: ctsProfileMatch must be true!"]
    assert peak < 4 * 1024 * 1024


def test_the_aaguid_compared_is_the_attestation_certificates_not_its_issuers(app):
    aaguid = bytes.fromhex("c0ffee00c0ffee00c0ffee00c0ffee00")
    issuer = material.certificate(material.ca_key().public_key(), common_name="Issuer", serial=3)
    response = ceremony_helpers.registration_payload(
        ceremony_helpers.Authenticator(aaguid=aaguid),
        challenge=b"\x5b" * 32,
        attestation="packed",
        attestation_key=material.ec_key("attestation-leaf"),
        x5c=[material.attestation_leaf_certificate(aaguid), issuer],
    )

    with app.app_context():
        results = attestation_checks.perform_attestation_checks(
            response, None, None, None, ceremony_helpers.ORIGIN, ceremony_helpers.RP_ID
        )

    assert (results["signature_valid"], results["aaguid_match"]) == (True, True)
