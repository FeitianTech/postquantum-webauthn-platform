"""The steps of WebAuthn L3 sections 7.1 and 8 that fido2 leaves out of an attestation, through both tabs.

Each statement is genuinely signed and wrong in one thing only.
"""
from __future__ import annotations

import hashlib
import struct
from collections.abc import Callable, Mapping
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fido2.cose import RS256

from tests.app.characterization import material
from tests.app.entry_app import entry_app

from . import ceremony_helpers
from .ceremony_helpers import Authenticator

AAGUID = bytes.fromhex("c0ffee00c0ffee00c0ffee00c0ffee00")
OTHER_AAGUID = bytes.fromhex("c0ffee99c0ffee99c0ffee99c0ffee99")
NOT_A_CA = (x509.BasicConstraints(ca=False, path_length=None), True)
APPLE_NONCE = x509.ObjectIdentifier("1.2.840.113635.100.8.2")
AIK_CERTIFICATE = x509.ObjectIdentifier("2.23.133.8.3")
ATTESTATION_KEY = material.ec_key("attestation-leaf")
# A byte longer than the longest RSA key a signature is verified with.
LONG_KEY = rsa.RSAPublicNumbers(65537, (1 << 16391) + 1).public_key()
ISSUER = material.certificate(material.ca_key().public_key(), common_name="Issuer", serial=3)


def _tpm(*, aaguid_extension: bytes | None = None, ver: str | None = "2.0"):
    """A TPM statement (L3 8.3) for a P-256 credential, its AIK certificate with ``aaguid_extension`` when given."""

    def build(authenticator, auth_data, client_data_hash) -> tuple[str, dict[str, Any]]:
        extensions = [
            NOT_A_CA,
            (x509.SubjectAlternativeName([x509.DirectoryName(material.CA_NAME)]), True),
            (x509.ExtendedKeyUsage([AIK_CERTIFICATE]), False),
        ]
        if aaguid_extension is not None:
            extensions.append((x509.UnrecognizedExtension(material.OID_AAGUID, aaguid_extension), False))
        key = material.rsa_key("subject-rsa")
        aik = material.certificate(key.public_key(), common_name="", subject=x509.Name([]), serial=1, extensions=extensions)
        x, y = authenticator.cose_key[-2], authenticator.cose_key[-3]
        # TPMT_PUBLIC: ECC, SHA-256, no policy; no symmetric cipher, scheme or KDF; P-256; the point.
        pub_area = struct.pack(">HHLH4H", 0x23, 0x0B, 0x00040072, 0, 0x10, 0x10, 3, 0x10)
        pub_area += b"".join(struct.pack(">H", len(part)) + part for part in (x, y))
        name = b"\x00\x0b" + hashlib.sha256(pub_area).digest()
        # TPMS_ATTEST: magic, TPM_ST_ATTEST_CERTIFY, no signer, extraData, clock, firmware, the name twice.
        cert_info = b"\xffTCG\x80\x17" + struct.pack(">HH", 0, 32) + hashlib.sha256(auth_data + client_data_hash).digest()
        cert_info += bytes(17) + bytes(8) + (struct.pack(">H", len(name)) + name) * 2
        return "tpm", {
            **({"ver": ver} if ver else {}),
            "alg": -257,
            "x5c": [aik, ISSUER],
            "sig": key.sign(cert_info, padding.PKCS1v15(), hashes.SHA256()),
            "certInfo": cert_info,
            "pubArea": pub_area,
        }

    return build


def _apple(certified: Any = None):
    """An Apple statement (L3 8.8) whose certificate is for ``certified``, the credential's own key by default."""

    def build(authenticator, auth_data, client_data_hash) -> tuple[str, dict[str, Any]]:
        nonce = b"\x30\x24\xa1\x22" + material._octet_string(hashlib.sha256(auth_data + client_data_hash).digest())
        key = certified or authenticator._private_key.public_key()
        extensions = [NOT_A_CA, (x509.UnrecognizedExtension(APPLE_NONCE, nonce), False)]
        return "apple", {"x5c": [material.certificate(key, common_name="Credential", serial=2, extensions=extensions)]}

    return build


def _u2f(x5c: Callable[[bytes], Any] = lambda certificate: [certificate]):
    """A U2F statement (L3 8.6) with ``x5c`` of its certificate, signed over the coordinates as the key has them."""

    def build(authenticator, auth_data, client_data_hash) -> tuple[str, dict[str, Any]]:
        point = b"\x04" + authenticator.cose_key[-2] + authenticator.cose_key[-3]
        signed = b"\x00" + auth_data[:32] + client_data_hash + authenticator.credential_id + point
        certificate = material.attestation_leaf_certificate(authenticator.aaguid)
        return "fido-u2f", {"sig": material.ecdsa_sign(ATTESTATION_KEY, signed), "x5c": x5c(certificate)}

    return build


def _packed_self(**members: Any):
    def build(authenticator, auth_data, client_data_hash) -> tuple[str, dict[str, Any]]:
        return "packed", {"alg": -7, "sig": authenticator.sign(auth_data + client_data_hash), **members}

    return build


def _with_key(change: Callable[[Mapping[int, Any]], Mapping[int, Any]]) -> Authenticator:
    """An authenticator that sends ``change``'s COSE key instead: U2F's signature covers whatever coordinates it has."""

    authenticator = Authenticator(aaguid=AAGUID)
    authenticator.cose_key = change(authenticator.cose_key)
    return authenticator


def _register_in_both_tabs(authenticator: Authenticator, attestation: Any) -> tuple[Any, dict[str, Any]]:
    """The Simple tab's answer, and the Advanced tab's attestation summary."""

    simple = ceremony_helpers.complete_simple_registration(entry_app().test_client(), authenticator, attestation=attestation)
    client = entry_app().test_client()
    options = {"challenge": b"\x5a" * 32, "algorithms": (-7,)}
    begin = client.post("/api/advanced/register/begin", json={"publicKey": ceremony_helpers.advanced_public_key_options(**options)})
    options["challenge"] = ceremony_helpers.unb64u(begin.get_json()["publicKey"]["challenge"])
    advanced = client.post(
        "/api/advanced/register/complete",
        json={
            "publicKey": ceremony_helpers.advanced_public_key_options(**options),
            "__credential_response": ceremony_helpers.registration_payload(
                authenticator, challenge=options["challenge"], attestation=attestation
            ),
        },
        headers={"Origin": ceremony_helpers.ORIGIN},
    )
    assert advanced.status_code == 200, advanced.get_json()
    return simple, advanced.get_json()["attestationSummary"]


@pytest.mark.parametrize(
    "attestation",
    [_tpm(), _tpm(aaguid_extension=b"\x04\x10" + AAGUID), _apple(), _u2f(), _packed_self()],
    ids=["tpm", "tpm-with-aaguid", "apple", "fido-u2f", "packed-self"],
)
def test_a_statement_with_every_step_right_is_accepted_in_both_tabs(simple_storage, advanced_storage, attestation):
    simple, summary = _register_in_both_tabs(Authenticator(aaguid=AAGUID), attestation)

    assert simple.status_code == 200, simple.get_json()
    assert summary["signatureValid"] is True
    assert [error for error in summary["errors"] if error.startswith("attestation_invalid")] == []


OTHER_MODEL = "AAGUID in Authenticator data does not match attestation certificate!"
OTHER_KEY = "The certificate's public key is not the credential's"
NOT_A_LIST = "x5c is not a list that holds a certificate"
NOT_A_U2F_KEY = "The credential's key is not a P-256 key with 32-byte coordinates"


@pytest.mark.parametrize(
    ("authenticator", "attestation", "reason"),
    [
        (None, _tpm(aaguid_extension=b"\x04\x10" + OTHER_AAGUID), OTHER_MODEL),
        (None, _tpm(aaguid_extension=b"\x04\x81\x10" + OTHER_AAGUID), OTHER_MODEL),
        (None, _tpm(ver="1.2"), 'ver is not "2.0"'),
        (None, _tpm(ver=None), 'ver is not "2.0"'),
        (None, _apple(material.ec_key("another").public_key()), OTHER_KEY),
        (None, _apple(material.rsa_key("subject-rsa").public_key()), OTHER_KEY),
        (_with_key(lambda _: RS256.from_cryptography_key(LONG_KEY)), _apple(LONG_KEY), OTHER_KEY),
        (None, _u2f(lambda certificate: [certificate] * 2), "x5c does not hold exactly one certificate"),
        (None, _u2f(lambda certificate: {0: certificate}), NOT_A_LIST),
        (_with_key(lambda key: {**key, 3: -47, -1: 8}), _u2f(), NOT_A_U2F_KEY),
        (_with_key(lambda key: {**key, -2: b"\x01" * 33}), _u2f(), NOT_A_U2F_KEY),
        (_with_key(lambda key: {**key, -3: b"\x01" * 31}), _u2f(), NOT_A_U2F_KEY),
        (None, _packed_self(x5c=[]), NOT_A_LIST),
    ],
    ids=[
        "tpm-other-aaguid", "tpm-malformed-aaguid", "tpm-ver-1.2", "tpm-no-ver", "apple-other-key", "apple-rsa-key", "apple-long-rsa-key",
        "u2f-two-certificates", "u2f-x5c-a-map", "u2f-secp256k1", "u2f-long-x", "u2f-short-y", "packed-empty-x5c",
    ],
)
def test_a_step_fido2_leaves_out_fails_the_statement_in_both_tabs(
    simple_storage, advanced_storage, authenticator, attestation, reason
):
    simple, summary = _register_in_both_tabs(authenticator or Authenticator(aaguid=AAGUID), attestation)

    expected = [f"attestation_invalid: {reason}", "attestation_signature_invalid"]
    assert simple.status_code == 400
    assert [e for e in simple.get_json()["attestationErrors"] if e.startswith("attestation_")] == expected
    assert simple_storage == {}
    assert (summary["signatureValid"], summary["rootValid"]) == (False, False)
    assert [e for e in summary["errors"] if e.startswith("attestation_")] == expected


@pytest.mark.parametrize(
    ("attestation", "finding"),
    [
        (lambda *_: ("none", {"x5c": []}), "attestation_invalid: None Attestation requires empty statement."),
        (lambda *_: ("NONE", {}), 'unsupported_attestation: Attestation format "NONE" is not supported'),
        (lambda *made: ("Packed", _packed_self()(*made)[1]), 'unsupported_attestation: Attestation format "Packed" is not supported'),
    ],
    ids=["none-not-empty", "NONE", "Packed"],
)
def test_a_statement_with_no_signature_checked_is_refused_with_none_reported(
    simple_storage, advanced_storage, attestation, finding
):
    simple, summary = _register_in_both_tabs(Authenticator(aaguid=AAGUID), attestation)

    assert (simple.status_code, simple.get_json()["attestationErrors"]) == (400, [finding])
    assert simple_storage == {}
    assert (summary["signatureValid"], summary["rootValid"], summary["errors"]) == (None, None, [finding])


def test_a_credential_id_may_be_1023_bytes_long_and_no_longer(simple_storage, advanced_storage):
    simple, summary = _register_in_both_tabs(Authenticator(credential_id=b"\x42" * 1023), "none")
    assert (simple.status_code, summary["errors"]) == (200, [])

    simple_storage.clear()
    simple, summary = _register_in_both_tabs(Authenticator(credential_id=b"\x42" * 1024), "none")
    assert (simple.status_code, simple.get_json()["attestationErrors"]) == (400, ["credential_id_too_long"])
    assert simple_storage == {}
    assert summary["errors"] == ["credential_id_too_long"]
