"""The steps of WebAuthn L3 sections 7.1 and 8 that fido2 leaves out of an attestation, through both tabs.

Each statement is genuinely signed and wrong in one thing only.
"""
from __future__ import annotations

import hashlib
import json
import struct
from collections.abc import Callable, Iterable, Mapping
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fido2.cose import RS256
from fido2.utils import websafe_encode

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
# A bit longer than the longest RSA key a signature is verified with.
LONG_KEY = rsa.RSAPublicNumbers(65537, (1 << 16384) + 1).public_key()
ISSUER = material.certificate(material.ca_key().public_key(), common_name="Issuer", serial=3)


def _tpm(*, aaguid_extension: bytes | None = None, ver: str | None = "2.0", certified: Any = None):
    """A TPM statement (L3 8.3) for a P-256 or RSA credential, its AIK certificate with ``aaguid_extension`` when
    given, and for ``certified`` instead of the key that signs when given."""

    def build(authenticator, auth_data, client_data_hash) -> tuple[str, dict[str, Any]]:
        extensions = [
            NOT_A_CA,
            (x509.SubjectAlternativeName([x509.DirectoryName(material.CA_NAME)]), True),
            (x509.ExtendedKeyUsage([AIK_CERTIFICATE]), False),
        ]
        if aaguid_extension is not None:
            extensions.append((x509.UnrecognizedExtension(material.OID_AAGUID, aaguid_extension), False))
        key = material.rsa_key("subject-rsa")
        aik_key = certified or key.public_key()
        aik = material.certificate(aik_key, common_name="", subject=x509.Name([]), serial=1, extensions=extensions)
        if authenticator.cose_key[1] == 3:
            # TPMT_PUBLIC: RSA, SHA-256, no policy; no symmetric cipher or scheme; the size, 65537; the modulus.
            unique = [authenticator.cose_key[-1]]
            pub_area = struct.pack(">HHLH3HL", 1, 0x0B, 0x00040072, 0, 0x10, 0x10, 2048, 0)
        else:
            # TPMT_PUBLIC: ECC, SHA-256, no policy; no symmetric cipher, scheme or KDF; P-256; the point.
            unique = [authenticator.cose_key[-2], authenticator.cose_key[-3]]
            pub_area = struct.pack(">HHLH4H", 0x23, 0x0B, 0x00040072, 0, 0x10, 0x10, 3, 0x10)
        pub_area += b"".join(struct.pack(">H", len(part)) + part for part in unique)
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


def _with_certificates(count: int, build: Any):
    """``build``'s statement with ``count`` certificates in its x5c, its own first."""

    def built(*made) -> tuple[str, dict[str, Any]]:
        fmt, statement = build(*made)
        first = statement.get("x5c", [ISSUER])[0]
        return fmt, {**statement, "x5c": [first] + [ISSUER] * (count - 1)}

    return built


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


def _key_with_signature(message: bytes) -> tuple[rsa.RSAPublicKey, bytes]:
    """An RSA key of 16,384 bits, the longest accepted, and ``message``'s signature by it.

    The modulus is made to divide the cube of the signature less the padded digest: to generate a
    key this long takes minutes.
    """

    digest = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(message).digest()
    padded = int.from_bytes(b"\x00\x01" + b"\xff" * (2045 - len(digest)) + b"\x00" + digest, "big")
    signature = 9 << 5458 | (padded + 1) & 1  # its cube is 1.4 times 2**16383, and the modulus is odd
    return rsa.RSAPublicNumbers(3, signature**3 - padded).public_key(), signature.to_bytes(2048, "big")


def _packed(certified: Any = None, x5c: Callable[[bytes], Any] = lambda certificate: [certificate]):
    """A packed statement (L3 8.2) whose certificate is for ``certified``, a 16,384-bit key that signed it by default."""

    def build(authenticator, auth_data, client_data_hash) -> tuple[str, dict[str, Any]]:
        key, signature = _key_with_signature(auth_data + client_data_hash)
        certificate = material.certificate(certified or key, common_name="Leaf", serial=4, extensions=[NOT_A_CA])
        return "packed", {"alg": -257, "sig": signature, "x5c": x5c(certificate)}

    return build


def _safetynet(certified: Any = None, x5c: Callable[[str], Iterable[str]] = lambda certificate: [certificate]):
    """A SafetyNet statement (L3 8.5) whose certificate is for ``certified``, the key that signs by default."""

    def build(authenticator, auth_data, client_data_hash) -> tuple[str, dict[str, Any]]:
        key = material.rsa_key("subject-rsa")
        subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "attest.android.com")])
        certificate = material.certificate(certified or key.public_key(), common_name="", subject=subject, serial=5)
        nonce = websafe_encode(hashlib.sha256(auth_data + client_data_hash).digest())
        parts = {"alg": "RS256", "x5c": x5c(websafe_encode(certificate))}, {"nonce": nonce, "ctsProfileMatch": True}
        signed = ".".join(websafe_encode(json.dumps(part).encode()) for part in parts).encode()
        signature = websafe_encode(key.sign(signed, padding.PKCS1v15(), hashes.SHA256())).encode()
        return "android-safetynet", {"ver": "1", "response": signed + b"." + signature}

    return build


def _with_key(change: Callable[[Mapping[int, Any]], Mapping[int, Any]]) -> Authenticator:
    """An authenticator that sends ``change``'s COSE key instead: U2F's signature covers whatever coordinates it has."""

    authenticator = Authenticator(aaguid=AAGUID)
    authenticator.cose_key = change(authenticator.cose_key)
    return authenticator


def _with_rsa_modulus(length: int) -> Authenticator:
    """An authenticator whose credential key is RSA with a modulus of ``length`` bytes; a TPM's pubArea is 22 longer."""

    return _with_key(lambda _: RS256({1: 3, 3: -257, -1: b"\xff" * length, -2: b"\x01\x00\x01"}))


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
    [
        _tpm(), _tpm(aaguid_extension=b"\x04\x10" + AAGUID), _apple(), _u2f(), _packed_self(), _packed(),
        _with_certificates(10, _packed()), _with_certificates(10, _tpm()), _with_certificates(10, _apple()),
        _safetynet(x5c=lambda certificate: [certificate] * 10),
    ],
    ids=[
        "tpm", "tpm-with-aaguid", "apple", "fido-u2f", "packed-self", "packed-16384-bits",
        "packed-10-certificates", "tpm-10-certificates", "apple-10-certificates", "safetynet-10-certificates",
    ],
)
def test_a_statement_with_every_step_right_is_accepted_in_both_tabs(simple_storage, advanced_storage, attestation):
    simple, summary = _register_in_both_tabs(Authenticator(aaguid=AAGUID), attestation)

    assert simple.status_code == 200, simple.get_json()
    assert summary["signatureValid"] is True
    assert [error for error in summary["errors"] if error.startswith("attestation_invalid")] == []


OTHER_MODEL = "AAGUID in Authenticator data does not match attestation certificate!"
OTHER_KEY = "The certificate's public key is not the credential's"
NOT_A_LIST = "x5c is not a list that holds a certificate"
TOO_LONG = "The certificate's RSA key is longer than 16384 bits"
TOO_MANY = "x5c holds more than 10 certificates"
LONG_AREA = "pubArea is longer than 4096 bytes"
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
        (_with_key(lambda _: RS256.from_cryptography_key(LONG_KEY)), _apple(LONG_KEY), TOO_LONG),
        (None, _tpm(certified=LONG_KEY), TOO_LONG),
        (_with_rsa_modulus(4075), _tpm(), LONG_AREA),
        (None, _packed(LONG_KEY), TOO_LONG),
        (None, _packed(LONG_KEY, lambda certificate: {0: certificate}), TOO_LONG),
        (None, _safetynet(LONG_KEY, lambda certificate: {certificate: 0}), TOO_LONG),
        (None, _safetynet(LONG_KEY, lambda certificate: [list(certificate.encode())]), TOO_LONG),
        (None, _with_certificates(11, _packed()), TOO_MANY),
        (None, _with_certificates(11, _tpm()), TOO_MANY),
        (None, _with_certificates(11, _apple()), TOO_MANY),
        (None, _with_certificates(11, _u2f()), TOO_MANY),
        (None, _safetynet(x5c=lambda certificate: [certificate] * 11), TOO_MANY),
        (None, _safetynet(x5c=lambda certificate: ["", *[certificate] * 10]), TOO_MANY),
        (None, _safetynet(x5c=lambda certificate: dict.fromkeys([certificate, *map(str, range(1000, 1010))])), TOO_MANY),
        (None, _u2f(lambda certificate: [certificate] * 2), "x5c does not hold exactly one certificate"),
        (None, _u2f(lambda certificate: {0: certificate}), NOT_A_LIST),
        (None, _packed(x5c=lambda certificate: dict.fromkeys(range(11), certificate)), NOT_A_LIST),
        (_with_key(lambda key: {**key, 3: -47, -1: 8}), _u2f(), NOT_A_U2F_KEY),
        (_with_key(lambda key: {**key, -2: b"\x01" * 33}), _u2f(), NOT_A_U2F_KEY),
        (_with_key(lambda key: {**key, -3: b"\x01" * 31}), _u2f(), NOT_A_U2F_KEY),
        (None, _packed_self(x5c=[]), NOT_A_LIST),
    ],
    ids=[
        "tpm-other-aaguid", "tpm-malformed-aaguid", "tpm-ver-1.2", "tpm-no-ver", "apple-other-key", "apple-rsa-key", "apple-long-rsa-key",
        "tpm-long-rsa-key", "tpm-4097-byte-public-area", "packed-long-rsa-key", "packed-long-rsa-key-x5c-a-map", "safetynet-long-rsa-key-x5c-an-object",
        "safetynet-long-rsa-key-a-list-of-byte-values",
        "packed-11-certificates", "tpm-11-certificates", "apple-11-certificates", "u2f-11-certificates",
        "safetynet-11-certificates", "safetynet-11-the-first-unreadable", "safetynet-11-in-an-object",
        "u2f-two-certificates", "u2f-x5c-a-map", "packed-x5c-a-map-of-11", "u2f-secp256k1", "u2f-long-x", "u2f-short-y", "packed-empty-x5c",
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
        (lambda *made: ("android-key", _packed(LONG_KEY)(*made)[1]), 'unsupported_attestation: Attestation format "android-key" is not supported'),
    ],
    ids=["none-not-empty", "NONE", "Packed", "android-key-long-rsa-key"],
)
def test_a_statement_with_no_signature_checked_is_refused_with_none_reported(
    simple_storage, advanced_storage, attestation, finding
):
    simple, summary = _register_in_both_tabs(Authenticator(aaguid=AAGUID), attestation)

    assert (simple.status_code, simple.get_json()["attestationErrors"]) == (400, [finding])
    assert simple_storage == {}
    assert (summary["signatureValid"], summary["rootValid"], summary["errors"]) == (None, None, [finding])


def test_a_tpm_statement_with_a_public_area_of_4096_bytes_is_verified_in_both_tabs(simple_storage, advanced_storage):
    simple, summary = _register_in_both_tabs(_with_rsa_modulus(4074), _tpm())

    assert simple.status_code == 200, simple.get_json()
    assert summary["signatureValid"] is True


def test_a_credential_id_may_be_1023_bytes_long_and_no_longer(simple_storage, advanced_storage):
    simple, summary = _register_in_both_tabs(Authenticator(credential_id=b"\x42" * 1023), "none")
    assert (simple.status_code, summary["errors"]) == (200, [])

    simple_storage.clear()
    simple, summary = _register_in_both_tabs(Authenticator(credential_id=b"\x42" * 1024), "none")
    assert (simple.status_code, simple.get_json()["attestationErrors"]) == (400, ["credential_id_too_long"])
    assert simple_storage == {}
    assert summary["errors"] == ["credential_id_too_long"]
