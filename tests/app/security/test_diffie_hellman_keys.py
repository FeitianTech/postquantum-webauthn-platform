"""No certificate a client sends has its Diffie-Hellman key loaded.

Loading one has OpenSSL test the key's prime, seconds in which no thread of the
process runs. These hold what is called, on every way in, never how long it takes;
the prime here is a short composite, so a load that comes back is refused at once.
"""
from __future__ import annotations

import base64
import functools
import hashlib
import io
import json
import re
from typing import Any

import cbor2
import pytest
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fido2.utils import websafe_encode

from server.app.decoder.decode.text import decode_payload_text
from server.app.mds import verifier as mds_verifier
from server.app.webauthn import certificate_keys
from server.app.webauthn import mldsa as mldsa_keys
from tests.app.characterization import material
from tests.app.metadata.upload_entries import _entry_payload
from tests.app.security import ceremony_helpers

LEAF_KEY = material.ec_key("diffie-hellman")
AAGUID = "0d0e0f00-0d0e-4f00-8d0e-0f000d0e0f00"
PKCS3, X942 = "1.2.840.113549.1.3.1", "1.2.840.10046.2.1"


def _der(tag: int, *parts: bytes) -> bytes:
    content = b"".join(parts)
    return bytes([tag, len(content)]) + content  # every length here is under 128


def _integer(length: int) -> bytes:
    return _der(0x02, b"\x01" * length)


def _key_info(oid: str) -> bytes:
    """A SubjectPublicKeyInfo with a Diffie-Hellman key, 91 bytes long, as a P-256 key's is."""

    if oid == PKCS3:
        algorithm, prime, more, public = bytes.fromhex("06092a864886f70d010301"), 33, b"", 31
    else:
        algorithm, prime, more, public = bytes.fromhex("06072a8648ce3e0201"), 33, _integer(16), 15
    parameters = _der(0x30, _integer(prime), _der(0x02, b"\x05"), more)
    return _der(0x30, _der(0x30, algorithm, parameters), _der(0x03, b"\x00", _integer(public)))


def _with_dh_key(der: bytes, oid: str = PKCS3) -> bytes:
    """``der``, a certificate for a P-256 key, with a Diffie-Hellman key in its place."""

    loaded = x509.load_der_x509_certificate(der).public_key()
    key_info = loaded.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    assert der.count(key_info) == 1 and len(_key_info(oid)) == len(key_info)
    replaced = der.replace(key_info, _key_info(oid))
    assert x509.load_der_x509_certificate(replaced).public_key_algorithm_oid.dotted_string == oid
    return replaced


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _leaf(subject: x509.Name | None = None) -> bytes:
    return material.certificate(
        LEAF_KEY.public_key(),
        common_name="Leaf",
        serial=7,
        issuer=_name("DH CA"),
        subject=subject,
        extensions=[(x509.BasicConstraints(ca=False, path_length=None), True)],
    )


CA = _with_dh_key(
    material.certificate(
        LEAF_KEY.public_key(),
        common_name="",
        serial=8,
        issuer=_name("DH CA"),
        subject=_name("DH CA"),
        extensions=[(x509.BasicConstraints(ca=True, path_length=None), True)],
    )
)
LEAF = _with_dh_key(_leaf())


class _Watched:
    """A loaded certificate that notes each load of a Diffie-Hellman key, cryptography's own too."""

    def __init__(self, certificate: x509.Certificate, loads: list[str]):
        self._certificate, self._loads = certificate, loads

    def __getattr__(self, name: str) -> Any:
        return getattr(self._certificate, name)

    def public_key(self) -> Any:
        oid = self._certificate.public_key_algorithm_oid.dotted_string
        if oid in (PKCS3, X942):
            self._loads.append(oid)
        return self._certificate.public_key()

    def verify_directly_issued_by(self, issuer: _Watched) -> None:
        issuer.public_key()
        self._certificate.verify_directly_issued_by(issuer._certificate)


@pytest.fixture
def loads(monkeypatch) -> list[str]:
    """The Diffie-Hellman keys loaded, by the app or by fido2: both load a certificate through this name."""

    seen: list[str] = []
    load = x509.load_der_x509_certificate
    monkeypatch.setattr(x509, "load_der_x509_certificate", lambda data, *backend: _Watched(load(data, *backend), seen))
    return seen


def test_the_watch_sees_a_load(loads):
    with pytest.raises(ValueError, match="DH"):
        x509.load_der_x509_certificate(LEAF).public_key()

    assert loads == [PKCS3]


@pytest.mark.parametrize("oid", [PKCS3, X942])
def test_a_diffie_hellman_key_is_refused_by_its_algorithm_as_one_that_cannot_be_read(loads, oid):
    with pytest.raises(UnsupportedAlgorithm):
        certificate_keys.public_key(x509.load_der_x509_certificate(_with_dh_key(_leaf(), oid)))

    assert loads == []


def _pem(der: bytes) -> str:
    return f"-----BEGIN CERTIFICATE-----\n{base64.b64encode(der).decode()}\n-----END CERTIFICATE-----"


def _u2f_object(der: bytes) -> str:
    auth_data = ceremony_helpers.Authenticator().authenticator_data()
    return cbor2.dumps({"fmt": "fido-u2f", "attStmt": {"sig": b"x", "x5c": [der]}, "authData": auth_data}).hex()


@pytest.mark.parametrize("held", [bytes.hex, _pem, _u2f_object])
def test_the_codec_shows_the_certificate_with_its_key_unread(loads, held):
    answer = json.dumps(decode_payload_text(held(LEAF)))

    assert loads == []
    assert '"algorithm": {"name": "Unknown", "oid": "1.2.840.113549.1.3.1"}' in answer
    if held is _u2f_object:
        assert re.search(r'"attestnCertKey": "1\.2\.840\.113549\.1\.3\.1, a key algorithm the Codec cannot read', answer)


def test_the_explorer_shows_the_certificate_with_its_key_unread(loads, client):
    response = client.post("/api/mds/decode-certificate", json={"certificate": base64.b64encode(LEAF).decode()})

    assert loads == []
    assert response.get_json()["details"]["publicKeyInfo"]["algorithm"] == {"name": "Unknown", "oid": PKCS3}


def _safetynet(_authenticator, auth_data: bytes, client_data_hash: bytes, *, spell=lambda text: text) -> tuple[str, dict[str, Any]]:
    leaf = _with_dh_key(_leaf(_name("attest.android.com")))
    payload = {"ctsProfileMatch": True, "nonce": websafe_encode(hashlib.sha256(auth_data + client_data_hash).digest())}
    header = {"alg": "ES256", "x5c": [spell(websafe_encode(leaf))]}
    parts = [websafe_encode(json.dumps(part).encode()) for part in (header, payload)]
    return "android-safetynet", {"ver": "1", "response": ".".join([*parts, "c2ln"]).encode()}


def _statement(fmt: str, **members: Any):
    return lambda _authenticator, _auth_data, _hash: (fmt, {"sig": b"x", "x5c": [LEAF], **members})


STATEMENTS = {
    "packed": _statement("packed", alg=-7),
    "fido-u2f": _statement("fido-u2f"),
    "tpm": _statement("tpm", ver="2.0", alg=-7, certInfo=b"", pubArea=b""),
    "apple": _statement("apple"),
    "android-safetynet": _safetynet,
    # The base64 text's byte values, which fido2 decodes as it does the text.
    "android-safetynet, a list": functools.partial(_safetynet, spell=lambda text: list(text.encode())),
}


def _register(client, tab: str, **response: Any) -> dict[str, Any]:
    authenticator = ceremony_helpers.Authenticator(aaguid=bytes.fromhex(AAGUID.replace("-", "")))
    if tab == "simple":
        challenge = ceremony_helpers.begin_simple_registration(client)
        payload = ceremony_helpers.registration_payload(authenticator, challenge=challenge, **response)
        path = f"/api/register/complete?email={ceremony_helpers.SIMPLE_EMAIL}"
    else:
        options = ceremony_helpers.advanced_public_key_options(challenge=b"\x5c" * 32)
        assert client.post("/api/advanced/register/begin", json={"publicKey": options}).status_code == 200
        registration = ceremony_helpers.registration_payload(authenticator, challenge=b"\x5c" * 32, **response)
        payload, path = {"publicKey": options, "__credential_response": registration}, "/api/advanced/register/complete"
    answer = client.post(path, json=payload, headers={"Origin": ceremony_helpers.ORIGIN}).get_json()
    return {"findings": [*answer.get("attestationErrors", []), *answer.get("warnings", [])]}


@pytest.fixture
def client(app, own_stores):
    return app.test_client()


@pytest.mark.parametrize("tab", ["simple", "advanced"])
@pytest.mark.parametrize("fmt", STATEMENTS)
def test_a_statement_certified_by_such_a_key_is_refused_before_fido2_reads_it(loads, client, tab, fmt):
    answer = _register(client, tab, attestation=STATEMENTS[fmt])

    assert loads == []
    assert "attestation_error: The certificate's key is a Diffie-Hellman key, which signs nothing" in answer["findings"]


PACKED_NAME = x509.Name(
    [
        x509.NameAttribute(NameOID.COUNTRY_NAME, "SE"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Authenticator Attestation"),
        x509.NameAttribute(NameOID.COMMON_NAME, "Leaf"),
    ]
)
UNREADABLE_CHAIN = (
    "certificate_chain_unreadable: Unsupported issuer key: "
    "The certificate's key is a Diffie-Hellman key, which signs nothing"
)


@pytest.mark.parametrize("tab", ["simple", "advanced"])
def test_an_issuer_with_such_a_key_vouches_for_nothing(loads, client, tab):
    answer = _register(client, tab, attestation="packed", attestation_key=LEAF_KEY, x5c=[_leaf(PACKED_NAME), CA])

    assert loads == []
    assert UNREADABLE_CHAIN in answer["findings"]


@pytest.mark.parametrize("tab", ["simple", "advanced"])
def test_an_uploaded_root_with_such_a_key_vouches_for_nothing(loads, client, tab):
    entry = _entry_payload(aaguid=AAGUID, description="Diffie-Hellman root")
    entry["metadataStatement"].update(aaguid=AAGUID, attestationRootCertificates=[base64.b64encode(CA).decode()])
    files = {"files": (io.BytesIO(json.dumps(entry).encode()), "entry.json")}
    uploaded = client.post("/api/mds/metadata/upload", data=files, content_type="multipart/form-data").get_json()
    assert len(uploaded["items"]) == 1

    answer = _register(client, tab, attestation="packed", attestation_key=LEAF_KEY, x5c=[_leaf(PACKED_NAME)])

    assert loads == []
    assert UNREADABLE_CHAIN in answer["findings"]


def test_a_metadata_lookup_by_chain_passes_over_such_a_key(loads):
    verifier = mds_verifier.IndexedVerifier(None)

    assert verifier.find_entry_by_chain([_leaf(), CA]) is None
    assert loads == []


def test_a_saved_mldsa_key_that_holds_another_algorithms_key_is_not_loaded(monkeypatch):
    monkeypatch.setattr(serialization, "load_der_public_key", lambda *_: pytest.fail("loaded"))
    p256 = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )

    for key_info in (_key_info(PKCS3), _key_info(X942), p256):
        cose_key = {1: 7, 3: -48, -1: key_info}
        assert mldsa_keys.with_raw_public_key(cose_key) is cose_key
