"""The certificates of one input are written out under one count (``decoder/item_budget.py``).

Each writes out many times its bytes, however an input holds them: many under one
key, some under each repetition of it, in an attestation object, in a PEM bundle.
Past the count nothing is refused: a certificate is shown by its bytes, and says why.
"""
from __future__ import annotations

import base64
from collections.abc import Iterator
from typing import Any

import cbor2
import pytest
from cryptography import x509

from server.app.decoder import item_budget
from server.app.decoder.cbor_head import encode_head
from server.app.decoder.decode.text import decode_payload_text
from server.app.webauthn.attestation import certificates as attestation_certificates
from tests.app.characterization import material
from tests.app.security import ceremony_helpers

AUTH_DATA = ceremony_helpers.Authenticator().authenticator_data()
PAST_THE_COUNT = "this input holds more certificates than the Codec writes out at once: decode this one on its own to read it"


def _certificate(extensions: int) -> bytes:
    return material.certificate(
        material.ec_key("certificate-budget").public_key(),
        common_name="Many",
        serial=1,
        extensions=[
            (x509.UnrecognizedExtension(x509.ObjectIdentifier(f"1.2.{number}"), b""), False) for number in range(extensions)
        ],
    )


@pytest.fixture(scope="module")
def of_a_hundred() -> bytes:
    return _certificate(100)


@pytest.fixture(scope="module")
def bare() -> bytes:
    return _certificate(0)


def _ctap_repeating_x5c(chain: list[bytes]) -> str:
    """A makeCredential response whose statement holds ``x5c`` once for each ten certificates of ``chain``."""

    tens = [chain[start : start + 10] for start in range(0, len(chain), 10)]
    statement = encode_head(5, len(tens), None) + b"".join(cbor2.dumps("x5c") + cbor2.dumps(ten) for ten in tens)
    return (b"\x00\xa3\x01" + cbor2.dumps("packed") + b"\x02" + cbor2.dumps(AUTH_DATA) + b"\x03" + statement).hex()


def _ctap(chain: list[bytes]) -> str:
    return (b"\x00" + cbor2.dumps({1: "packed", 2: AUTH_DATA, 3: {"x5c": chain}})).hex()


def _attestation_object(chain: list[bytes]) -> str:
    return ceremony_helpers.b64u(cbor2.dumps({"fmt": "packed", "attStmt": {"x5c": chain}, "authData": AUTH_DATA}))


def _pem(chain: list[bytes]) -> str:
    return "".join(
        f"-----BEGIN CERTIFICATE-----\n{base64.b64encode(der).decode()}\n-----END CERTIFICATE-----\n" for der in chain
    )


def _pem_in_base64(chain: list[bytes]) -> str:
    return base64.b64encode(_pem(chain).encode()).decode()


def _views(value: Any) -> Iterator[dict[str, Any]]:
    """Every certificate view in ``value``, in order: what holds a DER."""

    if isinstance(value, dict):
        if "derBase64" in value:
            yield value
        else:
            for entry in value.values():
                yield from _views(entry)
    elif isinstance(value, list):
        for entry in value:
            yield from _views(entry)


def _shown(text: str) -> list[dict[str, Any]]:
    data = decode_payload_text(text)["data"]
    return list(_views(data.get("ctapDecoded", data)))


@pytest.mark.parametrize("held", [_ctap, _ctap_repeating_x5c, _attestation_object, _pem, _pem_in_base64])
def test_certificates_past_the_count_are_shown_by_their_bytes_however_the_input_holds_them(held, of_a_hundred):
    shown = _shown(held([of_a_hundred] * 30))

    written_out = ["extensions" in view for view in shown]
    # Each counts 104 of the 2,500; an attestation object's first is read once more on the way.
    whole = 23 if held is _attestation_object else 24
    assert written_out == [True] * whole + [False] * (30 - whole)
    assert {view["derBase64"] for view in shown} == {base64.b64encode(of_a_hundred).decode()}
    assert {view["parseError"] for view in shown[whole:]} == {PAST_THE_COUNT}
    assert {view["error"] for view in shown[whole:]} == {f"Unable to parse attestation certificate: {PAST_THE_COUNT}"}


@pytest.mark.parametrize("held", [_ctap, _attestation_object])
def test_a_certificate_past_the_count_has_no_empty_pem(held, of_a_hundred):
    data = decode_payload_text(held([of_a_hundred] * 30))["data"]
    statement = data["ctapDecoded"]["makeCredentialResponse"]["3 (attStmt)"] if held is _ctap else data["attestationObject"]["attStmt"]

    assert len(statement["x5c"]) == 30
    assert set(statement["x5c"][-1]) == {"raw", "parsedX5c"}
    assert set(statement["x5c"][-1]["parsedX5c"]) == {"error", "parseError", "derBase64"}


def test_the_certificate_that_reaches_the_count_is_written_out_and_the_next_is_not(of_a_hundred, bare):
    # 24 of a hundred count 2,496, and one without an extension the last 4.
    shown = _shown(_pem([of_a_hundred] * 24 + [bare] * 2))

    assert ["parseError" in view for view in shown] == [False] * 25 + [True]


def test_small_certificates_count_too_and_past_the_count_show_their_bytes_alone(bare):
    shown = _shown(_pem([bare] * 626))

    assert ["parseError" in view for view in shown] == [False] * 625 + [True]
    assert set(shown[-1]) == {"error", "parseError", "derBase64"}


def test_a_certificate_that_does_not_parse_counts_as_one_without_an_extension():
    shown = _shown(_pem([b"\x30\x01\x00"] * 626))

    assert ["raw" in view for view in shown] == [True] * 625 + [False]


@pytest.mark.parametrize("held", [_pem, _pem_in_base64])
def test_a_bundle_the_size_of_fidos_roots_is_written_out_whole(held):
    # FIDO's metadata lists 273 distinct root certificates, 892 extensions in all.
    shown = _shown(held([_certificate(3)] * 200 + [_certificate(4)] * 73))

    assert len(shown) == 273
    assert not any("parseError" in view for view in shown)


def test_nothing_is_counted_outside_the_codec(of_a_hundred):
    assert item_budget.current() is None
    views = [attestation_certificates.serialize_attestation_certificate(of_a_hundred) for _ in range(30)]

    assert all(len(view["extensions"]) == 100 for view in views)
