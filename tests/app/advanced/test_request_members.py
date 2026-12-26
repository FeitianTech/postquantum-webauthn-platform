"""Tests for the members of an Advanced request that must be of one JSON type, and for how much it holds."""
from __future__ import annotations

import json

import pytest
from flask import request

from server.app.routes.advanced import algorithms, registration_options, request_members
from server.app.webauthn import client_credentials
from tests.app.entry_app import entry_app
from tests.app.security.ceremony_helpers import (
    Authenticator,
    advanced_public_key_options,
    assertion_payload,
)

from .assertion_ceremony import CHALLENGE, begin, complete
from .registration_ceremony import register


@pytest.mark.parametrize(
    ("changes", "error"),
    [
        ({"extensions": None}, "extensions must be an object."),
        ({"extensions": "credProps"}, "extensions must be an object."),
        ({"rp": "example.com"}, "rp must be an object."),
        ({"user": "alice"}, "user must be an object."),
        ({"excludeCredentials": None}, "excludeCredentials must be a list."),
        ({"pubKeyCredParams": "ES256"}, "pubKeyCredParams must be a list."),
        ({"pubKeyCredParams": {"alg": -7}}, "pubKeyCredParams must be a list."),
        ({"timeout": "60s"}, "timeout must be a number of milliseconds."),
        ({"timeout": True}, "timeout must be a number of milliseconds."),
        ({"rp": {"id": 5, "name": "x"}}, "rp.id must be a non-empty string."),
        ({"rp": {"id": "", "name": "x"}}, "rp.id must be a non-empty string."),
        ({"rp": {"id": None, "name": "x"}}, "rp.id must be a non-empty string."),
        ({"rp": {"id": "localhost", "name": 5}}, "rp.name must be a string."),
        ({"user": {"name": 5, "displayName": "x"}}, "user.name must be a string."),
        ({"user": {"id": "00", "name": "alice", "displayName": 5}}, "user.displayName must be a string."),
    ],
)
def test_a_registration_member_of_the_wrong_type_is_refused(changes, error):
    response = entry_app().test_client().post(
        "/api/advanced/register/begin",
        json={"publicKey": {**advanced_public_key_options(challenge=b"\x01" * 32), **changes}},
    )

    assert response.status_code == 400
    assert response.get_json() == {"error": error}


@pytest.mark.parametrize(
    ("changes", "error"),
    [
        ({"extensions": "x"}, "extensions must be an object."),
        ({"timeout": "soon"}, "timeout must be a number of milliseconds."),
        ({"allowCredentials": 5}, "allowCredentials must be a list."),
        ({"rpId": 5}, "rpId must be a non-empty string."),
        ({"rpId": ""}, "rpId must be a non-empty string."),
    ],
)
def test_an_authentication_member_of_the_wrong_type_is_refused(changes, error):
    response = begin(entry_app().test_client(), [Authenticator().stored_credential_entry()], **changes)

    assert response.status_code == 400
    assert response.get_json() == {"error": error}


def test_an_allow_list_past_its_cap_is_refused():
    client = entry_app().test_client()
    saved = [Authenticator().stored_credential_entry()]
    listed = [{"type": "public-key", "id": f"{number:08x}"} for number in range(client_credentials.MAX_SENT_CREDENTIALS + 1)]

    refused = begin(client, saved, allowCredentials=listed)
    accepted = begin(client, saved, allowCredentials=listed[:-1])

    assert refused.status_code == 400
    assert refused.get_json() == {"error": request_members.TOO_MANY_ALLOWED}
    assert accepted.status_code == 200, accepted.get_json()
    assert len(accepted.get_json()["publicKey"]["allowCredentials"]) == client_credentials.MAX_SENT_CREDENTIALS


# Where a registration begin builds one fido2 object for each entry of a list.
_BUILT_THROUGH = {
    "excludeCredentials": (registration_options, "PublicKeyCredentialDescriptor"),
    "pubKeyCredParams": (algorithms, "PublicKeyCredentialParameters"),
}


def _counting(monkeypatch, member):
    """Count the objects a registration begin builds for ``member``'s entries."""

    built = []
    module, name = _BUILT_THROUGH[member]
    real = getattr(module, name)

    def build(*args, **kwargs):
        built.append(None)
        return real(*args, **kwargs)

    monkeypatch.setattr(module, name, build)
    return built


_EXCLUDED = {"type": "public-key", "id": "0102"}
_ALGORITHM = {"type": "public-key", "alg": -7}


@pytest.mark.parametrize(
    ("member", "entry", "cap", "error"),
    [
        ("excludeCredentials", _EXCLUDED, client_credentials.MAX_SENT_CREDENTIALS, request_members.TOO_MANY_EXCLUDED),
        ("pubKeyCredParams", _ALGORITHM, request_members.MAX_ALGORITHM_PARAMS, request_members.TOO_MANY_ALGORITHMS),
    ],
    ids=["excludeCredentials", "pubKeyCredParams"],
)
def test_a_registration_list_past_its_cap_is_refused_before_its_objects_are_built(monkeypatch, member, entry, cap, error):
    built = _counting(monkeypatch, member)
    client = entry_app().test_client()

    def begin(count):
        options = {**advanced_public_key_options(challenge=b"\x01" * 32), member: [entry] * count}
        return client.post("/api/advanced/register/begin", json={"publicKey": options})

    refused = begin(cap + 1)
    assert refused.status_code == 400
    assert refused.get_json() == {"error": error}
    assert built == []

    accepted = begin(cap)
    assert accepted.status_code == 200, accepted.get_json()
    assert len(built) == cap


def _register_begin(client, **changes):
    options = {**advanced_public_key_options(challenge=b"\x73" * 32), **changes}
    return client.post("/api/advanced/register/begin", json={"publicKey": options})


def _register_complete(client, **changes):
    return register(client, public_key_changes=changes)


def _authenticate_begin(client, **changes):
    return begin(client, [Authenticator().stored_credential_entry()], **changes)


def _authenticate_complete(client, **changes):
    key = Authenticator()
    saved = [key.stored_credential_entry()]
    assert begin(client, saved).status_code == 200
    return complete(client, saved, assertion_payload(key, challenge=CHALLENGE), **changes)


_ROUTES = [_register_begin, _register_complete, _authenticate_begin, _authenticate_complete]
_MOST = 64 * 1024


def _sentence(size):
    return (
        f"This request's publicKey is {size:,} bytes beside its lists of credentials, more than the 65,536 this server reads. "
        "Shorten its values and try again."
    )


@pytest.mark.parametrize("route", _ROUTES)
@pytest.mark.parametrize(
    "changes",
    [
        {"user": {"name": "\x7f" * _MOST}},
        {"hints": ["x" * _MOST]},
        {"extensions": {"x": [0] * _MOST}},
        {"unknown": {"\u00e9" * _MOST: None}},
    ],
    ids=["user.name", "hints", "extensions", "an unknown member's name"],
)
def test_a_request_with_a_long_member_is_refused_at_each_route(own_stores, route, changes):
    refused = route(entry_app().test_client(), **changes)

    assert refused.status_code == 400
    assert "bytes beside its lists of credentials, more than the 65,536 this server reads" in refused.get_json()["error"]


@pytest.mark.parametrize("route", _ROUTES)
def test_a_request_holds_64_kib_beside_its_lists_of_credentials_and_not_a_byte_more(own_stores, route):
    # Each list alone is over the limit; the entry with an ID is the one the ceremony reads.
    listed = {name: [{"type": "public-key", "transports": ["usb"] * 20_000}] for name in ("excludeCredentials", "allowCredentials")}
    if route is _authenticate_begin:
        listed["allowCredentials"].append({"type": "public-key", "id": "0102"})
    if route is _authenticate_complete:
        listed.pop("allowCredentials")

    with entry_app().test_client() as client:
        least = route(client, **listed, unknown="")
        assert least.status_code == 200, least.get_json()
        options = {name: value for name, value in request.get_json()["publicKey"].items() if name not in listed}
        room = _MOST - len(json.dumps(options, ensure_ascii=False, separators=(",", ":")).encode())

        accepted = route(client, **listed, unknown="x" * room)
        refused = route(client, **listed, unknown="x" * (room + 1))

    assert accepted.status_code == 200, accepted.get_json()
    assert (refused.status_code, refused.get_json()["error"]) == (400, _sentence(_MOST + 1))


def test_a_refused_request_leaves_the_session_as_the_other_refusals_do(own_stores):
    client = entry_app().test_client()
    assert _register_begin(client).status_code == 200
    with client.session_transaction() as session:
        before = dict(session)

    assert _register_begin(client, unknown="x" * _MOST).status_code == 400
    assert _authenticate_begin(client, unknown="x" * _MOST).status_code == 400
    with client.session_transaction() as session:
        assert dict(session) == before

    completed = _authenticate_complete(client, unknown="x" * _MOST).get_json()
    assert (completed["challengeSource"], completed["challengeStatus"]) == ("server-session", "fresh")
    with client.session_transaction() as session:
        assert "advanced_auth_state" not in session
