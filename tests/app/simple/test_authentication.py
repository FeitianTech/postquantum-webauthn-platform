"""Tests for the simple authenticate routes and their signature-counter check.

The ceremonies are genuinely signed (``ceremony_helpers``) and the credential
store is the real one, in this test's directory.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from urllib.parse import urlencode

import pytest

from server.app.config import relying_party, request_limits
from server.app.routes import ceremony_errors
from server.app.routes.simple import account
from server.app.routes.simple import authentication as simple_authentication
from server.app.storage import credentials as storage_credentials
from server.app.webauthn import client_credentials
from tests.app.characterization import material
from tests.app.entry_app import entry_app
from tests.app.security.ceremony_helpers import (
    FLAG_BE,
    FLAG_BS,
    ORIGIN,
    Authenticator,
    assertion_payload,
    authenticate_simple,
    b64u,
    padded_to,
    register_simple,
    saved_credential_list,
    simple_complete_body,
    unb64u,
)
from tests.app.storage.codec_examples import _stored_credential_entry

EMAIL = "user@example.com"


# Werkzeug's limit for a Set-Cookie header, just under what browsers keep (4,096 bytes).
COOKIE_LIMIT = 4093


def _cookies_fit(response) -> bool:
    return all(len(header) <= COOKIE_LIMIT for header in response.headers.getlist("Set-Cookie"))


@pytest.mark.parametrize(("key_type", "count"), [("ML-DSA-65", 2), ("ML-DSA-87", 3)])
def test_several_ml_dsa_passkeys_authenticate_with_every_cookie_a_browser_keeps(credential_store, key_type, count):
    client = entry_app().test_client()
    authenticators = [material.Authenticator(f"{key_type}-passkey-{index}", key_type=key_type) for index in range(count)]
    for authenticator in authenticators:
        register_simple(client, authenticator)
    credentials = [authenticator.stored_credential_entry() for authenticator in authenticators]

    begin = client.post(f"/api/authenticate/begin?email={EMAIL}", json={"credentials": credentials})
    challenge = unb64u(begin.get_json()["publicKey"]["challenge"])
    complete = client.post(
        f"/api/authenticate/complete?email={EMAIL}",
        json=simple_complete_body(assertion_payload(authenticators[-1], challenge=challenge, counter=1), credentials),
        headers={"Origin": ORIGIN},
    )

    assert complete.status_code == 200, complete.get_json()
    assert _cookies_fit(begin)
    assert _cookies_fit(complete)


def test_a_complete_sent_other_credentials_than_its_begin_is_refused(credential_store):
    client = entry_app().test_client()
    first, second = Authenticator(credential_id=b"\x01" * 32), Authenticator(credential_id=b"\x02" * 32)
    for authenticator in (first, second):
        register_simple(client, authenticator)
    begun_with = [first.stored_credential_entry(), second.stored_credential_entry()]

    begin = client.post(f"/api/authenticate/begin?email={EMAIL}", json={"credentials": begun_with})
    challenge = unb64u(begin.get_json()["publicKey"]["challenge"])
    complete = client.post(
        f"/api/authenticate/complete?email={EMAIL}",
        json=simple_complete_body(assertion_payload(first, challenge=challenge, counter=1), begun_with[:1]),
        headers={"Origin": ORIGIN},
    )

    assert complete.status_code == 400
    assert "not the ones it began with" in complete.get_json()["error"]


def test_a_complete_for_another_email_than_its_begin_is_refused(credential_store):
    client = entry_app().test_client()
    authenticator = Authenticator()
    register_simple(client, authenticator)
    register_simple(client, authenticator, email="other@example.com")
    stored = [authenticator.stored_credential_entry()]

    begin = client.post(f"/api/authenticate/begin?email={EMAIL}", json={"credentials": stored})
    challenge = unb64u(begin.get_json()["publicKey"]["challenge"])
    complete = client.post(
        "/api/authenticate/complete?email=other@example.com",
        json=simple_complete_body(assertion_payload(authenticator, challenge=challenge, counter=1), stored),
        headers={"Origin": ORIGIN},
    )

    assert complete.status_code == 400
    assert complete.get_json()["error"].startswith("This authentication began for another email.")


def test_a_complete_checks_the_stored_counter_of_the_username_its_begin_checked(credential_store):
    client = entry_app().test_client()
    authenticator = Authenticator()
    register_simple(client, authenticator, counter=5)
    stored = [authenticator.stored_credential_entry()]

    # The same account with spaces around its name: the record stored under it holds counter 5.
    begin = client.post(f"/api/authenticate/begin?{urlencode({'email': f' {EMAIL} '})}", json={"credentials": stored})
    challenge = unb64u(begin.get_json()["publicKey"]["challenge"])
    complete = client.post(
        f"/api/authenticate/complete?email={EMAIL}",
        json=simple_complete_body(assertion_payload(authenticator, challenge=challenge, counter=4), stored),
        headers={"Origin": ORIGIN},
    )

    assert complete.status_code == 400
    assert "stored 5, received 4" in complete.get_json()["error"]


MAX_SENT = client_credentials.MAX_SENT_CREDENTIALS


# A saved credential whose public key is a CBOR array of 1,000,000 empty maps: fido2's
# decoder took 8.3 s and 74 MiB to read it.
OVERSIZED_KEY = b"\x9a" + (1_000_000).to_bytes(4, "big") + b"\xa0" * 1_000_000


def test_a_begin_sent_a_key_longer_than_any_real_one_answers_as_for_an_unreadable_key(cbor_decodes):
    client = entry_app().test_client()
    authenticator = Authenticator()

    def _begin(public_key: bytes):
        credential = authenticator.stored_credential_entry(cose_key_bytes=public_key)
        return client.post(f"/api/authenticate/begin?email={EMAIL}", json={"credentials": [credential]})

    oversized, unreadable = _begin(OVERSIZED_KEY), _begin(b"\xff")

    assert (oversized.status_code, oversized.get_json()) == (unreadable.status_code, unreadable.get_json())
    assert oversized.get_json() == {"error": simple_authentication.NO_CREDENTIAL_SENT}
    assert cbor_decodes == [1]


def test_a_begin_sent_more_saved_credentials_than_a_browser_keeps_is_refused_before_reading_any(credential_reads):
    client = entry_app().test_client()
    begin = client.post(
        f"/api/authenticate/begin?email={EMAIL}", json={"credentials": saved_credential_list(Authenticator(), MAX_SENT + 1)}
    )

    assert begin.status_code == 400
    assert begin.get_json() == {"error": client_credentials.TOO_MANY_CREDENTIALS}
    assert credential_reads == []
    assert begin.headers.getlist("Set-Cookie") == []


def test_a_complete_sent_more_saved_credentials_than_a_browser_keeps_is_refused_before_reading_any(
    credential_store, credential_reads
):
    authenticator = Authenticator()
    stored = [authenticator.stored_credential_entry()]
    client = entry_app().test_client()
    begin = client.post(f"/api/authenticate/begin?email={EMAIL}", json={"credentials": stored})
    challenge = unb64u(begin.get_json()["publicKey"]["challenge"])
    credential_reads.clear()

    complete = client.post(
        f"/api/authenticate/complete?email={EMAIL}",
        json=simple_complete_body(
            assertion_payload(authenticator, challenge=challenge, counter=1),
            saved_credential_list(authenticator, MAX_SENT + 1),
        ),
        headers={"Origin": ORIGIN},
    )

    assert complete.status_code == 400
    assert complete.get_json() == {"error": client_credentials.TOO_MANY_CREDENTIALS}
    assert credential_reads == []
    with client.session_transaction() as session:
        assert not {"simple_authenticate_state", "authenticate_rp_id", "simple_credentials_email"} & set(session)


def test_a_sign_in_sent_as_many_saved_credentials_as_a_request_may_send_reads_them_all(credential_store, credential_reads):
    authenticator = Authenticator()
    credentials = saved_credential_list(authenticator, MAX_SENT)
    client = entry_app().test_client()
    begin = client.post(f"/api/authenticate/begin?email={EMAIL}", json={"credentials": credentials})
    challenge = unb64u(begin.get_json()["publicKey"]["challenge"])

    complete = client.post(
        f"/api/authenticate/complete?email={EMAIL}",
        json=simple_complete_body(assertion_payload(authenticator, challenge=challenge, counter=1), credentials),
        headers={"Origin": ORIGIN},
    )

    assert len(begin.get_json()["publicKey"]["allowCredentials"]) == MAX_SENT
    assert complete.status_code == 200, complete.get_json()
    assert len(credential_reads) == 2 * MAX_SENT


def _begin_simple(client, credentials) -> bytes:
    begin = client.post(f"/api/authenticate/begin?email={EMAIL}", json={"credentials": credentials})
    assert begin.status_code == 200, begin.get_json()
    return unb64u(begin.get_json()["publicKey"]["challenge"])


def _complete_simple(client, assertion, credentials):
    return client.post(
        f"/api/authenticate/complete?email={EMAIL}",
        json=simple_complete_body(assertion, credentials),
        headers={"Origin": ORIGIN},
    )


def test_a_sign_in_response_over_its_limit_is_refused_before_its_challenge_is_used(make_app, credential_store):
    authenticator = Authenticator()
    credentials = [authenticator.stored_credential_entry()]
    client = make_app({request_limits.REGISTRATION_RESPONSE_LIMIT_KEY: 4096}).test_client()
    assertion = assertion_payload(authenticator, challenge=_begin_simple(client, credentials), counter=1)

    refused = _complete_simple(client, padded_to(assertion, 4097), credentials)
    signed_in = _complete_simple(client, assertion, credentials)

    assert refused.status_code == 413
    assert refused.get_json() == {
        "error": (
            "This authentication's response is 4,097 bytes, more than the 4,096 this server reads for one. "
            "Please restart the authentication flow."
        )
    }
    assert signed_in.status_code == 200, signed_in.get_json()


def test_the_saved_credentials_beside_a_sign_in_response_are_not_measured(make_app, credential_store):
    authenticator = Authenticator()
    credentials = saved_credential_list(authenticator, 100)
    client = make_app({request_limits.REGISTRATION_RESPONSE_LIMIT_KEY: 4096}).test_client()
    challenge = _begin_simple(client, credentials)

    response = _complete_simple(client, padded_to(assertion_payload(authenticator, challenge=challenge, counter=1), 4096), credentials)

    assert len(json.dumps(credentials)) > 4 * 4096
    assert response.status_code == 200, response.get_json()


def test_a_sign_in_response_holding_a_lone_surrogate_is_answered_as_any_unreadable_response(credential_store):
    authenticator = Authenticator()
    credentials = [authenticator.stored_credential_entry()]
    client = entry_app().test_client()
    _begin_simple(client, credentials)

    response = _complete_simple(client, {"id": "\ud800"}, credentials)

    assert response.status_code == 400
    assert response.get_json() == {"error": ceremony_errors.AUTHENTICATION_FAILED}


def test_a_begin_body_that_is_no_object_offers_no_credential():
    response = entry_app().test_client().post(f"/api/authenticate/begin?email={EMAIL}", json=["not", "an", "object"])

    assert response.status_code == 404
    assert response.get_json() == {"error": simple_authentication.NO_CREDENTIAL_SENT}


def test_a_complete_with_no_begin_says_to_start_again_in_json(credential_store):
    authenticator = Authenticator()
    stored = [authenticator.stored_credential_entry()]

    response = entry_app().test_client().post(
        f"/api/authenticate/complete?email={EMAIL}",
        json=simple_complete_body(assertion_payload(authenticator, challenge=b"\x00" * 32, counter=1), stored),
        headers={"Origin": ORIGIN},
    )

    assert response.status_code == 400
    assert response.get_json() == {"error": simple_authentication.STATE_NOT_FOUND}


def test_a_complete_that_sends_no_credential_says_so_in_json(credential_store):
    authenticator = Authenticator()
    client = entry_app().test_client()
    register_simple(client, authenticator)
    stored = [authenticator.stored_credential_entry()]
    begin = client.post(f"/api/authenticate/begin?email={EMAIL}", json={"credentials": stored})
    challenge = unb64u(begin.get_json()["publicKey"]["challenge"])

    response = client.post(
        f"/api/authenticate/complete?email={EMAIL}",
        json=simple_complete_body(assertion_payload(authenticator, challenge=challenge, counter=1), []),
        headers={"Origin": ORIGIN},
    )

    assert response.status_code == 400
    assert response.get_json() == {"error": simple_authentication.NO_CREDENTIAL_TO_VERIFY}


def test_an_assertion_body_that_is_no_object_fails_without_naming_a_credential(credential_store):
    authenticator = Authenticator()
    client = entry_app().test_client()
    stored = [authenticator.stored_credential_entry()]
    begin = client.post(f"/api/authenticate/begin?email={EMAIL}", json={"credentials": stored})
    assert begin.status_code == 200

    response = client.post(
        f"/api/authenticate/complete?email={EMAIL}", json=simple_complete_body(["not", "an", "assertion"], stored)
    )

    assert response.status_code == 400
    assert response.get_json()["error"]
    assert "failedCredentialId" not in response.get_json()


@pytest.mark.parametrize(
    ("query", "sentence"),
    [({}, account.USERNAME_REQUIRED), ({"email": "../escape"}, account.USERNAME_RULES)],
)
def test_a_begin_for_a_username_that_cannot_be_one_issues_no_options(query, sentence):
    stored = [Authenticator().stored_credential_entry()]
    begin = entry_app().test_client().post(f"/api/authenticate/begin?{urlencode(query)}", json={"credentials": stored})

    assert begin.status_code == 400
    assert begin.get_json() == {"error": sentence}
    assert begin.headers.getlist("Set-Cookie") == []


def test_a_credential_the_server_holds_no_record_of_is_checked_against_the_browsers_copy(credential_store):
    registered = Authenticator(credential_id=b"\x01" * 32)
    unregistered = Authenticator(credential_id=b"\x02" * 32)
    client = entry_app().test_client()
    register_simple(client, registered, counter=10)

    response = authenticate_simple(client, unregistered, counter=2, client_sign_count=4)

    assert response.status_code == 400
    assert "stored 4, received 2" in response.get_json()["error"]
    assert response.get_json()["failedCredentialId"] == b64u(unregistered.credential_id)


def test_a_visitor_without_a_namespace_is_checked_against_the_browsers_copy_and_given_none(credential_store):
    # Registered from another browser, or this one's cookies cleared: nothing is stored for it here.
    authenticator = Authenticator()
    register_simple(entry_app().test_client(), authenticator, counter=10)
    client = entry_app().test_client()

    lower = authenticate_simple(client, authenticator, counter=3, client_sign_count=5)
    higher = authenticate_simple(client, authenticator, counter=6, client_sign_count=5)

    assert "stored 5, received 3" in lower.get_json()["error"]
    assert higher.status_code == 200, higher.get_json()
    assert client.get_cookie("fido.mds.session") is None
    with client.session_transaction() as session:
        assert "fido.mds.session" not in session


def test_a_counter_that_cannot_be_saved_fails_the_authentication(credential_store, monkeypatch, caplog):
    authenticator = Authenticator()
    client = entry_app().test_client()
    register_simple(client, authenticator, counter=1)

    def _refuse(*_args, **_kwargs):
        raise OSError("the disk is full")

    monkeypatch.setattr(storage_credentials, "save_if_unchanged", _refuse)
    response = authenticate_simple(client, authenticator, counter=5)

    assert response.status_code == 500
    assert response.get_json() == {"error": "Unable to persist the signature counter."}
    assert "Failed to persist signature counter for " + b64u(authenticator.credential_id) in caplog.text


def test_a_matched_credential_without_readable_bytes_has_no_id():
    assert simple_authentication._matched_credential_id(SimpleNamespace(credential_id=object())) == b""


def test_simple_authenticate_begin_accepts_stored_credentials_alias(monkeypatch):
    captured = {}

    class _FakeServer:
        def authenticate_begin(self, credentials, **_kwargs):
            captured["credential_count"] = len(credentials)
            return {"publicKey": {"challenge": "AQID"}}, {"challenge": "simple-auth-state"}

    monkeypatch.setattr(relying_party, "determine_rp_id", lambda: "example.com")
    monkeypatch.setattr(relying_party, "create_fido_server", lambda **_kwargs: _FakeServer())

    with entry_app().test_client() as client:
        response = client.post(
            "/api/authenticate/begin?email=user@example.com",
            json={"storedCredentials": [_stored_credential_entry(b"simple-auth-alias")]},
        )

        assert response.status_code == 200
        payload = response.get_json()
        # The ceremony state stays server-side and is never echoed back.
        assert "__session_state" not in payload
        assert captured["credential_count"] == 1

        with client.session_transaction() as session_state:
            assert session_state["simple_authenticate_state"]["challenge"] == "simple-auth-state"
            assert isinstance(session_state["simple_authenticate_state"]["issued_at"], float)
            # The credentials' digest, never their public keys: complete is sent them again.
            assert "simple_credentials" not in session_state
            assert isinstance(session_state["simple_credentials_digest"], str)


def test_a_sign_in_backed_up_without_backup_eligibility_is_refused_before_its_counter_is_kept(credential_store):
    client = entry_app().test_client()
    authenticator = Authenticator()
    register_simple(client, authenticator, counter=1)

    refused = authenticate_simple(client, authenticator, counter=5, extra_flags=FLAG_BS)
    accepted = authenticate_simple(client, authenticator, counter=2)

    assert refused.status_code == 400
    assert refused.get_json() == {
        "error": (
            "The authenticator data says this credential is backed up but not backup eligible, "
            "so authentication was rejected."
        ),
        "failedCredentialId": b64u(authenticator.credential_id),
        "assertionErrors": ["backup_state_without_eligibility"],
    }
    # Refused before the counter check: 5 was never stored.
    assert (accepted.status_code, accepted.get_json()["signCountStatus"]) == (200, "ok")


@pytest.mark.parametrize(
    ("client_data", "errors"),
    [
        ({"cross_origin": True}, ["cross_origin_not_allowed"]),
        ({"top_origin": "https://evil.example"}, ["cross_origin_not_allowed"]),
        ({"origin": "http://localhost/evil"}, ["origin_mismatch"]),
        ({"origin": "http://localhost/", "cross_origin": True}, ["origin_mismatch", "cross_origin_not_allowed"]),
    ],
)
def test_a_sign_in_whose_client_data_no_page_of_the_site_has_is_refused_before_its_counter_is_kept(
    credential_store, client_data, errors
):
    client = entry_app().test_client()
    authenticator = Authenticator()
    register_simple(client, authenticator, counter=1)

    refused = authenticate_simple(client, authenticator, counter=5, **client_data)
    accepted = authenticate_simple(client, authenticator, counter=2)

    assert refused.status_code == 400
    assert refused.get_json() == {
        "error": "The client data's origin or frame is not one this server accepts, so authentication was rejected.",
        "failedCredentialId": b64u(authenticator.credential_id),
        "assertionErrors": errors,
    }
    assert (accepted.status_code, accepted.get_json()["signCountStatus"]) == (200, "ok")


@pytest.mark.parametrize(
    ("backup_eligible", "flags", "warnings"),
    [
        (True, FLAG_BE | FLAG_BS, None),
        (None, 0, None),
        (True, 0, ["backup_eligibility_changed: set at registration, not set now"]),
        (False, FLAG_BE, ["backup_eligibility_changed: not set at registration, set now"]),
    ],
)
def test_a_sign_in_says_when_backup_eligibility_is_not_the_registrations(credential_store, backup_eligible, flags, warnings):
    client = entry_app().test_client()
    authenticator = Authenticator()
    register_simple(client, authenticator, counter=1)

    response = authenticate_simple(client, authenticator, counter=2, backup_eligible=backup_eligible, extra_flags=flags)

    assert response.status_code == 200, response.get_json()
    assert response.get_json().get("warnings") == warnings
