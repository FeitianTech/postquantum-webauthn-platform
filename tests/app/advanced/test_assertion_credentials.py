"""Tests for which saved credentials an advanced authentication may use."""
from __future__ import annotations

import pytest

from server.app.routes.advanced import assertion_credentials
from tests.app.entry_app import entry_app
from tests.app.security.ceremony_helpers import (
    Authenticator,
    assertion_payload,
    b64u,
    unb64u,
)

from .assertion_ceremony import begin, complete

FAKE_ID = b"\x0b\xad\xbe\xef"


def _listed(*credential_ids):
    return [{"type": "public-key", "id": {"$hex": credential_id.hex()}} for credential_id in credential_ids]


def _offered(response):
    assert response.status_code == 200, response.get_json()
    return response.get_json()["publicKey"]["allowCredentials"]


def _descriptors(*credential_ids):
    return [{"id": b64u(credential_id), "type": "public-key"} for credential_id in credential_ids]


def test_allow_list_entries_that_do_not_read_are_passed_over():
    authenticator = Authenticator()

    response = begin(
        entry_app().test_client(),
        [authenticator.stored_credential_entry()],
        allowCredentials=[
            "not a descriptor",
            {"type": "not-public-key", "id": authenticator.credential_id.hex()},
            {"type": "public-key"},
            {"type": "public-key", "id": ""},
            {"type": "public-key", "id": "not hex"},
            {"type": "public-key", "id": 7},
            {"type": "public-key", "id": {"$hex": "zz"}},
            {"type": "public-key", "id": {"$base64url": "%%"}},
            {"type": "public-key", "id": authenticator.credential_id.hex()},
        ],
    )

    assert _offered(response) == _descriptors(authenticator.credential_id)


@pytest.mark.parametrize(
    "listed",
    [[FAKE_ID], [b"\x01" * 16, FAKE_ID], [FAKE_ID, b"\x02" * 16, b"\x01" * 16]],
    ids=["a fake alone", "a saved one, then a fake", "a fake, then both saved in another order"],
)
def test_the_credentials_offered_are_the_ones_listed_saved_or_not(listed):
    saved = [Authenticator(credential_id=credential_id).stored_credential_entry() for credential_id in (b"\x01" * 16, b"\x02" * 16)]

    # The first is listed twice, and offered once.
    response = begin(entry_app().test_client(), saved, allowCredentials=_listed(*listed, listed[0]))

    assert _offered(response) == _descriptors(*listed)


def test_a_credential_saved_twice_is_offered_once():
    authenticator = Authenticator()
    entry = authenticator.stored_credential_entry()

    response = begin(entry_app().test_client(), [entry, entry], allowCredentials=_listed(authenticator.credential_id))

    assert _offered(response) == _descriptors(authenticator.credential_id)
    record = {"id": b"\x01", "data": "offered"}
    assert assertion_credentials.select_begin_credentials([record, record], {}, [])[0] == ["offered"]


def test_the_hints_leave_out_a_listed_credential_of_another_attachment_and_keep_an_unknown_one():
    key, platform = Authenticator(credential_id=b"\x01" * 16), Authenticator(credential_id=b"\x02" * 16)
    saved = [
        {**key.stored_credential_entry(), "authenticatorAttachment": "cross-platform"},
        {**platform.stored_credential_entry(), "authenticatorAttachment": "platform"},
    ]

    response = begin(
        entry_app().test_client(), saved, hints=["security-key"],
        allowCredentials=_listed(platform.credential_id, FAKE_ID, key.credential_id),
    )

    assert _offered(response) == _descriptors(FAKE_ID, key.credential_id)


@pytest.mark.parametrize(
    ("changes", "error"),
    [
        ({"allowCredentials": [{"type": "public-key", "id": "not hex"}]}, "None of the entries in allowCredentials can be offered."),
        (
            {"allowCredentials": [{"type": "public-key", "id": "not hex"}], "hints": ["security-key"]},
            "None of the entries in allowCredentials can be offered.",
        ),
        ({"allowCredentials": _listed(b"\x42" * 32), "hints": ["security-key"]}, "No credentials matched the selected hints."),
    ],
    ids=["no ID reads", "no ID reads, whatever the hints", "the hints leave out every one"],
)
def test_a_list_with_nothing_to_offer_is_refused_and_never_sent_empty(changes, error):
    # Without a list, both saved credentials would be offered: to the browser an empty list is no list.
    saved = [
        {**Authenticator().stored_credential_entry(), "authenticatorAttachment": "platform"},
        {**Authenticator(credential_id=b"\x01").stored_credential_entry(), "authenticatorAttachment": "cross-platform"},
    ]

    response = begin(entry_app().test_client(), saved, **changes)

    assert response.status_code == 404
    assert response.get_json()["error"].startswith(error)


def test_an_empty_list_is_no_list():
    authenticator = Authenticator()
    entries = [authenticator.stored_credential_entry()]
    client = entry_app().test_client()

    without_a_list = begin(client, entries).get_json()
    response = begin(client, entries, allowCredentials=[])

    assert response.status_code == 200, response.get_json()
    assert response.get_json() == without_a_list
    assert "allowCredentials" not in without_a_list["publicKey"]


def test_a_record_without_credential_id_bytes_is_never_offered():
    records = [{"id": "not bytes", "data": "unread"}, {"id": b"\x01", "data": "offered"}]

    assert assertion_credentials.select_begin_credentials(records, {}, []) == (["offered"], [], None)


@pytest.mark.parametrize(
    ("resident_records", "listed", "hints", "error"),
    [
        ([], {}, [], "None of the entries in allowCredentials can be offered."),
        ([], {b"\x01": None}, ["platform"], "No credentials matched the selected hints."),
        ([{}], None, [], "No resident key credentials are available."),
        ([{}], None, ["platform"], "No resident key credentials matched the selected hints."),
    ],
)
def test_begin_says_why_no_credential_can_be_offered(make_app, resident_records, listed, hints, error):
    with make_app().test_request_context():
        response, status = assertion_credentials.begin_selection_error([], resident_records, listed, hints)

        assert status == 404
        assert response.get_json()["error"].startswith(error)
        assert assertion_credentials.begin_selection_error(["offered"], resident_records, listed, hints) is None


@pytest.mark.parametrize(("resident", "refused"), [(False, True), (None, False), (True, False)])
def test_only_a_record_that_says_it_is_not_discoverable_fails_a_discoverable_only_ceremony(resident, refused):
    record = {"resident": resident}

    error = assertion_credentials.non_discoverable_error(True, record, b"\x01")

    assert (error is not None) is refused
    if refused:
        assert error["failedCredentialId"] == "AQ"


def test_a_credential_whose_discoverability_is_unknown_answers_a_ceremony_without_an_allow_list():
    authenticator = Authenticator()
    entry = authenticator.stored_credential_entry()
    del entry["resident"]
    client = entry_app().test_client()
    challenge = unb64u(begin(client, [entry]).get_json()["publicKey"]["challenge"])

    response = complete(client, [entry], assertion_payload(authenticator, challenge=challenge))

    assert response.status_code == 200, response.get_json()
    assert response.get_json()["verified"] is True


def _signed_in(allow_credentials, saved, used, **answer):
    """The answer to a sign-in whose request has ``allow_credentials``, answered by ``used`` (``answer`` replaces its members)."""

    client = entry_app().test_client()
    entries = [authenticator.stored_credential_entry() for authenticator in saved]
    offer = begin(client, entries, allowCredentials=allow_credentials)
    assert offer.status_code == 200, offer.get_json()
    challenge = unb64u(offer.get_json()["publicKey"]["challenge"])
    assertion = {**assertion_payload(used, challenge=challenge), **answer}
    return complete(client, entries, assertion, allowCredentials=allow_credentials)


def test_only_a_credential_the_request_lists_signs_in():
    listed, unlisted = Authenticator(credential_id=b"\x01" * 16), Authenticator(credential_id=b"\x02" * 16)
    allow_credentials = _listed(FAKE_ID, listed.credential_id)

    accepted = _signed_in(allow_credentials, [listed, unlisted], listed)
    refused = _signed_in(allow_credentials, [listed, unlisted], unlisted)

    assert accepted.status_code == 200, accepted.get_json()
    assert accepted.get_json()["verified"] is True
    assert refused.status_code == 400
    body = refused.get_json()
    assert body["error"].startswith("The credential used is not one the request's allowCredentials lists.")
    assert body["failedCredentialId"] == b64u(unlisted.credential_id)
    assert "verified" not in body


def test_a_credential_nobody_saved_is_unknown_whether_the_request_lists_it_or_not():
    saved, unknown = Authenticator(credential_id=b"\x01" * 16), Authenticator(credential_id=FAKE_ID)

    for allow_credentials in (_listed(saved.credential_id), _listed(saved.credential_id, FAKE_ID)):
        response = _signed_in(allow_credentials, [saved], unknown)

        assert response.status_code == 400
        assert response.get_json()["error"] == "Unknown credential ID."


def test_an_id_only_fido2_can_read_does_not_sign_in_with_an_unlisted_credential():
    listed, unlisted = Authenticator(credential_id=b"\x01" * 16), Authenticator(credential_id=b"\x02" * 16)
    # fido2 drops the stray characters; the app reads no ID.
    stray = f"%{b64u(unlisted.credential_id)}%%%"

    response = _signed_in(_listed(listed.credential_id), [listed, unlisted], unlisted, id=stray, rawId=stray)

    assert response.status_code == 400
    assert response.get_json()["verified"] is False
    assert response.get_json()["error"] == "Unknown credential ID."
