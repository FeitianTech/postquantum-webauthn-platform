from __future__ import annotations

import logging
from collections.abc import Iterable, Mapping
from typing import Any

from fido2.webauthn import AuthenticationResponse
from flask import Blueprint, jsonify, session

from ... import json_values
from ...challenge_registry import consume_ceremony_state, stamp_ceremony_state
from ...webauthn import byte_members, client_binary, client_credentials
from ...webauthn.attachments import (
    attachment_hint_violation,
    normalize_attachment,
    request_hints,
    resolve_allowed_attachments,
    resolve_effective_attachments,
)
from .. import ceremony_errors, ceremony_session, json_body
from . import (
    algorithms,
    assertion_credentials,
    assertion_options,
    assertion_verification,
    constants,
    parsing,
    request_members,
)

logger = logging.getLogger(__name__)

bp = Blueprint("advanced_authentication", __name__)


@bp.route("/api/advanced/authenticate/begin", methods=["POST"])
@ceremony_session.ceremony_begin
def advanced_authenticate_begin():
    data = json_body.json_object()

    if not data or not data.get("publicKey"):
        return jsonify(
            {"error": "Invalid request: Missing publicKey in CredentialRequestOptions"},
        ), 400

    public_key = data["publicKey"]
    refusal = request_members.authentication_refusal(public_key) or assertion_options.rp_id_refusal(public_key)
    if refusal is not None:
        return jsonify({"error": refusal}), 400

    if not public_key.get("challenge"):
        return jsonify({"error": "Missing required field: challenge"}), 400

    allowed_attachment_values = resolve_effective_attachments(request_hints(public_key), None)
    session["advanced_authenticate_allowed_attachments"] = list(allowed_attachment_values)

    challenge_value = public_key.get("challenge", "")
    challenge_bytes = None
    if challenge_value:
        try:
            challenge_bytes = client_binary.read_request_bytes(challenge_value)
        except (ValueError, TypeError) as exc:
            return jsonify({"error": client_binary.unreadable("Invalid challenge format", exc)}), 400
        if len(challenge_bytes) < constants.MIN_CHALLENGE_BYTES:
            return jsonify({"error": constants.SHORT_CHALLENGE}), 400

    temp_server, rp_id = assertion_options.assertion_server(public_key)
    uv_req = assertion_options.user_verification_requirement(public_key)

    raw_credentials_input = assertion_credentials.credential_list_input(data) or []
    if client_credentials.too_many(raw_credentials_input):
        return jsonify({"error": client_credentials.TOO_MANY_CREDENTIALS}), 400
    stored_records = parsing._parse_client_supplied_credentials(raw_credentials_input)
    if not stored_records:
        error = (
            assertion_credentials.UNREADABLE_CREDENTIALS
            if raw_credentials_input
            else "No credentials detected. Please register a credential first."
        )
        return jsonify({"error": error}), 404

    credentials_for_begin, resident_records, listed = assertion_credentials.select_begin_credentials(
        stored_records, public_key, allowed_attachment_values
    )
    selection_error = assertion_credentials.begin_selection_error(
        credentials_for_begin, resident_records, listed, allowed_attachment_values
    )
    if selection_error is not None:
        return selection_error

    _offer_credential_algorithms(temp_server, credentials_for_begin or [
        record["data"] for record in stored_records if record.get("data") is not None
    ])

    try:
        processed_extensions = assertion_options.process_assertion_extensions(public_key.get("extensions", {}))
    except ValueError as exc:
        return jsonify({"error": client_binary.unreadable("Invalid extension value", exc)}), 400

    credentials_argument: list[Any] | None = credentials_for_begin if credentials_for_begin else None
    options, state = temp_server.authenticate_begin(
        credentials_argument,
        user_verification=uv_req,
        challenge=challenge_bytes,
        extensions=processed_extensions if processed_extensions else None,
    )

    # Stamped so /complete can tell a fresh state from one replayed out of an
    # old cookie.
    session["advanced_auth_state"] = stamp_ceremony_state(dict(state))
    session["advanced_auth_rp"] = {"id": rp_id}

    # The extensions may hold bytes (prf's eval inputs).
    return jsonify(json_values.make_json_safe(_begin_payload(options, listed is None, request_hints(public_key))))


def _offer_credential_algorithms(temp_server: Any, credentials: Iterable[Any]) -> None:
    """Offer the credentials' own algorithms; a listed ID nobody saved has no key, so it adds none."""

    derived_algorithms = algorithms._derive_algorithms_from_credentials(credentials)
    if derived_algorithms:
        temp_server.allowed_algorithms = derived_algorithms


def _begin_payload(options: Any, resident_key_only: bool, hints: list[str]) -> dict[str, Any]:
    """The options, with no allow list when discoverable-only, and the request's hints for the browser."""

    options_payload = dict(options)
    public_key_dict = options_payload.get("publicKey")
    if isinstance(public_key_dict, Mapping):
        allow_list = public_key_dict.get("allowCredentials")
        if resident_key_only or allow_list is None:
            public_key_dict.pop("allowCredentials", None)
        if hints:
            public_key_dict["hints"] = hints
    return options_payload


@bp.route("/api/advanced/authenticate/complete", methods=["POST"])
def advanced_authenticate_complete():
    data = json_body.json_object()
    # Measured, and its CBOR walked, before the ceremony's state is consumed, as a body over the request limit is.
    assertion = data.get("__assertion_response")
    refused = ceremony_errors.authentication_response_too_large(assertion) or ceremony_errors.authentication_cbor_refused(assertion)
    if refused is not None:
        return refused
    number = byte_members.number_refusal(AuthenticationResponse, assertion)
    if number is not None:
        return jsonify({"error": number}), 400

    # Consumed before anything else can fail, as in the simple flow: an early error
    # burns the challenge too, so a replay is always labelled as one. The
    # request editor is permissive, so a replayed or stale server challenge is
    # reported via ``challengeStatus`` rather than rejected -- on every response from here on.
    state = session.pop("advanced_auth_state", None)
    trace: dict[str, Any] = {}
    if state is not None:
        trace = {
            "challengeSource": constants.CHALLENGE_SOURCE_SERVER,
            "challengeStatus": consume_ceremony_state(state),
        }

    def _fail(payload: dict[str, Any], status: int = 400):
        for key, value in trace.items():
            payload.setdefault(key, value)
        return jsonify(payload), status

    response = data.get("__assertion_response")
    if not response:
        return _fail({"error": "Assertion response is required"})

    original_request = {key: value for key, value in data.items() if not key.startswith("__")}

    public_key = original_request.get("publicKey")
    if not isinstance(public_key, Mapping):
        return _fail({"error": "Invalid request: Missing publicKey in JSON editor content"})

    listed = assertion_credentials.listed_ids(public_key)

    violation = request_members.size_refusal(public_key) or _attachment_violation(public_key, response)
    if violation is not None:
        return _fail({"error": violation})

    stored_records, restore_failure = assertion_credentials.restore_complete_credentials(data)
    if restore_failure is not None:
        return _fail(*restore_failure)

    lookup = assertion_credentials.credential_lookup(stored_records)
    answering_credentials = assertion_credentials.answering_credentials(stored_records, listed)

    response_mapping: Mapping[str, Any] = response if isinstance(response, Mapping) else {}
    credential_id_bytes = client_binary.extract_assertion_credential_id(response_mapping)
    selected_record = lookup.get(credential_id_bytes) if credential_id_bytes else None

    refused_credential = assertion_credentials.non_discoverable_error(
        listed is None, selected_record, credential_id_bytes
    ) or assertion_credentials.unlisted_error(listed, selected_record, credential_id_bytes)
    if refused_credential is not None:
        return _fail(refused_credential)

    rp_id, refusal = _ceremony_rp_id(state, trace)
    if refusal is not None:
        return refusal

    # fido2's own steps answer for themselves inside: nothing here raises.
    return assertion_verification.verify_assertion(
        data=data,
        state=state,
        public_key=public_key,
        response=response,
        credentials=answering_credentials,
        lookup=lookup,
        credential_id_bytes=credential_id_bytes,
        selected_record=selected_record,
        trace=trace,
        rp_id=rp_id,
    )


def _attachment_violation(public_key: Mapping[str, Any], response: Any) -> str | None:
    """Why the response's attachment breaks the hints of begin (or of this request), or ``None``."""

    allowed_attachments = resolve_allowed_attachments(
        session.pop("advanced_authenticate_allowed_attachments", None),
        resolve_effective_attachments(request_hints(public_key), None),
    )
    return attachment_hint_violation(
        allowed_attachments,
        normalize_attachment(response.get("authenticatorAttachment") if isinstance(response, Mapping) else None),
    )


def _ceremony_rp_id(state: Any, trace: Mapping[str, Any]) -> tuple[Any, Any]:
    """The RP ID begin kept beside the session's ceremony state, or the 400 when either is gone. fido2 checks the origin."""

    stored_rp = session.pop("advanced_auth_rp", None)
    if state is None or not isinstance(stored_rp, Mapping):
        return None, (
            jsonify(
                {
                    "error": (
                        "Authentication state not found or has expired. "
                        "Please restart the authentication flow."
                    ),
                    **trace,
                }
            ),
            400,
        )
    return stored_rp.get("id"), None
