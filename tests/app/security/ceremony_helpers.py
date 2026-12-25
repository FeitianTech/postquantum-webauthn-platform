"""Real-crypto WebAuthn ceremony builders for the security regression tests.

These helpers deliberately use genuine key material and genuine signatures
(``cryptography``'s EC / Ed25519 primitives) and never stub out any
verification code path. A test that needs a ceremony to fail makes it fail by
producing genuinely wrong bytes, not by patching the verifier.

Only *storage* side effects are stubbed by the tests that use these helpers.
"""
from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Callable, Mapping, Sequence
from typing import Any

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from fido2 import cbor
from fido2.cose import ES256, ES384, ES512, EdDSA

from server.app.routes.simple import authentication as simple_authentication
from server.app.routes.simple import parsing as simple_parsing

RP_ID = "localhost"
ORIGIN = "http://localhost"

# The hash each ECDSA key type signs with.
_ECDSA_HASHES = {"es256": hashes.SHA256, "es384": hashes.SHA384, "es512": hashes.SHA512}

FLAG_UP = 0x01
FLAG_UV = 0x04
FLAG_BE = 0x08
FLAG_BS = 0x10
FLAG_AT = 0x40
FLAG_ED = 0x80


def b64u(raw: bytes) -> str:
    """Encode bytes as unpadded base64url."""

    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def unb64u(value: str) -> bytes:
    """Decode unpadded base64url back to bytes."""

    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


class Authenticator:
    """A minimal software authenticator backed by a real signing key."""

    def __init__(
        self,
        *,
        credential_id: bytes = b"\x42" * 32,
        aaguid: bytes = b"\x00" * 16,
        key_type: str = "es256",
    ) -> None:
        self.credential_id = credential_id
        self.aaguid = aaguid
        self.key_type = key_type
        if key_type == "es256":
            self._private_key: Any = ec.generate_private_key(ec.SECP256R1())
            self.cose_key: Mapping[int, Any] = ES256.from_cryptography_key(
                self._private_key.public_key()
            )
        elif key_type == "es384":
            self._private_key = ec.generate_private_key(ec.SECP384R1())
            self.cose_key = ES384.from_cryptography_key(self._private_key.public_key())
        elif key_type == "es512":
            self._private_key = ec.generate_private_key(ec.SECP521R1())
            self.cose_key = ES512.from_cryptography_key(self._private_key.public_key())
        elif key_type == "ed25519":
            self._private_key = ed25519.Ed25519PrivateKey.generate()
            self.cose_key = EdDSA.from_cryptography_key(self._private_key.public_key())
        else:  # pragma: no cover - defensive guard
            raise ValueError(f"unsupported key type: {key_type}")

    # -- key material -----------------------------------------------------

    @property
    def cose_key_bytes(self) -> bytes:
        return cbor.encode(self.cose_key)

    def cose_key_with_declared_algorithm(self, algorithm: int) -> bytes:
        """Return this key's CBOR with COSE label 3 overridden.

        Used to build a credential whose own key declares an algorithm this
        server cannot verify.
        """

        mutated = dict(self.cose_key)
        mutated[3] = algorithm
        return cbor.encode(mutated)

    def sign(self, message: bytes) -> bytes:
        if self.key_type in _ECDSA_HASHES:
            return self._private_key.sign(message, ec.ECDSA(_ECDSA_HASHES[self.key_type]()))
        return self._private_key.sign(message)

    # -- ceremony material ------------------------------------------------

    def authenticator_data(
        self,
        *,
        rp_id: str = RP_ID,
        counter: int = 0,
        include_credential: bool = True,
        user_verified: bool = True,
        cose_key_bytes: bytes | None = None,
        user_present: bool = True,
        extra_flags: int = 0,
        extensions: Mapping[Any, Any] | None = None,
    ) -> bytes:
        """authData; with ``extensions``, the ED flag and those extension outputs after the credential."""

        flags = (FLAG_UP if user_present else 0) | extra_flags | (FLAG_ED if extensions is not None else 0)
        if user_verified:
            flags |= FLAG_UV
        if include_credential:
            flags |= FLAG_AT

        data = (
            hashlib.sha256(rp_id.encode("utf-8")).digest()
            + bytes([flags])
            + counter.to_bytes(4, "big")
        )
        if include_credential:
            key_bytes = self.cose_key_bytes if cose_key_bytes is None else cose_key_bytes
            data += (
                self.aaguid
                + len(self.credential_id).to_bytes(2, "big")
                + self.credential_id
                + key_bytes
            )
        if extensions is not None:
            data += cbor.encode(dict(extensions))
        return data

    def stored_credential_entry(
        self,
        *,
        declared_algorithm: int | None = None,
        cose_key_bytes: bytes | None = None,
        resident: bool = True,
        backup_eligible: bool | None = None,
        user_handle: bytes | None = None,
    ) -> dict[str, Any]:
        """Build the client-supplied credential record the advanced tab sends.

        ``declared_algorithm`` populates the ``algorithm`` field, which is
        independent of the COSE key's own label 3 -- that independence is the
        heart of the custom-algorithm bypass. ``backup_eligible`` is the BE flag
        the page's record kept from the registration, and ``user_handle`` the
        record's user handle, each sent only when given.
        """

        entry: dict[str, Any] = {
            "credentialId": b64u(self.credential_id),
            "publicKey": b64u(
                self.cose_key_bytes if cose_key_bytes is None else cose_key_bytes
            ),
            "aaguid": b64u(self.aaguid),
            "resident": resident,
        }
        if declared_algorithm is not None:
            entry["algorithm"] = declared_algorithm
        if backup_eligible is not None:
            entry["backupEligible"] = backup_eligible
        if user_handle is not None:
            entry["userHandleHex"] = user_handle.hex()
        return entry


def client_data(
    *,
    challenge: bytes,
    ceremony_type: str,
    origin: str = ORIGIN,
    cross_origin: bool = False,
    top_origin: str | None = None,
) -> bytes:
    """Serialise a clientDataJSON blob, with a ``topOrigin`` only when one is given."""

    return json.dumps(
        {
            "type": ceremony_type,
            "challenge": b64u(challenge),
            "origin": origin,
            "crossOrigin": cross_origin,
            **({} if top_origin is None else {"topOrigin": top_origin}),
        },
        separators=(",", ":"),
    ).encode("utf-8")


def attestation_object(auth_data: bytes, *, fmt: str = "none", att_stmt: Mapping[str, Any] | None = None) -> bytes:
    return cbor.encode(
        {"fmt": fmt, "attStmt": dict(att_stmt or {}), "authData": auth_data}
    )


def beside_nesting(json_object: bytes, depth: int) -> bytes:
    """A JSON object's text with one more member before its own: a number inside ``depth`` lists."""

    return b'{"nested": ' + b"[" * depth + b"0" + b"]" * depth + b", " + json_object[1:]


def first_depths_answered_otherwise(answer: Callable[[int], Any], deepest: int) -> range:
    """Where ``answer`` stops being what it is at depth 0, found by halving up to ``deepest``.

    Python's nesting limit differs by version and counts from where the call stands: it is no figure to write down.
    """

    first, same, other = answer(0), 0, deepest
    while other - same > 1:
        middle = (same + other) // 2
        same, other = (middle, other) if answer(middle) == first else (same, middle)
    return range(other, other + 4)


def shared_where_fido2_reads_plain_items(auth_data: bytes, *, levels: int) -> bytes:
    """A "none" attestation object of ``auth_data`` that fido2 and cbor2 read differently.

    After its key "x", fido2 reads the byte 0xfb alone, as false, then the key 1 and a byte
    string holding the rest. cbor2 reads 0xfb and the eight bytes after it as a double, then
    the key "y" and a value of ``levels`` levels whose two halves are one shared value (tags
    28 and 29): 2**levels leaves when written out.
    """

    shared: Any = "s"
    for _ in range(levels):
        shared = [shared, shared]
    rest = cbor2.dumps("y") + cbor2.dumps(shared, value_sharing=True)
    members = cbor.encode({"fmt": "none", "attStmt": {}, "authData": auth_data})[1:]
    return b"\xa5" + members + cbor.encode("x") + b"\xfb\x01\x5a" + (2 + len(rest)).to_bytes(4, "big") + b"\0\0" + rest


def packed_statement(
    authenticator: Authenticator,
    signed: bytes,
    *,
    attestation_key: ec.EllipticCurvePrivateKey | None = None,
    x5c: Sequence[bytes] = (),
) -> dict[str, Any]:
    """A packed attestation statement over ``signed`` (authData || SHA-256(clientDataJSON)).

    Without ``attestation_key`` it is a self attestation, signed by the
    credential's own key; with one, an ES256 signature by that key, whose
    certificate comes first in ``x5c``.
    """

    if attestation_key is None:
        return {"alg": authenticator.cose_key[3], "sig": authenticator.sign(signed)}
    return {"alg": -7, "sig": attestation_key.sign(signed, ec.ECDSA(hashes.SHA256())), "x5c": list(x5c)}


def registration_payload(
    authenticator: Authenticator,
    *,
    challenge: bytes,
    origin: str = ORIGIN,
    rp_id: str = RP_ID,
    cross_origin: bool = False,
    top_origin: str | None = None,
    cose_key_bytes: bytes | None = None,
    counter: int = 0,
    attestation: str | Callable[[Authenticator, bytes, bytes], tuple[str, dict[str, Any]]] = "none",
    attestation_key: ec.EllipticCurvePrivateKey | None = None,
    x5c: Sequence[bytes] = (),
    extra_flags: int = 0,
    extensions: Mapping[Any, Any] | None = None,
) -> dict[str, Any]:
    """Build a complete, genuinely-signed registration response.

    ``attestation`` is ``none``, ``packed`` (``packed_statement``, with
    ``attestation_key`` and ``x5c``) or what builds a format and its statement
    from the authenticator, authData and SHA-256(clientDataJSON);
    ``extra_flags`` are authData flag bits set beside UP, UV and AT (the backup
    flags); ``extensions`` the authenticator's extension outputs.
    """

    data = client_data(
        challenge=challenge, ceremony_type="webauthn.create", origin=origin,
        cross_origin=cross_origin, top_origin=top_origin,
    )
    auth_data = authenticator.authenticator_data(
        rp_id=rp_id, cose_key_bytes=cose_key_bytes, counter=counter, extra_flags=extra_flags, extensions=extensions
    )
    client_data_hash = hashlib.sha256(data).digest()
    statement: dict[str, Any] = {}
    if attestation == "packed":
        statement = packed_statement(authenticator, auth_data + client_data_hash, attestation_key=attestation_key, x5c=x5c)
    elif callable(attestation):
        attestation, statement = attestation(authenticator, auth_data, client_data_hash)
    return {
        "id": b64u(authenticator.credential_id),
        "rawId": b64u(authenticator.credential_id),
        "type": "public-key",
        "response": {
            "clientDataJSON": b64u(data),
            "attestationObject": b64u(attestation_object(auth_data, fmt=attestation, att_stmt=statement)),
        },
        "clientExtensionResults": {},
    }


def assertion_payload(
    authenticator: Authenticator,
    *,
    challenge: bytes,
    origin: str = ORIGIN,
    cross_origin: bool = False,
    top_origin: str | None = None,
    rp_id: str = RP_ID,
    counter: int = 1,
    valid_signature: bool = True,
    extra_flags: int = 0,
    user_handle: bytes | None = None,
) -> dict[str, Any]:
    """Build an assertion response.

    With ``valid_signature=False`` the signature is a real signature over the
    WRONG message -- structurally well formed, cryptographically invalid.
    ``extra_flags`` are authData flag bits set beside UP and UV (the backup
    flags); ``user_handle``, when given, is the response's userHandle.
    """

    data = client_data(
        challenge=challenge, ceremony_type="webauthn.get", origin=origin,
        cross_origin=cross_origin, top_origin=top_origin,
    )
    auth_data = authenticator.authenticator_data(
        rp_id=rp_id, counter=counter, include_credential=False, extra_flags=extra_flags
    )
    signed_message = auth_data + hashlib.sha256(data).digest()
    if not valid_signature:
        signed_message = b"not-the-assertion-message" + signed_message
    signature = authenticator.sign(signed_message)

    response = {
        "clientDataJSON": b64u(data),
        "authenticatorData": b64u(auth_data),
        "signature": b64u(signature),
    }
    if user_handle is not None:
        response["userHandle"] = b64u(user_handle)
    return {
        "id": b64u(authenticator.credential_id),
        "rawId": b64u(authenticator.credential_id),
        "type": "public-key",
        "response": response,
        "clientExtensionResults": {},
    }


def padded_to(credential: Mapping[str, Any], size: int) -> dict[str, Any]:
    """``credential`` with a ``padding`` member that makes it exactly ``size`` bytes of compact JSON."""

    padded = {**credential, "padding": ""}
    padded["padding"] = "x" * (size - len(json.dumps(padded, separators=(",", ":")).encode()))
    return padded


def advanced_public_key_options(
    *,
    challenge: bytes,
    rp_id: str = RP_ID,
    username: str = "user@example.com",
    algorithms: Sequence[int] = (-7,),
) -> dict[str, Any]:
    return {
        "rp": {"id": rp_id, "name": "FIDO2/WebAuthn PQC Developer Tools"},
        "user": {
            "id": b"user-handle".hex(),
            "name": username,
            "displayName": "A. User",
        },
        "challenge": {"$base64url": b64u(challenge)},
        "pubKeyCredParams": [{"type": "public-key", "alg": alg} for alg in algorithms],
    }


SIMPLE_EMAIL = "user@example.com"


def _simple_query(email: str | None) -> str:
    return f"?email={email}" if email else ""


def begin_simple_registration(client: Any, *, email: str = SIMPLE_EMAIL) -> bytes:
    """Begin a Simple registration for ``email``; asserts it began, returns its challenge."""

    begin = client.post(f"/api/register/begin?email={email}", json={"credentials": []})
    assert begin.status_code == 200, begin.get_json()
    return unb64u(begin.get_json()["publicKey"]["challenge"])


def complete_simple_registration(client: Any, authenticator: Authenticator, **payload: Any) -> Any:
    """Begin and complete a Simple registration of ``authenticator``; complete's answer, whatever it is.

    ``payload`` goes to ``registration_payload``.
    """

    query = _simple_query(SIMPLE_EMAIL)
    begin = client.post(f"/api/register/begin{query}", json={"credentials": []})
    challenge = unb64u(begin.get_json()["publicKey"]["challenge"])
    return client.post(
        f"/api/register/complete{query}",
        json=registration_payload(authenticator, challenge=challenge, **payload),
        headers={"Origin": ORIGIN},
    )


def register_simple(client: Any, authenticator: Authenticator, *, counter: int = 0, email: str | None = SIMPLE_EMAIL) -> Any:
    """Register ``authenticator`` through the Simple tab's routes; asserts it worked, returns complete's answer."""

    query = _simple_query(email)
    begin = client.post(f"/api/register/begin{query}", json={"credentials": []})
    assert begin.status_code == 200, begin.get_json()
    challenge = unb64u(begin.get_json()["publicKey"]["challenge"])
    complete = client.post(
        f"/api/register/complete{query}",
        json=registration_payload(authenticator, challenge=challenge, counter=counter),
        headers={"Origin": ORIGIN},
    )
    assert complete.status_code == 200, complete.get_json()
    return complete


def authenticate_simple(
    client: Any,
    authenticator: Authenticator,
    *,
    counter: int,
    client_sign_count: int | None = None,
    email: str | None = SIMPLE_EMAIL,
    backup_eligible: bool | None = None,
    **payload: Any,
) -> Any:
    """Authenticate with ``authenticator`` through the Simple tab's routes; complete's answer.

    ``client_sign_count`` is the counter the browser's copy of the credential claims, and
    ``backup_eligible`` the BE flag it kept from the registration; ``payload`` goes to
    ``assertion_payload``.
    """

    entry = authenticator.stored_credential_entry(backup_eligible=backup_eligible)
    if client_sign_count is not None:
        entry["signCount"] = client_sign_count
    query = _simple_query(email)
    begin = client.post(f"/api/authenticate/begin{query}", json={"credentials": [entry]})
    assert begin.status_code == 200, begin.get_json()
    challenge = unb64u(begin.get_json()["publicKey"]["challenge"])
    return client.post(
        f"/api/authenticate/complete{query}",
        json=simple_complete_body(
            assertion_payload(authenticator, challenge=challenge, counter=counter, **payload),
            [entry],
        ),
        headers={"Origin": ORIGIN},
    )


def saved_credential_list(authenticator: Authenticator, count: int) -> list[dict[str, Any]]:
    """A browser's saved list of ``count`` credentials: ``authenticator``'s first, then others of its key."""

    entry = authenticator.stored_credential_entry()
    return [entry] + [{**entry, "credentialId": b64u(index.to_bytes(4, "big"))} for index in range(1, count)]


def simple_complete_body(credential: Mapping[str, Any], credentials: list[Any]) -> dict[str, Any]:
    """What the page sends /api/authenticate/complete: the assertion's JSON, and the credentials begin was sent."""

    return {"credential": credential, "credentials": credentials}


def keep_simple_credentials(session: Any, credentials: list[Any]) -> None:
    """Put into ``session`` what /api/authenticate/begin keeps of ``credentials``: their digest."""

    _, serialized = simple_parsing._parse_client_credentials(credentials)
    session["simple_credentials_digest"] = simple_authentication.credentials_digest(serialized)
