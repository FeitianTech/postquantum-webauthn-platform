"""A credential the page sends back from its saved list, read one way for both tabs.

Each tab names the fields it reads and their order (``CredentialFields``); the
key material is read the same way for both: an AAGUID, a credential ID and a
COSE public key (an ML-DSA key's raw form included), made into fido2's
``AttestedCredentialData``. Each tab then builds its own record from it.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from fido2 import cbor
from fido2.cose import CoseKey
from fido2.webauthn import AttestedCredentialData

from .. import encoding
from . import cbor_bounds, client_binary, mldsa

# The most saved credentials one request may send: more than one browser's storage holds
# (about 1,470 of the smallest saved records fit localStorage's 5 MB), so no real browser
# is refused, while a request sent by hand cannot make the server read tens of thousands.
MAX_SENT_CREDENTIALS = 2_000
TOO_MANY_CREDENTIALS = (
    f"This request sent more than {MAX_SENT_CREDENTIALS:,} saved credentials, more than a browser keeps. "
    "Delete some saved credentials and try again."
)

# The longest saved public key read: the largest real COSE key, ML-DSA-87's, is 2,602 bytes.
# fido2's CBOR decoder is quadratic in time, so a longer key is refused before it is decoded.
MAX_PUBLIC_KEY_BYTES = 8 * 1024
# The most CBOR items it may hold: a real key has at most 11 (an EC one: its map, and five names and
# values). A sign-in may send 2,000 keys: at 64 items each they take half a second to read, at the
# 400 a ceremony's response may hold (``cbor_bounds.MAX_ITEMS``) five times that.
MAX_PUBLIC_KEY_ITEMS = 64


def too_many(raw_credentials: Any) -> bool:
    """Whether a list of saved credentials a request sent is longer than ``MAX_SENT_CREDENTIALS``."""

    return isinstance(raw_credentials, list) and len(raw_credentials) > MAX_SENT_CREDENTIALS


@dataclass(frozen=True)
class CredentialFields:
    """Where one tab looks for each part of a credential, and how it reads them.

    ``default_aaguid`` stands in for an entry without an AAGUID; without one,
    such an entry is skipped. ``skip_none`` passes over a field that is
    present but null; ``iterables`` and ``wrappers`` are ``client_binary.read``'s.
    """

    aaguid: tuple[str, ...]
    credential_id: tuple[str, ...]
    public_key: tuple[str, ...]
    default_aaguid: bytes | None = None
    skip_none: bool = True
    iterables: bool = False
    wrappers: bool = False


@dataclass(frozen=True)
class KeyMaterial:
    aaguid: bytes
    credential_id: bytes
    public_key: bytes
    attested: AttestedCredentialData


def select_field(mapping: Mapping[str, Any], keys: Iterable[str], *, skip_none: bool = True) -> tuple[str | None, Any]:
    """The first of ``keys`` in ``mapping`` and its value; with ``skip_none``, the first that is not null."""

    for key in keys:
        if key in mapping:
            value = mapping[key]
            if value is not None or not skip_none:
                return key, value
    return None, None


def select_first(mapping: Mapping[str, Any], keys: Iterable[str], *, skip_none: bool = True) -> Any:
    """The value of the first of ``keys`` in ``mapping``; with ``skip_none``, the first that is not null."""

    return select_field(mapping, keys, skip_none=skip_none)[1]


def read_aaguid(field: str | None, value: Any, *, iterables: bool = False, wrappers: bool = False) -> bytes:
    """An AAGUID's bytes: ``aaguidHex`` holds hex, as its name says; any other field is read as a client's bytes.

    Read as a client's bytes, 32 hex digits would be valid base64url: 24 wrong bytes.
    """

    if field == "aaguidHex" and isinstance(value, str):
        return encoding.decode_hex(value, allow_separators=True)
    return client_binary.read(value, iterables=iterables, wrappers=wrappers)


def read_key_material(entry: Mapping[str, Any], fields: CredentialFields) -> KeyMaterial | None:
    """The entry's key material; ``None`` when a part it needs is absent, and raises when one does not read."""

    aaguid_field, aaguid_raw = select_field(entry, fields.aaguid, skip_none=fields.skip_none)
    credential_id_raw = select_first(entry, fields.credential_id, skip_none=fields.skip_none)
    public_key_raw = select_first(entry, fields.public_key, skip_none=fields.skip_none)
    if credential_id_raw is None or public_key_raw is None:
        return None
    if aaguid_raw is None and fields.default_aaguid is None:
        return None

    def read(value: Any) -> bytes:
        return client_binary.read(value, iterables=fields.iterables, wrappers=fields.wrappers)

    aaguid = (
        fields.default_aaguid
        if aaguid_raw is None
        else read_aaguid(aaguid_field, aaguid_raw, iterables=fields.iterables, wrappers=fields.wrappers)
    )
    credential_id = read(credential_id_raw)
    public_key = read(public_key_raw)
    if len(public_key) > MAX_PUBLIC_KEY_BYTES:
        raise ValueError(f"This saved credential's public key is longer than {MAX_PUBLIC_KEY_BYTES:,} bytes, longer than any real key.")
    # Counted however deep they nest: a walk that stopped at a depth would miss the items below it.
    if cbor_bounds.walk(public_key, max_depth=len(public_key), max_items=MAX_PUBLIC_KEY_ITEMS).items > MAX_PUBLIC_KEY_ITEMS:
        raise ValueError("This saved credential's public key holds more CBOR items than any real key.")

    cose_key = CoseKey.parse(mldsa.with_raw_public_key(cbor.decode(public_key)))
    attested = AttestedCredentialData.create(aaguid, credential_id, cose_key)
    return KeyMaterial(aaguid, credential_id, public_key, attested)
