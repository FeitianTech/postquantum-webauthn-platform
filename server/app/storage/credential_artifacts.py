"""Server-side storage for advanced credential artifacts.

An artifact is kept per metadata session: on GCS under
``user-data/<session>/credential-artifacts/``, locally under
``<artifact dir>/<session>/``, each named by the SHA-256 of its storage id.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import threading
import time
from collections.abc import Iterable
from typing import Any

from .. import visitor_session
from ..config.paths import ARTIFACT_STORE, store_dir
from . import common
from .cloud import (
    blob_exists,
    build_blob_name,
    delete_blob,
    download_bytes,
    download_bytes_with_generation,
    list_blob_stats,
    upload_bytes,
    upload_bytes_if_generation,
)
from .common import (
    Quota,
    StorageQuotaExceeded,
    StorageReadError,
    assert_contained_blob_name,
    describe_size,
    file_lock,
    resolve_contained_path,
    resolve_session_id,
    validate_storage_component,
)

__all__ = [
    "store_credential_artifact",
    "load_credential_artifact",
    "load_credential_artifacts",
    "delete_credential_artifact_with_status",
    "refuse_when_full",
    "usage",
]

logger = logging.getLogger(__name__)


class ArtifactUndecodable(Exception):
    """A stored artifact record exists, but its content does not decode.

    A read that only shows the artifact skips it with a warning, as the
    credential store does; a merge refuses rather than replace it unread.
    """




def _artifact_dir() -> str:
    return store_dir(*ARTIFACT_STORE)


_ARTIFACT_SUBDIR = "credential-artifacts"
# Striped per-key locks: serialise read-merge-write for one artifact without
# making every artifact operation in the process wait on network I/O. They keep
# threads apart; across processes a local record's writers hold an flock on its
# ``.lock`` file, and on GCS a merge is conditional on the generation it read.
_LOCK_STRIPES = tuple(threading.RLock() for _ in range(64))
# A merge that loses re-reads and merges into the winner's record. Each other
# writer wins at most once while it waits, so eight attempts cover eight at once.
_MERGE_ATTEMPTS = 8
# What one answer holds of a namespace's artifacts, all of it in memory at once. The page asks for the
# details its saved credentials lack and keeps those it is given, so its next load asks for the rest.
BULK_MAX_ARTIFACTS = 100
BULK_MAX_BYTES = 1024 * 1024
BULK_MAX_VALUES = 100_000
# How large an artifact may grow, by a merge too: each request parses the one it reads whole, and what
# that costs is set by its values more than by its bytes. The largest real artifact measured holds
# under 2,000.
MAX_ARTIFACT_BYTES = 1024 * 1024
MAX_ARTIFACT_VALUES = 20_000
# What the visitor reads when their saved credentials' artifacts fill their namespace's quota.
# Each says what to do, so the page adds no advice of its own (shared/failed-response.js).
_COUNT_FULL = (
    "This browser already keeps {count} saved credentials on this server, the most it keeps "
    "for one visitor. Delete ones you no longer use and try again."
)
_BYTES_PAST = (
    "Saving this credential would take this browser's saved credentials past the {size} this "
    "server keeps for one visitor. Delete ones you no longer use and try again."
)
_BYTES_FULL = (
    "This browser's saved credentials already take the {size} this server keeps for one visitor. "
    "Delete ones you no longer use and try again."
)

# No advice: what is large may be the attestation, which the visitor cannot shorten.
_ARTIFACT_TOO_LARGE = (
    "This credential's details are more than this server keeps for one saved credential "
    "({size}, or {values} values), so they were not saved."
)


def _lock_for(storage_id: str, session_id: str) -> threading.RLock:
    digest = hashlib.sha256(f"{session_id}\0{storage_id}".encode("utf-8")).digest()
    return _LOCK_STRIPES[digest[0] % len(_LOCK_STRIPES)]


def _normalise_storage_id(storage_id: Any) -> str | None:
    if not isinstance(storage_id, str):
        return None

    trimmed = storage_id.strip()
    if not trimmed:
        return None

    return trimmed


def _session_directory(session_id: str) -> str:
    return resolve_contained_path(_artifact_dir(), validate_storage_component(session_id))


def _artifact_path(storage_id: str, session_id: str) -> str:
    # ``_artifact_filename`` is a SHA-256 digest, so it cannot traverse today.
    # The containment check keeps that true if the naming scheme ever changes;
    # the session id, which comes from the session, is validated as a name.
    return resolve_contained_path(_session_directory(session_id), _artifact_filename(storage_id))


def _artifact_filename(storage_id: str) -> str:
    digest = hashlib.sha256(storage_id.encode("utf-8")).hexdigest()
    return f"{digest}.json"


def _artifact_prefix(session_id: str) -> str:
    return common.session_prefix(session_id, _ARTIFACT_SUBDIR)


def _artifact_blob(storage_id: str, session_id: str) -> str:
    filename = _artifact_filename(storage_id)
    prefix = _artifact_prefix(session_id)
    return assert_contained_blob_name(build_blob_name(filename, prefix=prefix), prefix=prefix)



def _ensure_directory(session_id: str) -> None:
    common.make_store_directory(_artifact_dir(), _session_directory(session_id))


def _write_file(path: str, encoded: bytes) -> None:
    tmp_path = f"{path}.tmp"
    with open(tmp_path, "wb") as handle:
        handle.write(encoded)
    os.replace(tmp_path, path)


def _resolve_session_id(session_id: str | None = None) -> str:
    return resolve_session_id(session_id, visitor_session.ensure_id)


def _read_stored(storage_id: str, session_id: str) -> tuple[bytes | None, str]:
    """The stored record's bytes, ``None`` when nothing is stored, and where it is.

    Only a missing object or file is "nothing stored": any other error raises
    ``StorageReadError``, which the app answers with 503.
    """

    if common.using_gcs():
        blob_name = _artifact_blob(storage_id, session_id)
        try:
            return download_bytes(blob_name), blob_name
        except Exception as exc:
            raise StorageReadError(f"Could not read {blob_name}") from exc
    path = _artifact_path(storage_id, session_id)
    try:
        with open(path, "rb") as handle:
            return handle.read(), path
    except FileNotFoundError:
        return None, path
    except OSError as exc:
        raise StorageReadError(f"Could not read {path}") from exc


def _decode_stored(payload: bytes | None, source: str) -> dict[str, Any] | None:
    """The record ``payload`` holds, ``None`` for nothing stored; ``ArtifactUndecodable`` otherwise."""

    if payload is None:
        return None
    try:
        record = json.loads(payload.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        # Not UTF-8, not JSON, a number Python will not convert, nesting too deep
        # to parse. The reason, never the content.
        raise ArtifactUndecodable(f"Could not decode {source}: {type(exc).__name__}") from None
    if not isinstance(record, dict):
        raise ArtifactUndecodable(f"Could not decode {source}: a {type(record).__name__}, not a record")
    return record


def _read_record(storage_id: str, session_id: str) -> dict[str, Any] | None:
    """The stored record, or ``None`` when nothing is stored or it does not decode (logged)."""

    return _decode_or_skip(*_read_stored(storage_id, session_id))


def _decode_or_skip(payload: bytes | None, source: str) -> dict[str, Any] | None:
    try:
        return _decode_stored(payload, source)
    except ArtifactUndecodable as exc:
        logger.warning("Skipped an undecodable credential artifact: %s", exc)
        return None


def _record_to_merge_into(storage_id: str, session_id: str) -> dict[str, Any] | None:
    """The record a merge extends; one that does not decode refuses the merge, never is overwritten."""

    payload, source = _read_stored(storage_id, session_id)
    try:
        return _decode_stored(payload, source)
    except ArtifactUndecodable as exc:
        raise StorageReadError(str(exc)) from exc


def _encode_record(record: dict[str, Any]) -> bytes:
    return json.dumps(record, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _value_count(encoded: bytes) -> int:
    """About how many JSON values ``encoded`` holds: its commas and opening brackets, those in its texts too."""

    return encoded.count(b",") + encoded.count(b"[") + encoded.count(b"{")


def _write_record(storage_id: str, session_id: str, encoded: bytes) -> None:
    if common.using_gcs():
        blob_name = _artifact_blob(storage_id, session_id)
        upload_bytes(blob_name, encoded, content_type="application/json")
        return

    _ensure_directory(session_id)
    _write_file(_artifact_path(storage_id, session_id), encoded)


def usage(session_id: str) -> dict[str, int]:
    """The namespace's stored artifacts: each one's name in the store, and its size in bytes.

    One listing, on either backend. A store that cannot be listed raises
    ``StorageReadError``: a quota is never judged on fewer artifacts than are stored.
    """

    if common.using_gcs():
        prefix = _artifact_prefix(session_id) + "/"
        try:
            stats = list_blob_stats(prefix)
        except Exception as exc:
            raise StorageReadError(f"the artifacts of {session_id} could not be listed") from exc
        return {stat.name[len(prefix) :]: stat.size for stat in stats if stat.name.endswith(".json")}

    directory = _session_directory(session_id)
    try:
        with os.scandir(directory) as entries:
            # A record's .lock and .tmp files beside it are no artifacts.
            return {entry.name: entry.stat().st_size for entry in entries if entry.name.endswith(".json") and entry.is_file()}
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise StorageReadError(f"the artifacts of {session_id} could not be listed") from exc


def refuse_when_full(session_id: str | None, quota: Quota) -> None:
    """Refuse, before a registration begins, a namespace whose artifacts already fill its quota.

    So the authenticator is not asked for a credential the store would refuse.
    A visitor without a namespace has stored nothing.
    """

    if not session_id:
        return
    stored = usage(session_id)
    if len(stored) >= quota.count:
        raise StorageQuotaExceeded(409, _COUNT_FULL.format(count=f"{quota.count:,}"))
    if sum(stored.values()) >= quota.total_bytes:
        raise StorageQuotaExceeded(413, _BYTES_FULL.format(size=describe_size(quota.total_bytes)))


def _check_quota(quota: Quota | None, session_id: str, storage_id: str, encoded: bytes) -> None:
    """Refuse a write past the namespace's quota: a new artifact past the count (409), or one that
    grows the namespace's artifacts past their bytes (413); and one larger than an artifact may be
    (413), unless an earlier release stored it larger than that and it does not grow."""

    if quota is None:
        return
    stored = usage(session_id)
    current = stored.get(_artifact_filename(storage_id))
    size = len(encoded)
    if current is None and len(stored) >= quota.count:
        raise StorageQuotaExceeded(409, _COUNT_FULL.format(count=f"{quota.count:,}"))
    most = max(current or 0, MAX_ARTIFACT_BYTES)
    if size > most or (most == MAX_ARTIFACT_BYTES and _value_count(encoded) > MAX_ARTIFACT_VALUES):
        raise StorageQuotaExceeded(
            413, _ARTIFACT_TOO_LARGE.format(size=describe_size(MAX_ARTIFACT_BYTES), values=f"{MAX_ARTIFACT_VALUES:,}")
        )
    if size > (current or 0) and sum(stored.values()) - (current or 0) + size > quota.total_bytes:
        raise StorageQuotaExceeded(413, _BYTES_PAST.format(size=describe_size(quota.total_bytes)))


def _remove_locked(path: str) -> None:
    """Remove a local record under the lock its writers hold; no lock file for no record."""

    if not os.path.exists(path):
        raise FileNotFoundError(path)
    with file_lock(path):
        os.remove(path)


def load_credential_artifact(
    storage_id: Any,
    *,
    session_id: str | None = None,
) -> dict[str, Any] | None:
    """Return the stored artifact payload for ``storage_id`` if available."""

    normalised = _normalise_storage_id(storage_id)
    if not normalised:
        return None

    resolved_session = _resolve_session_id(session_id)

    with _lock_for(normalised, resolved_session):
        stored = _read_record(normalised, resolved_session)

    return _payload_of(stored)


def _payload_of(record: dict[str, Any] | None) -> dict[str, Any] | None:
    payload = record.get("payload") if record else None
    return payload if isinstance(payload, dict) else None


def load_credential_artifacts(storage_ids: Iterable[str], *, session_id: str) -> dict[str, dict[str, Any]]:
    """The stored payloads of ``storage_ids``, by storage id: at most ``BULK_MAX_ARTIFACTS`` of them,
    ``BULK_MAX_BYTES`` stored bytes and ``BULK_MAX_VALUES`` values together, taken in the order asked.

    Chosen from one listing: an id nothing is stored under is not read, and an artifact that does
    not fit is passed over for a later one that does. Its values are known only once it is read,
    so the first one to pass them ends the answer.
    """

    stored = usage(session_id)
    room, values = BULK_MAX_BYTES, BULK_MAX_VALUES
    payloads: dict[str, dict[str, Any]] = {}
    for storage_id in storage_ids:
        size = stored.get(_artifact_filename(storage_id))
        if size is None or size > room or len(payloads) == BULK_MAX_ARTIFACTS:
            continue
        with _lock_for(storage_id, session_id):
            content, source = _read_stored(storage_id, session_id)
        if len(content or b"") > room:
            # Merged into since the listing.
            continue
        room -= len(content or b"")
        values -= _value_count(content or b"")
        if values < 0:
            break
        payload = _payload_of(_decode_or_skip(content, source))
        if payload is not None:
            payloads[storage_id] = payload
    return payloads


def _merge_payload(base: dict[str, Any], update: dict[str, Any]) -> dict[str, Any]:
    for key, value in update.items():
        if (
            isinstance(value, dict)
            and isinstance(base.get(key), dict)
        ):
            base[key] = _merge_payload(dict(base[key]), value)
        else:
            base[key] = value
    return base


def store_credential_artifact(
    storage_id: Any,
    payload: dict[str, Any],
    *,
    merge: bool = False,
    session_id: str | None = None,
    quota: Quota | None = None,
) -> bool:
    """Persist ``payload`` for ``storage_id``.

    When ``merge`` is true, existing payload keys are shallowly merged with the
    provided payload. Returns ``True`` when the artifact was stored. With a
    ``quota``, a write past it raises ``StorageQuotaExceeded`` and writes nothing.
    """

    normalised = _normalise_storage_id(storage_id)
    if not normalised or not isinstance(payload, dict):
        return False

    timestamp = time.time()

    resolved_session = _resolve_session_id(session_id)

    with _lock_for(normalised, resolved_session):
        if common.using_gcs() and merge:
            return _merge_on_gcs(normalised, resolved_session, payload, timestamp, quota)
        with contextlib.ExitStack() as held:
            if not common.using_gcs():
                try:
                    _ensure_directory(resolved_session)
                    held.enter_context(file_lock(_artifact_path(normalised, resolved_session)))
                except OSError:
                    return False
            existing = _record_to_merge_into(normalised, resolved_session) if merge else None
            record = _updated_record(normalised, existing, payload, merge=merge, timestamp=timestamp)
            encoded = _encode_record(record)
            _check_quota(quota, resolved_session, normalised, encoded)
            try:
                _write_record(normalised, resolved_session, encoded)
            except Exception:
                return False

    return True


def _updated_record(
    storage_id: str, existing: Any, payload: dict[str, Any], *, merge: bool, timestamp: float
) -> dict[str, Any]:
    base_payload: dict[str, Any]
    if merge and existing and isinstance(existing, dict):
        current_payload = existing.get("payload")
        if isinstance(current_payload, dict):
            base_payload = _merge_payload(dict(current_payload), payload)
        else:
            base_payload = dict(payload)
        created_at = existing.get("createdAt")
    else:
        base_payload = dict(payload)
        created_at = None

    return {
        "storageId": storage_id,
        "createdAt": created_at or timestamp,
        "updatedAt": timestamp,
        "payload": base_payload,
    }


def _merge_on_gcs(
    storage_id: str, session_id: str, payload: dict[str, Any], timestamp: float, quota: Quota | None
) -> bool:
    """Read-merge-write conditional on the generation read; a lost race merges again."""

    blob_name = _artifact_blob(storage_id, session_id)
    for _attempt in range(_MERGE_ATTEMPTS):
        try:
            stored, generation = download_bytes_with_generation(blob_name)
        except Exception as exc:
            # Merging into a record that could not be read would overwrite it.
            raise StorageReadError(f"Could not read {blob_name}") from exc
        try:
            existing = _decode_stored(stored, blob_name)
        except ArtifactUndecodable as exc:
            raise StorageReadError(str(exc)) from exc
        record = _updated_record(storage_id, existing, payload, merge=True, timestamp=timestamp)
        encoded = _encode_record(record)
        _check_quota(quota, session_id, storage_id, encoded)
        try:
            if upload_bytes_if_generation(blob_name, encoded, generation=generation, content_type="application/json"):
                return True
        except Exception:
            # The write may have landed with only its reply lost: what is stored now says.
            return _merge_is_stored(blob_name, payload)
    return False


def _merge_is_stored(blob_name: str, update: dict[str, Any]) -> bool:
    """Whether the stored record holds every value ``update`` merges in; ``False`` if it cannot be read."""

    try:
        stored, _generation = download_bytes_with_generation(blob_name)
    except Exception:
        return False
    try:
        record = _decode_stored(stored, blob_name)
    except ArtifactUndecodable:
        return False
    return isinstance(record, dict) and _holds(record.get("payload"), update)


def _holds(payload: Any, update: dict[str, Any]) -> bool:
    if not isinstance(payload, dict):
        return False
    for key, value in update.items():
        if isinstance(value, dict) and isinstance(payload.get(key), dict):
            if not _holds(payload[key], value):
                return False
        elif key not in payload or payload[key] != value:
            return False
    return True


def delete_credential_artifact_with_status(
    storage_id: Any,
    *,
    session_id: str | None = None,
) -> str:
    """Delete the stored artifact for ``storage_id`` and return a status string.

    Returns one of:
    - ``"deleted"`` when the artifact existed and was deleted.
    - ``"absent"`` when the artifact was already missing.
    - ``"failed"`` when the deletion could not be confirmed.
    """

    normalised = _normalise_storage_id(storage_id)
    if not normalised:
        return "failed"

    resolved_session = _resolve_session_id(session_id)

    with _lock_for(normalised, resolved_session):
        if common.using_gcs():
            blob_name = _artifact_blob(normalised, resolved_session)
            try:
                existed = blob_exists(blob_name)
            except Exception:
                return "failed"

            try:
                delete_blob(blob_name, missing_ok=True)
            except Exception:
                return "failed"

            return "deleted" if existed else "absent"

        try:
            _remove_locked(_artifact_path(normalised, resolved_session))
        except FileNotFoundError:
            return "absent"
        except OSError:
            return "failed"

    return "deleted"
