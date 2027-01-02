"""Shared storage/session helper utilities for backend storage modules."""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import os
from collections import deque
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor, wait
from typing import Any, NamedTuple

from werkzeug.security import safe_join

from . import cloud
from .cloud import build_blob_name, normalise_blob_prefix

__all__ = [
    "USER_FOLDER_PREFIX",
    "InvalidStorageIdentifier",
    "Quota",
    "StorageQuotaExceeded",
    "StorageReadError",
    "assert_contained_blob_name",
    "calls_in_order",
    "describe_size",
    "file_digest",
    "file_lock",
    "normalise_session_id",
    "normalize_nonempty_str",
    "resolve_contained_path",
    "replace_file",
    "resolve_session_id",
    "session_prefix",
    "session_root_prefix",
    "using_gcs",
    "validate_storage_component",
]

# Segments that must never appear in a path or object key built from caller
# supplied data. ``.`` and ``..`` traverse, the empty string collapses a key.
_RESERVED_SEGMENTS = frozenset({"", ".", ".."})
_PATH_SEPARATORS = ("/", "\\")


# How many of ``calls_in_order``'s calls run at a time, over all requests: Cloud Storage's client keeps
# 10 connections. They are for waiting on the store: work that takes the processor long would keep
# every other request's waiting.
CALLS_AT_A_TIME = 8
_CALLS = ThreadPoolExecutor(CALLS_AT_A_TIME, thread_name_prefix="store-calls")
# How many the requests have handed over at once, shared between them, two each at least: another's call
# waits behind no more than these, whether one upload of many entries goes on or six.
_CALLS_HANDED_OVER = 2 * CALLS_AT_A_TIME
_ASKING: set[int] = set()  # the id of each request's ``under_way``


class InvalidStorageIdentifier(ValueError):
    """A caller-supplied name or session id the store refuses to build a path from.

    Raised before anything is touched. A route that hands storage such a name
    has a bad request, not a server fault: the app answers 400 for it.
    """


class StorageReadError(OSError):
    """The store could not be read: an I/O or Cloud Storage error, raised from it.

    Not "nothing is stored" -- a copy that is not there is not an error -- and
    not content that cannot be decoded, which is skipped with a warning. A
    caller must not answer as if there were fewer records, or none: the app
    answers 503.
    """


class StorageQuotaExceeded(Exception):
    """A write that would take a visitor's namespace past one of its quotas.

    Raised before anything is written. ``status`` is 409 for a count, 413 for
    bytes; ``sentence`` says which, and what to do. ``routes/errors.py`` answers
    it with both.
    """

    def __init__(self, status: int, sentence: str) -> None:
        super().__init__(sentence)
        self.status = status
        self.sentence = sentence


class Quota(NamedTuple):
    """How much one store keeps in a namespace: so many objects, so many bytes of them."""

    count: int
    total_bytes: int


def describe_size(size: int) -> str:
    """``size`` bytes as a sentence says it: in MiB when it is a whole number of them."""

    mebibyte = 1024 * 1024
    if size >= mebibyte and size % mebibyte == 0:
        return f"{size // mebibyte:,} MiB"
    return f"{size:,} bytes"


def using_gcs() -> bool:
    """Whether the stores are on Cloud Storage: it is enabled and a bucket is named.

    One switch for every store, as the environment has one.
    """

    return bool(cloud.gcs_enabled()) and bool(os.environ.get("FIDO_SERVER_GCS_BUCKET"))


def normalize_nonempty_str(value: Any, *, type_error: str, empty_error: str) -> str:
    """Validate ``value`` is a non-empty string and return its stripped form."""

    if not isinstance(value, str):
        raise ValueError(type_error)
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(empty_error)
    return cleaned


def resolve_session_id(session_id: str | None, fallback: Callable[[], str]) -> str:
    """Resolve an explicit session id or fall back to ``fallback`` when absent."""

    if isinstance(session_id, str):
        trimmed = session_id.strip()
        if trimmed:
            return trimmed
    return fallback()


def normalise_session_id(value: Any) -> str | None:
    """``value`` as a session id: a trimmed string that names no path (no separator,
    no leading dot); None otherwise."""

    if not isinstance(value, str):
        return None

    trimmed = value.strip()
    if not trimmed or trimmed.startswith("."):
        return None

    for separator in (os.sep, os.altsep):
        if separator and separator in trimmed:
            return None

    return trimmed


# On Cloud Storage every store keeps a visitor's objects under user-data/<session>/<store>/.
USER_FOLDER_PREFIX = "user-data"


def session_root_prefix(session_id: Any) -> str:
    """``user-data/<session>``: the root of a visitor's objects on Cloud Storage."""

    cleaned = normalize_nonempty_str(
        session_id,
        type_error="Session identifier must be a string",
        empty_error="Session identifier is empty",
    )
    return build_blob_name(cleaned, prefix=USER_FOLDER_PREFIX)


def session_prefix(session_id: Any, subdir: str) -> str:
    """``user-data/<session>/<subdir>``: where one store keeps a visitor's objects."""

    return build_blob_name(subdir, prefix=session_root_prefix(session_id))


def validate_storage_component(
    value: Any,
    *,
    type_error: str = "Storage identifier must be a string",
    empty_error: str = "Storage identifier is empty",
) -> str:
    """Return ``value`` stripped, after rejecting anything that can traverse.

    A credential name or session id is attacker supplied (it arrives as
    ``?email=`` or a cookie), and it is interpolated straight into a filesystem
    path and a GCS object key. Anything that could make the result denote a
    different directory -- a path separator (``/`` and ``\\`` on every platform,
    so no absolute path either), a ``..`` segment, a leading dot, a NUL or other
    control byte -- is rejected outright rather than sanitised, so a rejected
    request fails loudly instead of silently writing somewhere unexpected.
    """

    try:
        cleaned = normalize_nonempty_str(value, type_error=type_error, empty_error=empty_error)
    except ValueError as exc:
        raise InvalidStorageIdentifier(str(exc)) from None

    if "\x00" in cleaned:
        raise InvalidStorageIdentifier("Storage identifier contains a null byte")

    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in cleaned):
        raise InvalidStorageIdentifier("Storage identifier contains control characters")

    for separator in _PATH_SEPARATORS:
        if separator in cleaned:
            raise InvalidStorageIdentifier("Storage identifier contains a path separator")

    if cleaned.startswith("."):
        raise InvalidStorageIdentifier("Storage identifier starts with a dot")

    if ".." in cleaned:
        raise InvalidStorageIdentifier("Storage identifier contains a parent directory reference")

    return cleaned


def resolve_contained_path(
    root: str,
    *components: str,
    error: str = "Resolved path escapes the storage root",
) -> str:
    """Join ``components`` onto ``root`` and prove the result stays inside it.

    ``werkzeug.security.safe_join`` does the joining (the same helper the
    static asset route uses) and a ``realpath`` comparison is the second,
    independent check: it also catches a symlink planted inside the root that
    points outside it.
    """

    joined = safe_join(root, *components)
    if joined is None:
        raise InvalidStorageIdentifier(error)

    root_real = os.path.realpath(root)
    target_real = os.path.realpath(joined)
    if target_real != root_real and not target_real.startswith(root_real + os.sep):
        raise InvalidStorageIdentifier(error)

    return joined


def assert_contained_blob_name(
    blob_name: str,
    *,
    prefix: str | None = None,
    error: str = "Resolved object key escapes the storage prefix",
) -> str:
    """Return ``blob_name`` after proving it stays under ``prefix``.

    GCS keys are opaque strings, so the bucket will happily store
    ``user-data/../elsewhere``; anything that later mirrors the bucket onto a
    filesystem (gcsfuse, ``gsutil rsync``, a local cache) resolves it and the
    traversal becomes real. Treat a key the same way as a path.
    """

    if not isinstance(blob_name, str) or not blob_name:
        raise InvalidStorageIdentifier(error)

    if "\x00" in blob_name or "\\" in blob_name:
        raise InvalidStorageIdentifier(error)

    if any(segment in _RESERVED_SEGMENTS for segment in blob_name.split("/")):
        raise InvalidStorageIdentifier(error)

    normalised_prefix = normalise_blob_prefix(prefix)
    if normalised_prefix and not blob_name.startswith(normalised_prefix):
        raise InvalidStorageIdentifier(error)

    return blob_name


@contextlib.contextmanager
def file_lock(path: str) -> Iterator[None]:
    """Hold an exclusive ``flock`` on ``path``'s ``.lock`` file.

    One writer at a time for that file, across threads and across the server's
    worker processes on this host. The lock file is never removed: unlinking a
    lock another process is waiting on would split the queue in two.
    """

    with open(f"{path}.lock", "a") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock.fileno(), fcntl.LOCK_UN)


def replace_file(path: str, payload: bytes) -> None:
    # Write-then-rename so concurrent readers never see a truncated file.
    tmp_path = f"{path}.tmp.{os.urandom(6).hex()}"
    try:
        with open(tmp_path, "wb") as f:
            f.write(payload)
        os.replace(tmp_path, path)
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)


@contextlib.contextmanager
def calls_in_order(call: Callable[[Any], Any], items: Iterable[Any]) -> Iterator[Iterator[Any]]:
    """``call(item)`` for each of ``items``, several at a time: the results in the items' order, and the
    first failure in that order raised. ``call`` runs in threads that have no request, and never
    asks for calls of its own: those would wait for it. Once the ``with`` ends, however it does, no
    call is under way and none begins."""

    under_way: deque[Future[Any]] = deque()

    def _results() -> Iterator[Any]:
        for item in items:
            under_way.append(_CALLS.submit(call, item))
            while len(under_way) >= max(2, _CALLS_HANDED_OVER // len(_ASKING)):
                yield under_way.popleft().result()
        while under_way:
            yield under_way.popleft().result()

    results = _results()
    _ASKING.add(id(under_way))
    try:
        yield results
    finally:
        results.close()
        _ASKING.discard(id(under_way))
        # What has not begun is given up, and the rest waited for.
        wait([future for future in under_way if not future.cancel()])


def make_store_directory(root: str, directory: str) -> None:
    """Create a local store's ``directory``, and give the store's ``root`` a
    ``.gitignore`` that ignores everything in it (``*``) when it has none.

    A store's setting may name a folder inside a checkout, where the repository's
    own .gitignore (which covers ``instance/``) does not reach and nothing else
    keeps git from offering a visitor's data for a commit."""

    os.makedirs(directory, exist_ok=True)
    ignore = os.path.join(root, ".gitignore")
    if not os.path.exists(ignore):
        replace_file(ignore, b"# Written by the store: nothing here belongs in git.\n*\n")


def file_digest(path: str) -> str | None:
    try:
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except FileNotFoundError:
        return None
