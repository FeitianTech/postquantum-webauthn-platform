"""``mds.uploads``: a visitor's uploaded metadata statements, saved, listed, deleted and shown.

Each test stores in a session metadata directory of its own. A storage call that
fails is stood in for by a raising one: what a full disk or a lost bucket does.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone

import pytest

from server.app import visitor_session
from server.app.mds import entries as mds_entries
from server.app.mds import uploads as mds_uploads
from server.app.storage import common as storage_common
from server.app.storage import session_metadata
from tests.app.metadata.upload_entries import save_upload, saved_uploads

SESSION = "session-a"
STATEMENT = {"aaguid": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", "metadataStatement": {"description": "Uploaded"}}


def _fail(*_args, **_kwargs):
    raise OSError("storage unavailable")


@pytest.fixture
def storage(monkeypatch, tmp_path, metadata_state):
    root = tmp_path / "session-metadata"
    monkeypatch.setenv("FIDO_SERVER_SESSION_METADATA_DIR", str(root))
    # Saving schedules the idle-namespace sweep; none runs in a test.
    monkeypatch.setattr(visitor_session, "schedule_cleanup", lambda: None)
    return root


@pytest.fixture
def in_request(make_app):
    with make_app().test_request_context("/"):
        yield


def _stored(storage, payload=STATEMENT, info=None) -> str:
    directory = storage / SESSION
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "stored.json").write_text(json.dumps(payload))
    if info is not None:
        (directory / "stored.json.meta.json").write_text(info)
    return "stored.json"


def test_an_upload_whose_storage_cannot_be_prepared_fails(storage, in_request, monkeypatch, tmp_path):
    (tmp_path / "a-file").write_text("")
    monkeypatch.setenv("FIDO_SERVER_SESSION_METADATA_DIR", str(tmp_path / "a-file"))

    with pytest.raises(RuntimeError, match="Failed to store uploaded metadata"):
        save_upload(STATEMENT)


def test_a_statement_json_cannot_hold_is_refused(storage, in_request):
    with pytest.raises(ValueError, match="Metadata JSON contains unsupported types"):
        save_upload({**STATEMENT, "extra": object()})


def test_an_upload_whose_info_cannot_be_written_is_still_saved(storage, in_request, monkeypatch):
    write_file = session_metadata.write_file

    def _payload_only(directory, filename, *args, **kwargs):
        if filename.endswith(".meta.json"):
            raise OSError("info not written")
        return write_file(directory, filename, *args, **kwargs)

    monkeypatch.setattr(session_metadata, "write_file", _payload_only)

    upload = mds_uploads.prepare_upload(STATEMENT, uploaded_at=datetime.now(timezone.utc), original_filename="demo.json")
    mds_uploads.store_upload(SESSION, upload)

    assert upload.item["source"]["originalFilename"] == "demo.json"
    assert [item.filename for item in saved_uploads(SESSION)] == [upload.filename]


@pytest.mark.parametrize("info", [None, "[]", "{not json"])
def test_an_upload_without_a_readable_info_file_is_listed_without_its_names(storage, info):
    _stored(storage, info=info)

    (item,) = saved_uploads(SESSION)

    assert (item.uploaded_at, item.original_filename) == (None, None)


def test_an_info_file_that_cannot_be_read_is_none(storage, monkeypatch):
    _stored(storage, info=json.dumps({"original_filename": "demo.json"}))
    read_file = session_metadata.read_file
    monkeypatch.setattr(
        session_metadata, "read_file", lambda directory, name: _fail() if name.endswith(".meta.json") else read_file(directory, name)
    )

    (item,) = saved_uploads(SESSION)

    assert item.original_filename is None


def test_uploads_listed_have_the_times_their_listing_gives_and_one_read_by_name_asks(storage, monkeypatch):
    stored = _stored(storage)
    monkeypatch.setattr(session_metadata, "file_mtime", _fail)

    (item,) = saved_uploads(SESSION)

    assert item.mtime == os.path.getmtime(storage / SESSION / stored)
    # One upload read by its name asks the store for its time, and goes without one it cannot have.
    assert mds_uploads.load_session_metadata_item(stored, session_id=SESSION).mtime is None


def test_a_listing_names_each_upload_with_its_version_and_reads_none(storage, monkeypatch):
    stored = _stored(storage, info="{}")
    monkeypatch.setattr(session_metadata, "read_file", _fail)

    namespace, (upload,) = mds_uploads.list_stored_uploads(SESSION)

    path = storage / SESSION / stored
    info = storage / SESSION / f"{stored}.meta.json"
    assert (namespace, upload.filename, upload.mtime) == (SESSION, stored, os.path.getmtime(path))
    assert upload.version == ((path.stat().st_size, path.stat().st_mtime), (info.stat().st_size, info.stat().st_mtime))
    assert mds_uploads.list_stored_uploads("../escape") == ("", [])


def test_one_upload_is_read_by_the_name_it_is_stored_under(storage):
    stored = _stored(storage, info=json.dumps({"original_filename": "demo.json"}))

    item = mds_uploads.load_session_metadata_item(stored, session_id=SESSION)

    assert (item.filename, item.original_filename) == (stored, "demo.json")
    assert item.payload["metadataStatement"]["description"] == "Uploaded"


@pytest.mark.parametrize("name", ["stored.json.meta.json", "missing.json", "../stored.json", "stored.txt"])
def test_a_name_that_is_no_uploads_reads_as_none(storage, name):
    _stored(storage, info="{}")

    assert mds_uploads.load_session_metadata_item(name, session_id=SESSION) is None


def test_an_upload_reads_as_none_without_a_namespace_or_when_it_is_no_entry(storage):
    stored = _stored(storage, payload=[])

    # Outside a request no visitor names a namespace.
    assert mds_uploads.load_session_metadata_item(stored) is None
    assert mds_uploads.load_session_metadata_item(stored, session_id="../escape") is None
    assert mds_uploads.load_session_metadata_item(stored, session_id=SESSION) is None


def test_a_namespace_that_is_not_one_lists_nothing(storage):
    _stored(storage)

    assert saved_uploads("../escape") == []


def test_a_namespace_whose_uploads_cannot_be_listed_raises_rather_than_listing_none(storage, monkeypatch):
    _stored(storage)
    (storage / SESSION / "stored.json").unlink()
    (storage / SESSION).rmdir()
    # A file where the namespace's folder should be: the store cannot be read.
    (storage / SESSION).write_text("")

    with pytest.raises(storage_common.StorageReadError):
        saved_uploads(SESSION)


def test_deleting_from_a_namespace_that_is_not_one_or_cannot_be_read_deletes_nothing(storage, monkeypatch):
    stored = _stored(storage)

    assert mds_uploads.delete_session_metadata_item(stored, session_id="../escape") is False
    monkeypatch.setattr(session_metadata, "file_exists", _fail)
    assert mds_uploads.delete_session_metadata_item(stored, session_id=SESSION) is False
    assert (storage / SESSION / stored).exists()


def test_an_info_file_that_cannot_be_deleted_does_not_keep_the_upload(storage, monkeypatch):
    stored = _stored(storage, info="{}")
    delete_file = session_metadata.delete_file

    def _payload_only(directory, name, *, missing_ok=True):
        if name.endswith(".meta.json"):
            raise OSError("info not deleted")
        return delete_file(directory, name, missing_ok=missing_ok)

    monkeypatch.setattr(session_metadata, "delete_file", _payload_only)

    assert mds_uploads.delete_session_metadata_item(stored, session_id=SESSION) is True
    assert not (storage / SESSION / stored).exists()


def test_an_uploads_info_file_is_no_upload_to_delete(storage):
    stored = _stored(storage, info="{}")

    assert mds_uploads.delete_session_metadata_item(f"{stored}.meta.json", session_id=SESSION) is False

    assert (storage / SESSION / f"{stored}.meta.json").exists()


@pytest.mark.parametrize("filename", [123, "   ", ".hidden.json", "nested/entry.json", "entry.txt"])
def test_a_name_that_is_no_upload_is_refused(storage, filename):
    with pytest.raises(ValueError, match="Invalid metadata filename"):
        mds_uploads.delete_session_metadata_item(filename, session_id=SESSION)


def test_an_upload_without_its_times_is_shown_with_its_name_only():
    item = mds_uploads.SessionMetadataItem(
        filename="stored.json", payload={"metadataStatement": {}}, legal_header="Legal", entry=None,
        uploaded_at=None, original_filename=None, mtime=None,
    )

    assert mds_uploads.serialize_session_metadata_item(item) == {
        "source": {"storedFilename": "stored.json"},
        "hasLegalHeader": True,
    }


def test_an_upload_is_listed_by_its_names_and_time_alone_never_with_its_statement():
    item = mds_uploads.SessionMetadataItem(
        filename="stored.json", payload={"metadataStatement": {"description": "x" * 10_000}}, legal_header=None,
        entry=None, uploaded_at="2026-10-25T10:00:00+00:00", original_filename="demo.json", mtime=1.0,
    )

    assert mds_uploads.serialize_session_metadata_item(item) == {
        "source": {"storedFilename": "stored.json", "originalFilename": "demo.json", "uploadedAt": "2026-10-25T10:00:00+00:00"},
        "hasLegalHeader": False,
    }


def test_no_session_names_no_directory():
    # Every caller has a session by then; a direct call gives it none.
    assert mds_uploads._session_metadata_directory("") is None


def test_saved_metadata_info_keeps_json_objects_and_refuses_malformed_json(metadata_state, monkeypatch):
    monkeypatch.setattr(session_metadata, 'read_file', lambda _sid, _name: b'{"uploaded_at":"now"}')
    assert mds_uploads._load_session_metadata_info('session', 'entry.meta.json') == {'uploaded_at': 'now'}
    monkeypatch.setattr(session_metadata, 'read_file', lambda _sid, _name: b'not-json')
    assert mds_uploads._load_session_metadata_info('session', 'entry.meta.json') == {}


def _sample_payload(description: str = "Session entry") -> dict:
    return {
        "aaguid": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        "metadataStatement": {"description": description},
        "statusReports": [{"status": "NOT_FIDO_CERTIFIED"}],
    }


def test_session_metadata_item_lifecycle_save_list_serialize_delete(metadata_local_env):
    app = metadata_local_env

    with app.test_request_context("/"):
        visitor_session.ensure_id()
        saved = save_upload(
            _sample_payload("Lifecycle test"),
            original_filename="custom.json",
        )

        assert saved.filename.endswith(".json")
        assert saved.original_filename == "custom.json"

        listed = saved_uploads()
        assert len(listed) == 1
        assert listed[0].payload["metadataStatement"]["description"] == "Lifecycle test"

        serialized = mds_uploads.serialize_session_metadata_item(listed[0])
        assert serialized["source"]["storedFilename"] == listed[0].filename
        assert serialized["source"]["originalFilename"] == "custom.json"

        assert mds_uploads.delete_session_metadata_item(listed[0].filename) is True
        assert saved_uploads() == []


def test_an_upload_the_store_cannot_write_fails(metadata_local_env, monkeypatch):
    app = metadata_local_env

    calls = []

    def _failing_write(*_args, **_kwargs):
        calls.append("write")
        raise OSError("disk full")

    monkeypatch.setattr(session_metadata, "write_file", _failing_write)

    with app.test_request_context("/"):
        visitor_session.ensure_id()
        with pytest.raises(RuntimeError, match="Failed to store uploaded metadata"):
            save_upload(_sample_payload("broken"))

    assert calls == ["write"]


def test_uploads_that_do_not_read_are_passed_over_and_the_others_read(metadata_local_env):
    app = metadata_local_env

    with app.test_request_context("/"):
        session_id = visitor_session.ensure_id()
        directory = mds_uploads._session_metadata_directory(session_id, create=True)

        session_metadata.write_file(
            directory,
            "valid.json",
            (json.dumps(_sample_payload("valid")) + "\n").encode("utf-8"),
            content_type="application/json",
        )
        session_metadata.write_file(
            directory,
            "invalid.json",
            b"not-json",
            content_type="application/json",
        )
        session_metadata.write_file(
            directory,
            "broken.json",
            b"[]",
            content_type="application/json",
        )

        items = saved_uploads()

    assert len(items) == 1
    assert items[0].payload["metadataStatement"]["description"] == "valid"


def test_delete_session_metadata_item_validates_session_filename_and_storage_errors(metadata_local_env, monkeypatch):
    app = metadata_local_env

    assert mds_uploads.delete_session_metadata_item("entry.json", session_id=None) is False

    with app.test_request_context("/"):
        session_id = visitor_session.ensure_id()

        with pytest.raises(ValueError, match="Invalid metadata filename"):
            mds_uploads.delete_session_metadata_item("../evil.json", session_id=session_id)

        assert mds_uploads.delete_session_metadata_item("missing.json", session_id=session_id) is False

        directory = mds_uploads._session_metadata_directory(session_id, create=True)
        session_metadata.write_file(directory, "present.json", b"{}", content_type="application/json")

        monkeypatch.setattr(
            session_metadata,
            "delete_file",
            lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("cannot delete")),
        )

        with pytest.raises(RuntimeError, match="Failed to delete"):
            mds_uploads.delete_session_metadata_item("present.json", session_id=session_id)


QUOTA = storage_common.Quota(count=2, total_bytes=4096)
ENTRY_LIMIT = 1024 * 1024


def test_entries_past_the_namespaces_count_are_refused_with_a_409(storage):
    _stored(storage, info="{}")

    with pytest.raises(storage_common.StorageQuotaExceeded) as refused:
        mds_uploads.refuse_past_quota(SESSION, [STATEMENT, STATEMENT], QUOTA, ENTRY_LIMIT)

    # The upload's info file beside it is not counted.
    assert refused.value.status == 409
    assert refused.value.sentence == (
        "Nothing was saved: these 2 metadata entries would take this browser's uploads past the 2 metadata "
        "entries this server keeps for one visitor. Delete uploads you no longer use and try again."
    )
    mds_uploads.refuse_past_quota(SESSION, [STATEMENT], QUOTA, ENTRY_LIMIT)


def test_entries_past_the_namespaces_bytes_are_refused_with_a_413(storage):
    large = {**STATEMENT, "legalHeader": "x" * 5000}

    with pytest.raises(storage_common.StorageQuotaExceeded) as refused:
        mds_uploads.refuse_past_quota(SESSION, [large], QUOTA, ENTRY_LIMIT)

    size = len(mds_uploads.stored_json(large))
    assert refused.value.status == 413
    assert refused.value.sentence == (
        f"Nothing was saved: these {size:,} bytes of metadata would take this browser's uploads past the 4,096 bytes "
        "this server keeps for one visitor. Delete uploads you no longer use and try again."
    )


def test_legal_headers_past_the_namespaces_bytes_in_their_entries_are_refused_before_one_is_measured(storage, monkeypatch):
    # As JSON writes them, 602 bytes in each of four entries and 902 in each of two: 4,212, past the
    # 4,096 only together.
    payloads = [
        entry
        for header, count in (("\u540d" * 100, 4), ("\u00e9" * 150, 2))
        for entry in mds_entries.expand_metadata_entry_payloads({"legalHeader": header, "entries": [{}] * count})
    ]
    measured, stored_length = [], mds_uploads._stored_length
    monkeypatch.setattr(mds_uploads, "_stored_length", lambda entry, limit: measured.append(entry) or stored_length(entry, limit))

    with pytest.raises(storage_common.StorageQuotaExceeded) as refused:
        mds_uploads.refuse_past_quota(SESSION, payloads, QUOTA, ENTRY_LIMIT)

    assert (refused.value.status, measured) == (413, [])
    assert refused.value.sentence.startswith("Nothing was saved: these 4,212 bytes of metadata would take")

    # One entry fewer, and the headers fit: the entries are weighed, and are too many.
    with pytest.raises(storage_common.StorageQuotaExceeded) as refused:
        mds_uploads.refuse_past_quota(SESSION, payloads[1:], QUOTA, ENTRY_LIMIT)

    assert (refused.value.status, measured) == (409, payloads[1:])


def test_an_entry_json_cannot_hold_is_not_counted_and_none_is_no_upload(storage):
    unsupported = {"aaguid": object()}

    for payloads in ([unsupported, unsupported, unsupported], []):
        mds_uploads.refuse_past_quota(SESSION, payloads, storage_common.Quota(count=0, total_bytes=0), ENTRY_LIMIT)


def test_an_entry_stored_in_more_than_its_limit_is_refused_and_not_counted(storage):
    stored = mds_uploads.stored_json(STATEMENT)
    sentence = "It is larger, once stored, than the {} this server keeps for one metadata entry."

    assert mds_uploads.stored_json(STATEMENT, len(stored)) == stored
    # Past it once indented, and already past it compact.
    for limit in (len(stored) - 1, 16):
        with pytest.raises(mds_entries.MetadataRefused) as refused:
            mds_uploads.stored_json(STATEMENT, limit)
        assert str(refused.value) == sentence.format(f"{limit:,} bytes")
    mds_uploads.refuse_past_quota(SESSION, [STATEMENT], storage_common.Quota(count=0, total_bytes=0), 16)


def test_an_entry_past_its_limit_once_stored_is_refused_without_being_written_out(monkeypatch):
    nested = [None] * 1_000
    for _ in range(50):
        nested = [nested]
    written, dumps = [], json.dumps
    monkeypatch.setattr(json, "dumps", lambda value, **options: written.append(options.get("indent")) or dumps(value, **options))

    with pytest.raises(mds_entries.MetadataRefused):
        mds_uploads.stored_json({**STATEMENT, "nested": nested}, 100_000)

    assert written and set(written) == {None}


def test_an_entry_past_its_limit_is_refused_before_anything_is_written(storage, in_request):
    with pytest.raises(mds_entries.MetadataRefused):
        save_upload(STATEMENT, max_bytes=16)

    assert list(storage.rglob("*.json")) == []


def _with_objects(count: int) -> dict:
    """``STATEMENT`` as an entry of ``count`` JSON objects: itself, its statement and status reports."""

    return {**STATEMENT, "statusReports": [{"status": "UPDATE_AVAILABLE"}] * (count - 2)}


def test_an_entry_of_more_objects_than_its_limit_is_refused_and_not_counted(storage):
    assert json.loads(mds_uploads.stored_json(_with_objects(500))) == _with_objects(500)
    with pytest.raises(mds_entries.MetadataRefused) as refused:
        mds_uploads.stored_json(_with_objects(501))

    assert str(refused.value) == "It holds 501 JSON objects, more than the 500 this server reads in one metadata entry."
    mds_uploads.refuse_past_quota(SESSION, [_with_objects(501)], storage_common.Quota(count=0, total_bytes=0), ENTRY_LIMIT)


def test_an_entry_stored_with_more_objects_than_an_upload_may_hold_now_still_loads(storage, in_request):
    stored = _stored(storage, _with_objects(600))

    loaded = mds_uploads.load_session_metadata_item(stored, session_id=SESSION)

    assert loaded is not None
    assert len(loaded.entry.status_reports) == 598
    assert [item.filename for item in saved_uploads(SESSION)] == [stored]


def test_deleting_the_last_upload_keeps_the_namespace_for_the_sweep(storage):
    # The marker stays: the idle sweep removes the namespace whole, its other stores' folders too.
    session_metadata.touch_last_access(SESSION)
    stored = _stored(storage)

    assert mds_uploads.delete_session_metadata_item(stored, session_id=SESSION) is True

    assert sorted(path.name for path in (storage / SESSION).iterdir()) == [".last-access"]
    assert SESSION in session_metadata.list_sessions()
