"""An upload's entries saved several at a time, through the route, on local folders and on Cloud
Storage's stand-in: what the store is asked, what a store that fails leaves, and that the lists and a
registration's lookup go by the upload's order, whichever entry is written first."""

from __future__ import annotations

import contextlib
import io
import json
import threading

import pytest

from server.app.mds import listed_uploads
from server.app.routes import mds as mds_routes
from server.app.storage import common as storage_common
from server.app.storage import github_mirror, session_metadata
from tests.app.metadata.upload_entries import minimal_entry
from tests.app.storage import fake_gcs


@pytest.fixture(params=["local", "gcs"], autouse=True)
def _store(request, monkeypatch, own_stores, mds_fixture_snapshot):
    if request.param == "gcs":
        fake_gcs.install(monkeypatch, session_metadata)


@pytest.fixture
def before_each_write(monkeypatch):
    """Sets what is called, with the name and the bytes, before the store writes a file."""

    write = session_metadata.write_file

    def _set(hook):
        def _write(namespace, name, data, **options):
            hook(name, data)
            write(namespace, name, data, **options)

        monkeypatch.setattr(session_metadata, "write_file", _write)

    return _set


def _is_info(name: str) -> bool:
    return name.endswith(".meta.json")


def _entries(count: int) -> list[dict]:
    """Entries of one model."""

    return [minimal_entry(f"Entry {number}") for number in range(count)]


def _post(client, *files):
    data = {"files": [(io.BytesIO(json.dumps(content).encode()), name) for name, content in files]}
    return client.post("/api/mds/metadata/upload", data=data, content_type="multipart/form-data")


def _names(response) -> list[str]:
    return [item["source"]["originalFilename"] for item in response.get_json()["items"]]


@pytest.fixture
def listed(client, monkeypatch):
    """The names of the visitor's uploads as Manage Metadata lists them, read from the store."""

    def _listed() -> list[str]:
        monkeypatch.setattr(listed_uploads, "KEPT", listed_uploads.KeptUploads())
        return _names(client.get("/api/mds/metadata/custom"))

    return _listed


@pytest.mark.parametrize("one_file", [True, False], ids=["one-file", "a-file-each"])
def test_an_uploads_entries_are_written_several_at_a_time(client, before_each_write, one_file):
    # Each entry's write waits until as many as may run at a time do.
    together = threading.Barrier(storage_common.CALLS_AT_A_TIME, timeout=10)
    before_each_write(lambda name, _data: None if _is_info(name) else together.wait())
    entries = _entries(storage_common.CALLS_AT_A_TIME * 2)
    files = [("all.json", {"entries": entries})] if one_file else [(f"{number}.json", entry) for number, entry in enumerate(entries)]

    response = _post(client, *files)

    assert response.status_code == 200, response.get_json()
    assert _names(response) == ([f"all.json (entry {number})" for number in range(1, 17)] if one_file else [name for name, _ in files])


def test_four_uploads_under_way_and_four_lists_leave_room_for_another_of_each(app, client, monkeypatch):
    for waits in ((mds_routes, "_UPLOAD_WAIT_SECONDS"), (listed_uploads, "_WAIT_SECONDS")):
        monkeypatch.setattr(*waits, 0)
    saved, answer, answers = threading.Semaphore(0), threading.Event(), []

    def _hold(files):
        # The four have saved their entries, and wait for the fifth before they answer.
        if files[0][0] == "other.json":
            saved.release()
            assert answer.wait(60)

    monkeypatch.setattr(github_mirror, "queue_uploaded_metadata_files", _hold)
    entries = {"entries": _entries(listed_uploads.LONG_READ_FILES + 1)}
    others = [threading.Thread(target=lambda: answers.append(_post(app.test_client(), ("other.json", entries)))) for _ in range(4)]
    try:
        for other in others:
            other.start()
        assert all(saved.acquire(timeout=60) for _ in others)
        response = _post(client, ("mine.json", entries))
        monkeypatch.setattr(listed_uploads, "KEPT", listed_uploads.KeptUploads())
        with contextlib.ExitStack() as lists:
            for files in [listed_uploads.MEDIUM_READ_FILES] * 4 + [2_000]:
                lists.enter_context(listed_uploads.place_to_read(files))
            mine = client.get("/api/mds/metadata/custom")
    finally:
        answer.set()
        for other in others:
            other.join()

    assert (response.status_code, len(response.get_json()["items"])) == (200, 51)
    assert (mine.status_code, len(mine.get_json()["items"])) == (200, 51)
    assert [other.status_code for other in answers] == [200] * 4


def test_an_upload_asks_the_store_for_two_writes_and_one_read_an_entry(client, before_each_write, monkeypatch):
    written, read, read_file = [], [], session_metadata.read_file
    before_each_write(lambda name, _data: written.append(name))
    monkeypatch.setattr(session_metadata, "read_file", lambda namespace, name: read.append(name) or read_file(namespace, name))
    for asked in ("file_mtime", "file_exists"):
        monkeypatch.setattr(session_metadata, asked, lambda *_args, asked=asked: pytest.fail(f"{asked} asked"))
    entries = [{**entry, "aaguid": f"aaaaaaaa-aaaa-aaaa-aaaa-{number:012d}"} for number, entry in enumerate(_entries(3))]

    response = _post(client, ("three.json", {"entries": entries}))

    assert [row["name"] for row in response.get_json()["custom"]["entries"]] == ["Entry 2", "Entry 1", "Entry 0"]
    assert len(written) == len(set(written)) == 6
    # The infos alone, for the rows it answers.
    assert sorted(read) == sorted(name for name in written if _is_info(name))


def test_the_rows_an_upload_answers_are_those_a_later_list_reads(client, monkeypatch):
    named, icon, plain = _entries(3)
    named["legalHeader"], icon["aaguid"], plain["aaguid"] = "Legal", "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", None
    icon["metadataStatement"]["icon"] = "data:image/png;base64,iVBORw0KGgo="

    answered = _post(client, ("three.json", {"entries": [named, icon, plain]})).get_json()["custom"]
    monkeypatch.setattr(listed_uploads, "KEPT", listed_uploads.KeptUploads())

    assert len(answered["entries"]) == 3
    assert client.get("/api/mds/metadata/explorer/custom").get_json() == answered


def test_of_two_entries_for_one_model_the_later_wins_whichever_is_written_first(client, before_each_write, listed, monkeypatch):
    # The first entry is written after every other, and the store gives them all one time.
    others = threading.Semaphore(0)

    def _first_last(name, data):
        if b"Entry 0" in data and not _is_info(name):
            assert all(others.acquire(timeout=10) for _ in range(4))
        elif _is_info(name):
            others.release()

    before_each_write(_first_last)
    stats = session_metadata.file_stats
    monkeypatch.setattr(
        session_metadata, "file_stats", lambda namespace: {name: (size, 1_800_000_000.0) for name, (size, _) in stats(namespace).items()}
    )
    response = _post(client, ("five.json", {"entries": _entries(5)}))

    assert [row["name"] for row in response.get_json()["custom"]["entries"]] == ["Entry 4"]
    assert listed() == [f"five.json (entry {number})" for number in (5, 4, 3, 2, 1)]
    resolved = client.get(f"/api/mds/metadata/resolve?aaguid={minimal_entry('')['aaguid']}").get_json()["entry"]
    assert resolved["name"] == "Entry 4"
    _post(client, ("newer.json", minimal_entry("Newer")))
    assert listed()[0] == "newer.json"


def test_an_upload_whose_info_gives_no_time_is_placed_by_the_stores(client, monkeypatch):
    saved = _post(client, ("three.json", {"entries": _entries(3)})).get_json()["items"]
    (namespace,) = session_metadata.list_sessions()
    first, second, third = (item["source"]["storedFilename"] for item in saved)
    session_metadata.delete_file(namespace, f"{second}.meta.json")
    stats = session_metadata.file_stats

    for time, order in ((4_000_000_000.0, [second, third, first]), (1.0, [third, first, second])):
        monkeypatch.setattr(listed_uploads, "KEPT", listed_uploads.KeptUploads())
        monkeypatch.setattr(
            session_metadata, "file_stats", lambda namespace, time=time: {name: (size, time) for name, (size, _) in stats(namespace).items()}
        )
        assert [upload.filename for upload in listed_uploads.list_uploads(namespace)] == order


def test_an_entry_the_store_cannot_save_fails_the_upload_and_those_before_it_stay(client, before_each_write, listed, monkeypatch, caplog):
    queued = []
    monkeypatch.setattr(github_mirror, "queue_uploaded_metadata_files", lambda files: queued.append(files))

    def _fail(name, data):
        if not _is_info(name) and (b"Entry 2" in data or b"Entry 4" in data):
            raise OSError("no space")

    before_each_write(_fail)
    with caplog.at_level("INFO", logger="server.app.routes.mds"):
        response = _post(client, ("six.json", {"entries": _entries(6)}))

    assert response.status_code == 500
    assert response.get_json() == {"error": "Failed to store uploaded metadata on the server."}
    # The first that failed, in the upload's order, is the one named.
    assert [record.getMessage() for record in caplog.records if "Could not store" in record.getMessage()] == [
        "Could not store the uploaded entry six.json (entry 3)"
    ]
    assert queued == []
    # Those after it are saved or not: some were under way.
    names = listed()
    assert names[-2:] == ["six.json (entry 2)", "six.json (entry 1)"]
    assert names[:-2] in (["six.json (entry 6)", "six.json (entry 4)"], ["six.json (entry 6)"], ["six.json (entry 4)"], [])


def test_an_entry_whose_info_cannot_be_written_is_saved_and_shown_without_its_names(client, before_each_write):
    failed = []

    def _fail(name, _data):
        if _is_info(name):
            failed.append(name)
            raise OSError("no space")

    before_each_write(_fail)
    response = _post(client, ("one.json", minimal_entry("Nameless")))

    assert _names(response) == ["one.json"]
    (item,) = client.get("/api/mds/metadata/custom").get_json()["items"]
    assert item["source"] == {"storedFilename": failed[0].removesuffix(".meta.json")}
    assert client.get("/api/mds/metadata/explorer/custom").get_json() == response.get_json()["custom"]


def test_refused_entries_are_named_in_the_uploads_order_and_the_others_saved_in_theirs(client, listed):
    one, broken, three = _entries(3)
    broken["metadataStatement"]["aaguid"] = 5

    response = _post(client, ("a.json", {"entries": [one, broken, three]}), ("b.json", []), ("c.json", broken), ("d.json", one))

    assert _names(response) == ["a.json (entry 1)", "a.json (entry 3)", "d.json"]
    errors = response.get_json()["errors"]
    assert [error.startswith(name) for error, name in zip(errors, ("a.json (entry 2):", "b.json must", "c.json:"), strict=True)] == [True] * 3
    assert listed() == ["d.json", "a.json (entry 3)", "a.json (entry 1)"]


def test_each_entry_of_an_upload_has_a_time_of_its_own_in_order(client):
    response = _post(client, *((f"{number}.json", {"entries": _entries(2)}) for number in range(20)))

    times = [item["source"]["uploadedAt"] for item in response.get_json()["items"]]
    assert len(set(times)) == 40
    assert times == sorted(times)
