"""The MDS routes that only read give a visitor without a namespace none."""

from __future__ import annotations

import base64
import contextlib
import io
import json
import threading
from types import SimpleNamespace

import pytest

from server.app import visitor_session
from server.app.config import request_limits
from server.app.mds import effective as mds_effective
from server.app.mds import entries as mds_entries
from server.app.mds import listed_uploads
from server.app.mds import uploads as mds_uploads
from server.app.routes import assets
from server.app.routes import mds as mds_routes
from server.app.storage import github_mirror, session_metadata
from server.app.webauthn.attestation import certificates as attestation_certificates
from server.app.webauthn.attestation import constants as attestation_constants
from tests.app.core.codec_examples import PLAIN_TEXT
from tests.app.entry_app import entry_app
from tests.app.metadata import mds_fixture
from tests.app.metadata.upload_entries import minimal_entry
from tests.app.storage import fake_github


@pytest.fixture(autouse=True)
def _own_namespaces(own_stores):
    """This test's own stores, so the namespaces listed are only the ones it made."""


_READS = [
    ("GET", "/api/mds/metadata/info", 200),
    ("GET", "/api/mds/metadata/explorer/full", 410),
    ("GET", "/api/mds/metadata/explorer/custom", 200),
    ("GET", "/api/mds/metadata/resolve?aaguid=f1d0f1d0-0000-4000-8000-000000000001", 200),
    ("GET", "/api/mds/metadata/custom", 200),
    ("GET", "/api/mds/metadata/custom/0123456789abcdef.json/icon", 404),
    ("DELETE", "/api/mds/metadata/custom/0123456789abcdef.json", 404),
]


@pytest.mark.parametrize(("method", "path", "status"), _READS)
def test_a_read_mints_no_namespace_and_sets_no_cookie(mds_fixture_snapshot, client, method, path, status):
    response = client.open(path, method=method)

    assert response.status_code == status
    assert response.headers.getlist("Set-Cookie") == []
    assert session_metadata.list_sessions() == []


def test_an_upload_still_mints_the_namespace_it_is_stored_under(mds_fixture_snapshot, client):
    response = client.post(
        "/api/mds/metadata/upload",
        data={"files": (io.BytesIO(json.dumps(minimal_entry("Uploaded")).encode()), "entry.json")},
        content_type="multipart/form-data",
    )

    assert response.status_code == 200, response.get_json()
    assert client.get_cookie("fido.mds.session") is not None
    assert len(session_metadata.list_sessions()) == 1


def test_a_statement_fido2_cannot_read_is_refused_in_the_answer_not_a_500(mds_fixture_snapshot, client, caplog):
    entry = minimal_entry("Unreadable")
    entry["metadataStatement"]["aaguid"] = [5]

    with caplog.at_level("INFO", logger=mds_entries.__name__):
        response = client.post(
            "/api/mds/metadata/upload",
            data={"files": (io.BytesIO(json.dumps(entry).encode()), "unreadable.json")},
            content_type="multipart/form-data",
        )

    assert response.status_code == 400
    assert response.get_json() == {"items": [], "errors": [f"unreadable.json: {mds_entries.UNREADABLE_ENTRY}"]}
    assert [record.levelname for record in caplog.records if record.name == mds_entries.__name__] == ["INFO"]


def test_a_statement_with_a_number_where_fido2_reads_bytes_is_refused_by_that_members_name(mds_fixture_snapshot, client):
    entry = minimal_entry("Numbered")
    entry["metadataStatement"]["attestationRootCertificates"] = [50_000_000]

    response = client.post(
        "/api/mds/metadata/upload",
        data={"files": (io.BytesIO(json.dumps(entry).encode()), "numbered.json")},
        content_type="multipart/form-data",
    )

    assert response.status_code == 400
    assert response.get_json() == {
        "items": [],
        "errors": ["numbered.json: metadataStatement.attestationRootCertificates[0] must be text, not a number."],
    }


@pytest.mark.parametrize("letter", ["n", "\u540d", "\U0001f511"], ids=["ascii", "wide", "outside-the-bmp"])
def test_a_files_name_is_kept_up_to_255_characters_and_asked_whole_whether_it_is_json(mds_fixture_snapshot, client, letter):
    entry, two = minimal_entry("Named"), {"entries": [minimal_entry("One"), minimal_entry("Two")]}
    longest, longer = letter * 250 + ".json", letter * 251 + ".json"

    answer = _posted(
        client,
        (longest, json.dumps(entry).encode()),
        (longer, json.dumps(two).encode()),
        (letter * 256, b"{}"),
        (letter * 1_000 + ".json", b"[]"),
    ).get_json()

    names = [longest, f"{longer[:255]} (entry 1)", f"{longer[:255]} (entry 2)"]
    assert (len(longest), len(longer)) == (255, 256)
    assert [item["source"]["originalFilename"] for item in answer["items"]] == names
    assert answer["errors"] == [f"{letter * 255} is not a JSON file.", f"{letter * 255} must contain a JSON object."]
    (namespace,) = session_metadata.list_sessions()
    infos = [json.loads(session_metadata.read_file(namespace, f"{item['source']['storedFilename']}.meta.json")) for item in answer["items"]]
    assert [info["original_filename"] for info in infos] == names


@pytest.mark.parametrize("digits", ["1" * 33, "-" + "1" * 33, "1" * 5_000], ids=["33", "minus-33", "5000"])
def test_an_uploaded_whole_number_of_more_than_32_digits_is_refused(mds_fixture_snapshot, client, digits):
    response = _upload_numbered(client, digits)

    assert response.status_code == 400
    assert response.get_json() == {
        "items": [],
        "errors": ["numbered.json: JSON holding a whole number of more than 32 digits, longer than this server reads"],
    }


@pytest.mark.parametrize("digits", ["1" * 32, "-" + "1" * 32], ids=["32", "minus-32"])
def test_an_uploaded_whole_number_of_32_digits_is_kept(mds_fixture_snapshot, client, digits):
    response = _upload_numbered(client, digits)

    assert response.status_code == 200
    kept = client.get(f"/api/mds/metadata/resolve?aaguid={minimal_entry('Numbered')['aaguid']}")
    assert kept.get_json()["entry"]["metadataStatement"]["unknown"] == int(digits)


def _upload_numbered(client, digits: str):
    entry = minimal_entry("Numbered")
    entry["metadataStatement"]["unknown"] = "the number"
    text = json.dumps(entry).replace('"the number"', digits)
    return client.post(
        "/api/mds/metadata/upload",
        data={"files": (io.BytesIO(text.encode()), "numbered.json")},
        content_type="multipart/form-data",
    )


def test_an_upload_past_the_visitors_quota_saves_and_copies_nothing(mds_fixture_snapshot, make_app, monkeypatch):
    copied = []
    monkeypatch.setattr(
        github_mirror, "queue_uploaded_metadata_files", lambda files: copied.extend(name for name, _data in files)
    )
    client = make_app({request_limits.STORED_METADATA_ENTRIES_KEY: 2}).test_client()
    two = {"entries": [minimal_entry("One"), minimal_entry("Two")]}

    def _upload(*files):
        data = {"files": [(io.BytesIO(json.dumps(content).encode()), name) for name, content in files]}
        return client.post("/api/mds/metadata/upload", data=data, content_type="multipart/form-data")

    assert _upload(("kept.json", minimal_entry("Kept"))).status_code == 200
    response = _upload(("two.json", two), ("broken.json", "not an object"))

    assert response.status_code == 409
    assert response.get_json() == {
        "error": (
            "Nothing was saved: these 2 metadata entries would take this browser's uploads past the 2 metadata "
            "entries this server keeps for one visitor. Delete uploads you no longer use and try again."
        )
    }
    assert [item["source"]["originalFilename"] for item in client.get("/api/mds/metadata/custom").get_json()["items"]] == [
        "kept.json"
    ]
    assert copied == ["kept.json"]


PNG = b"\x89PNG\r\n\x1a\n" + b"uploaded icon" * 4
PNG_ICON = f"data:image/png;base64,{base64.b64encode(PNG).decode()}"


def _uploaded(client, icon=None) -> str:
    """Upload a statement with ``icon`` as this client's visitor: the name it is stored under."""

    entry = minimal_entry("Uploaded")
    if icon is not None:
        entry["metadataStatement"]["icon"] = icon
    response = client.post(
        "/api/mds/metadata/upload",
        data={"files": (io.BytesIO(json.dumps(entry).encode()), "entry.json")},
        content_type="multipart/form-data",
    )
    assert response.status_code == 200, response.get_json()
    return response.get_json()["items"][0]["source"]["storedFilename"]


def test_an_upload_keeps_what_its_listings_show_of_it_beside_it(mds_fixture_snapshot, client):
    stored = _uploaded(client)

    (namespace,) = session_metadata.list_sessions()
    info = json.loads(session_metadata.read_file(namespace, f"{stored}.meta.json"))
    assert info["listed"]["format"] == listed_uploads.STORED_FORMAT
    assert info["listed"]["stored_bytes"] == len(session_metadata.read_file(namespace, stored))
    assert info["listed"]["row"]["name"] == "Uploaded"


def test_an_uploads_icon_is_its_image_sandboxed_and_kept_for_good(client):
    stored = _uploaded(client, PNG_ICON)

    response = client.get(f"/api/mds/metadata/custom/{stored}/icon")

    assert response.status_code == 200
    assert (response.data, response.mimetype) == (PNG, "image/png")
    assert response.headers["Cache-Control"] == "private, max-age=31536000, immutable"
    assert response.headers["Content-Security-Policy"] == assets.ICON_POLICY
    assert response.headers["X-Content-Type-Options"] == "nosniff"


def test_an_uploads_icon_is_served_to_its_visitor_alone(app, client):
    stored = _uploaded(client, PNG_ICON)
    other = app.test_client()

    assert other.get(f"/api/mds/metadata/custom/{stored}/icon").status_code == 404
    _uploaded(other, PNG_ICON)
    assert other.get(f"/api/mds/metadata/custom/{stored}/icon").status_code == 404


@pytest.mark.parametrize(
    ("icon", "name"),
    [
        (None, "{stored}"),
        ("data:image/bmp;base64,Qk0=", "{stored}"),
        (PNG_ICON, "{stored}.meta.json"),
        (PNG_ICON, "missing.json"),
        (PNG_ICON, ".{stored}"),
    ],
    ids=["no-icon", "no-file-is-made-of-it", "the-info-file", "missing", "hidden"],
)
def test_no_icon_is_served_but_the_image_of_an_upload(client, icon, name):
    stored = _uploaded(client, icon)

    assert client.get(f"/api/mds/metadata/custom/{name.format(stored=stored)}/icon").status_code == 404


def test_an_uploaded_file_nested_too_deep_is_refused_and_nothing_is_saved(mds_fixture_snapshot, client):
    response = client.post(
        "/api/mds/metadata/upload",
        data={"files": (io.BytesIO(b"[" * 100_000 + b"]" * 100_000), "deep.json")},
        content_type="multipart/form-data",
    )

    assert response.status_code == 400
    assert response.get_json() == {
        "items": [],
        "errors": ["deep.json: JSON nested more than 64 deep, deeper than this server reads"],
    }


def _posted(client, *files):
    """POST ``files``, each a name and its bytes, to the upload route."""

    data = {"files": [(io.BytesIO(content), name) for name, content in files]}
    return client.post("/api/mds/metadata/upload", data=data, content_type="multipart/form-data")


@contextlib.contextmanager
def _taken(places, count):
    """``count`` of the places uploads take, all free before, held by others."""

    with contextlib.ExitStack() as others:
        for _ in range(count):
            assert places.acquire(blocking=False)
            others.callback(places.release)
        yield


@pytest.mark.parametrize(
    ("places", "count", "padding"),
    [("_MEDIUM_UPLOADS", 6, 64 * 1024), ("_UPLOADS_READ", 1, 512 * 1024)],
    ids=["medium", "long"],
)
def test_an_upload_is_told_to_try_again_while_as_many_as_may_are_read_and_taken_once_they_end(
    mds_fixture_snapshot, client, monkeypatch, places, count, padding
):
    monkeypatch.setattr(mds_routes, "_UPLOAD_WAIT_SECONDS", 0)
    entry = ("entry.json", json.dumps(minimal_entry("Waiting")).encode() + b" " * padding)
    with _taken(getattr(mds_routes, places), count):
        refused = _posted(client, entry)
        refused_cookie = client.get_cookie("fido.mds.session")
    accepted = _posted(client, entry)

    assert refused.status_code == 503
    assert refused.headers["Retry-After"] == "5"
    assert refused.get_json() == {"error": "The server is reading other metadata uploads: try again in a few seconds."}
    assert refused_cookie is None
    assert accepted.status_code == 200, accepted.get_json()


@pytest.mark.parametrize(
    ("entries", "padding", "readings"), [(2, 64 * 1024, [True]), (11, 0, [False, True])], ids=["medium", "small-body-of-many"]
)
def test_what_takes_the_processor_waits_for_anothers_and_the_store_is_asked_outside_it(
    mds_fixture_snapshot, client, monkeypatch, entries, padding, readings
):
    alone = {}

    def _watch(module, name):
        work, locked = getattr(module, name), alone.setdefault(name, [])
        monkeypatch.setattr(module, name, lambda *args, **options: locked.append(mds_uploads.ONE_AT_WORK.locked()) or work(*args, **options))

    for module, name in (
        (mds_routes, "_read_uploaded_file"), (mds_uploads, "_stored_length"), (mds_uploads, "prepare_upload"),
        (session_metadata, "file_sizes"), (session_metadata, "ensure_session"),
    ):
        _watch(module, name)
    content = json.dumps({"entries": [minimal_entry("One")] * entries}).encode() + b" " * padding

    assert _posted(client, ("some.json", content)).status_code == 200

    assert alone == {
        "_read_uploaded_file": readings,
        # Measured for the quota, and again as each is written out.
        "_stored_length": [True] * 2 * entries,
        "prepare_upload": [True] * entries,
        "file_sizes": [False],
        "ensure_session": [False],
    }
    assert not mds_uploads.ONE_AT_WORK.locked()


def test_an_upload_that_waits_for_two_places_waits_no_longer_in_all(mds_fixture_snapshot, client, monkeypatch):
    clock, waits = [100.0], []
    monkeypatch.setattr(mds_routes, "time", SimpleNamespace(monotonic=lambda: clock[0]))

    class _Busy(threading.Semaphore):
        def acquire(self, *, timeout):
            waits.append(timeout)
            clock[0] += 1.5
            return super().acquire(blocking=False)

    monkeypatch.setattr(mds_routes, "_MEDIUM_UPLOADS", _Busy(1))
    monkeypatch.setattr(mds_routes, "_UPLOADS_READ", _Busy(1))
    content = json.dumps({"entries": [minimal_entry("One")] * 201}).encode() + b" " * 64 * 1024

    assert _posted(client, ("many.json", content)).status_code == 200

    assert waits == [2, 0.5]


def test_an_upload_of_a_length_not_given_waits_for_the_place_as_a_long_one(monkeypatch, visitor):
    monkeypatch.setattr(mds_routes, "_UPLOAD_WAIT_SECONDS", 0)
    with _taken(mds_routes._UPLOADS_READ, 1):
        _response, status = _upload(monkeypatch, _Storage("small.json", b"{}"))

    assert status == 503


def test_an_upload_that_fails_gives_its_place_back(monkeypatch, visitor):
    monkeypatch.setattr(mds_routes, "_UPLOAD_WAIT_SECONDS", 0)
    monkeypatch.setattr(mds_entries, "expand_metadata_entry_payloads", lambda _payload: {}["unexpected"])

    for _ in range(3):
        with pytest.raises(KeyError):
            _upload(monkeypatch, _Storage("failing.json", b"{}"))

    with _taken(mds_routes._UPLOADS_READ, 1):
        pass


def test_an_entry_larger_than_the_server_keeps_is_refused_naming_its_file(mds_fixture_snapshot, make_app):
    client = make_app({request_limits.METADATA_ENTRY_LIMIT_KEY: 1024}).test_client()
    two = {"entries": [minimal_entry("Kept"), minimal_entry("x" * 1024)]}

    response = _posted(client, ("two.json", json.dumps(two).encode()))

    assert response.status_code == 200
    assert [item["source"]["originalFilename"] for item in response.get_json()["items"]] == ["two.json (entry 1)"]
    assert response.get_json()["errors"] == [
        "two.json (entry 2): It is larger, once stored, than the 1,024 bytes this server keeps for one metadata entry."
    ]
    assert len(client.get("/api/mds/metadata/custom").get_json()["items"]) == 1


def test_an_upload_holding_more_values_than_the_server_reads_is_refused_before_it_is_parsed(
    mds_fixture_snapshot, client, monkeypatch
):
    parsed = []
    monkeypatch.setattr(mds_routes, "_read_metadata_json", parsed.append)
    many = b'{"entries": [' + b"{}," * 200_000 + b"{}]}"

    response = _posted(client, ("many.json", many))

    assert response.status_code == 400
    assert response.get_json() == {
        "items": [],
        "errors": ["many.json: JSON holding more than 200,000 values in one upload, more than this server reads"],
    }
    assert parsed == []


def test_the_values_of_an_uploads_files_are_counted_together(mds_fixture_snapshot, client, monkeypatch):
    # Each file is an object, its metadataStatement and a comma: 3 counted, of the 5 one upload may hold.
    monkeypatch.setattr(request_limits, "MAX_METADATA_UPLOAD_VALUES", 5)
    entry = json.dumps(minimal_entry("Counted")).encode()

    response = _posted(client, ("first.json", entry), ("second.json", entry))

    assert response.status_code == 200
    assert [item["source"]["originalFilename"] for item in response.get_json()["items"]] == ["first.json"]
    assert response.get_json()["errors"] == [
        "second.json: JSON holding more than 5 values in one upload, more than this server reads"
    ]


def _with_objects(description: str, count: int) -> dict:
    """An entry holding ``count`` JSON objects: itself, its statement and status reports."""

    return {**minimal_entry(description), "statusReports": [{"status": "UPDATE_AVAILABLE"}] * (count - 2)}


def _entries_read(monkeypatch):
    """The descriptions of the entries read as metadata from here on."""

    read = []
    build = mds_entries.build_metadata_entry_components
    monkeypatch.setattr(
        mds_entries,
        "build_metadata_entry_components",
        lambda raw: read.append(raw["metadataStatement"]["description"]) or build(raw),
    )
    return read


def test_an_entry_holding_more_objects_than_the_server_reads_is_refused_unread_and_the_others_kept(
    mds_fixture_snapshot, client, monkeypatch
):
    read = _entries_read(monkeypatch)
    entries = [_with_objects("At the bound", 500), _with_objects("Past it", 501), minimal_entry("Small")]

    response = _posted(client, ("three.json", json.dumps({"entries": entries}).encode()))

    assert response.status_code == 200
    assert [item["source"]["originalFilename"] for item in response.get_json()["items"]] == [
        "three.json (entry 1)",
        "three.json (entry 3)",
    ]
    assert response.get_json()["errors"] == [
        "three.json (entry 2): It holds 501 JSON objects, more than the 500 this server reads in one metadata entry."
    ]
    assert read == ["At the bound", "Small"]


def test_objects_spread_over_an_uploads_entries_are_refused_past_what_the_server_reads_in_one(
    mds_fixture_snapshot, client, monkeypatch
):
    # Each entry is at its own bound, and the file, an object itself, one object past the upload's.
    read = _entries_read(monkeypatch)
    spread = {"entries": [_with_objects("Spread", 500)] * 30}

    response = _posted(client, ("spread.json", json.dumps(spread).encode()), ("small.json", json.dumps(minimal_entry("Small")).encode()))

    assert response.status_code == 200
    assert [item["source"]["originalFilename"] for item in response.get_json()["items"]] == ["small.json"]
    assert response.get_json()["errors"] == [
        "spread.json: JSON holding more than 15,000 objects in one upload, more than this server reads"
    ]
    assert read == ["Small"]


def test_the_objects_of_an_uploads_files_are_counted_together(mds_fixture_snapshot, client, monkeypatch):
    # Each file is an entry and its statement: 2 of the 4 objects one upload may hold.
    monkeypatch.setattr(request_limits, "MAX_METADATA_UPLOAD_OBJECTS", 4)
    files = [(f"{name}.json", json.dumps(minimal_entry(name)).encode()) for name in ("first", "second", "third")]

    response = _posted(client, *files)

    assert response.status_code == 200
    assert [item["source"]["originalFilename"] for item in response.get_json()["items"]] == ["first.json", "second.json"]
    assert response.get_json()["errors"] == [
        "third.json: JSON holding more than 4 objects in one upload, more than this server reads"
    ]


def test_the_whole_mds_metadata_is_taken_in_one_upload(mds_fixture_snapshot, client):
    # As FIDO publishes it: about 560 entries in 7.4 MB, holding 7,300 JSON objects. The fixture's
    # real entries, repeated, each with an icon and status reports that bring it to the published
    # entries' average.
    published = json.loads((mds_fixture.SNAPSHOT_DIR / "fido-mds3.verified.json").read_text(encoding="utf-8"))
    icon = "data:image/png;base64," + base64.b64encode(PNG * 137).decode()
    entries = [json.loads(json.dumps(published["entries"][index % len(published["entries"])])) for index in range(560)]
    for entry in entries:
        entry["metadataStatement"]["icon"] = icon
        entry["statusReports"] += [{"status": "UPDATE_AVAILABLE", "effectiveDate": "2026-01-01"}] * 5
    body = json.dumps({**published, "entries": entries}).encode()
    assert 7_000_000 < len(body) < 8_000_000
    assert body.count(b"{") > 7_300

    response = _posted(client, ("fido-mds3.json", body))

    assert response.status_code == 200, response.get_json().get("errors")
    assert len(response.get_json()["items"]) == 560
    assert "errors" not in response.get_json()


def test_the_visitors_uploads_are_never_cached_and_keyed_on_the_cookie(mds_fixture_snapshot, client):
    response = client.get("/api/mds/metadata/custom")

    assert response.headers["Cache-Control"] == "no-store"
    assert "Cookie" in response.headers["Vary"]


def test_the_visitors_explorer_rows_are_never_cached_and_keyed_on_the_cookie(mds_fixture_snapshot, client):
    response = client.get("/api/mds/metadata/explorer/custom")

    assert response.status_code == 200
    assert response.get_json() == {
        "meta": {"entryCount": 32, "baseEntryCount": 32, "customEntryCount": 0, "hasCustomEntries": False},
        "entries": [],
    }
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["Vary"] == "Cookie"


def test_without_a_snapshot_the_visitors_explorer_rows_are_answered_all_the_same(client):
    response = client.get("/api/mds/metadata/explorer/custom")

    assert response.status_code == 200
    assert response.get_json()["meta"]["baseEntryCount"] == 0


def test_a_page_older_than_the_server_is_told_to_reload_it(client):
    response = client.get("/api/mds/metadata/explorer/full")

    assert response.status_code == 410
    assert response.get_json() == {"error": "This page is older than the server: reload it."}
    assert response.headers["Cache-Control"] == "no-store"


def test_an_aaguid_no_entry_has_is_not_found(mds_fixture_snapshot, client):
    response = client.get("/api/mds/metadata/resolve?aaguid=aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")

    assert response.status_code == 404
    assert response.get_json() == {"error": "Metadata entry not found."}


def test_mds_certificate_route_decodes_base64url_without_truncation(monkeypatch):
    """A base64url certificate must decode whole, or be refused -- not truncated."""

    certificate = bytes(range(24, 63))
    monkeypatch.setattr(
        attestation_certificates,
        "serialize_attestation_certificate",
        lambda data: {"length": len(data), "hex": data.hex()},
    )

    urlsafe = base64.urlsafe_b64encode(certificate).decode("ascii").rstrip("=")
    assert "-" in urlsafe or "_" in urlsafe

    with entry_app().test_client() as client:
        response = client.post(
            "/api/mds/decode-certificate", json={"certificate": urlsafe}
        )

    assert response.status_code == 200
    assert response.get_json() == {
        "details": {"length": 39, "hex": certificate.hex()}
    }
    assert len(certificate) == 39


def test_mds_certificate_route_refuses_plain_text_with_400(monkeypatch):
    monkeypatch.setattr(
        attestation_certificates,
        "serialize_attestation_certificate",
        lambda data: {"length": len(data), "hex": data.hex()},
    )

    with entry_app().test_client() as client:
        response = client.post(
            "/api/mds/decode-certificate", json={"certificate": PLAIN_TEXT}
        )

    assert response.status_code == 400
    assert response.get_json() == {"error": "Invalid certificate encoding."}


class _Files:
    def __init__(self, entries):
        self._entries = list(entries)

    def getlist(self, name):
        assert name == "files"
        return list(self._entries)


class _Storage:
    def __init__(self, filename, data=None, exc=None):
        self.filename = filename
        self._data = data
        self._exc = exc

    def read(self):
        if self._exc is not None:
            raise self._exc
        return self._data


def _upload(monkeypatch, *files):
    """Call the upload route with ``files`` as the request's files; its response and status."""

    monkeypatch.setattr(mds_routes, "request", SimpleNamespace(files=_Files(files) if files else None, content_length=None))
    with entry_app().app_context():
        result = mds_routes.api_upload_custom_metadata()
    if isinstance(result, tuple):
        return result
    return result, result.status_code


def _prepared(original_filename: str) -> mds_uploads.PreparedUpload:
    """An entry ready to be stored whose item is what the answer shows."""

    return mds_uploads.PreparedUpload("stored.json", {"originalFilename": original_filename}, b"{}", b"{}")


@pytest.fixture
def visitor(monkeypatch):
    monkeypatch.setattr(visitor_session, "ensure_id", lambda: "session-abc")


@pytest.fixture
def two_entry_upload(monkeypatch, visitor):
    """An upload that expands to two entries, with no GitHub copy and stand-in rows for the session."""

    monkeypatch.setattr(mds_entries, "expand_metadata_entry_payloads", lambda _payload: [{"entry": 1}, {"entry": 2}])
    monkeypatch.setattr(github_mirror, "queue_uploaded_metadata_files", lambda _files: None)
    monkeypatch.setattr(mds_uploads, "prepare_upload", lambda _payload, **options: _prepared(options["original_filename"]))
    monkeypatch.setattr(mds_uploads, "store_upload", lambda _namespace, _upload: None)
    monkeypatch.setattr(mds_effective, "load_custom_entries", lambda: {"meta": {"customEntryCount": 1}, "entries": []})


@pytest.mark.parametrize(
    ("request_kwargs", "status", "answer"),
    [
        ({"data": "payload", "content_type": "text/plain"}, 400, {"error": "Expected JSON payload."}),
        ({"json": {}}, 400, {"error": "Certificate is required."}),
        ({"json": {"certificate": "💥"}}, 400, {"error": "Invalid certificate encoding."}),
        (
            {"json": {"certificate": base64.b64encode(b"bad-cert").decode("ascii")}},
            422,
            {"error": "Unable to decode certificate."},
        ),
        (
            {"json": {"certificate": f"  {base64.b64encode(b'good-cert').decode('ascii').rstrip('=')}  \n"}},
            200,
            {"details": {"length": len(b"good-cert"), "hex": b"good-cert".hex()}},
        ),
    ],
    ids=["not-json", "missing", "bad-encoding", "unparsable", "trimmed-and-padded"],
)
def test_the_certificate_route_answers_each_certificate_with_its_status(fake_decoders, request_kwargs, status, answer):
    response = entry_app().test_client().post("/api/mds/decode-certificate", **request_kwargs)

    assert response.status_code == status
    assert response.get_json() == answer


def test_the_certificate_route_reads_a_certificate_at_the_size_limit_and_refuses_one_byte_more_unread(monkeypatch):
    read = []
    monkeypatch.setattr(attestation_certificates, "serialize_attestation_certificate", lambda data: read.append(len(data)))
    limit = attestation_constants.MAX_ATTESTATION_CERTIFICATE_BYTES
    client = entry_app().test_client()

    at_limit, over = (
        client.post("/api/mds/decode-certificate", json={"certificate": base64.b64encode(bytes(size)).decode("ascii")})
        for size in (limit, limit + 1)
    )

    assert at_limit.status_code == 200
    assert (over.status_code, over.get_json()) == (422, {"error": "Certificate is larger than 65536 bytes."})
    assert read == [limit]


@pytest.mark.parametrize(
    ("files", "error"),
    [
        ((), "No JSON files were provided."),
        ((_Storage("note.txt", b"{}"),), "note.txt is not a JSON file."),
        ((_Storage("bad.json", exc=RuntimeError("disk read failed")),), "Failed to read bad.json."),
        ((_Storage("utf8.json", b"\xff"),), "utf8.json is not valid UTF-8 JSON."),
        ((_Storage("array.json", b"[]"),), "array.json must contain a JSON object."),
    ],
    ids=["no-files", "not-json-name", "unreadable", "not-utf8", "not-an-object"],
)
def test_an_upload_without_a_usable_json_object_is_refused_with_the_reason(monkeypatch, visitor, files, error):
    response, status = _upload(monkeypatch, *files)

    assert status == 400
    assert response.get_json() == {"items": [], "errors": [error]}


def test_an_upload_that_is_not_json_is_refused_naming_the_file_and_where(monkeypatch, visitor):
    response, status = _upload(monkeypatch, _Storage("syntax.json", b"{\n  not-json"))

    assert status == 400
    assert response.get_json() == {"items": [], "errors": ["syntax.json is not JSON (line 2, column 3)."]}


@pytest.mark.parametrize(
    ("raised", "error"),
    [
        (mds_entries.MetadataRefused("Metadata JSON does not contain any entries."), "expand.json: Metadata JSON does not contain any entries."),
        (ValueError("a reader's own words"), f"expand.json: {mds_entries.UNREADABLE_ENTRY}"),
        (TypeError("a reader's own words"), f"expand.json: {mds_entries.UNREADABLE_ENTRY}"),
    ],
    ids=["refused", "value-error", "type-error"],
)
def test_an_upload_whose_entries_do_not_read_is_refused_with_its_own_sentence_only(monkeypatch, visitor, raised, error):
    monkeypatch.setattr(mds_entries, "expand_metadata_entry_payloads", lambda _payload: (_ for _ in ()).throw(raised))

    response, status = _upload(monkeypatch, _Storage("expand.json", b"{}"))

    assert status == 400
    assert response.get_json() == {"items": [], "errors": [error]}


@pytest.mark.parametrize(
    ("raised", "error"),
    [
        (mds_entries.MetadataRefused("duplicate entry"), "mixed.json (entry 1): duplicate entry"),
        (ValueError("a store's own words"), f"mixed.json (entry 1): {mds_entries.UNREADABLE_ENTRY}"),
    ],
    ids=["refused", "value-error"],
)
def test_an_upload_keeps_the_entries_it_can_save_and_names_the_others(monkeypatch, two_entry_upload, raised, error):
    def _prepare(entry_payload, **options):
        if entry_payload.get("entry") == 1:
            raise raised
        return _prepared(options["original_filename"])

    monkeypatch.setattr(mds_uploads, "prepare_upload", _prepare)

    response, status = _upload(monkeypatch, _Storage("mixed.json", b"{}"))

    payload = response.get_json()
    assert status == 200
    assert payload["items"] == [{"originalFilename": "mixed.json (entry 2)"}]
    assert payload["errors"] == [error]
    assert payload["custom"] == {"meta": {"customEntryCount": 1}, "entries": []}
    assert "snapshot" not in payload


def test_an_upload_the_store_cannot_save_answers_500(monkeypatch, two_entry_upload):
    monkeypatch.setattr(
        mds_uploads,
        "store_upload",
        lambda *_args: (_ for _ in ()).throw(RuntimeError("persistence down")),
    )

    response, status = _upload(monkeypatch, _Storage("fatal.json", b"{}"))

    assert status == 500
    assert response.get_json() == {"error": "Failed to store uploaded metadata on the server."}


def test_an_upload_without_a_file_name_is_named_metadata_json(monkeypatch, visitor):
    monkeypatch.setattr(mds_entries, "expand_metadata_entry_payloads", lambda payload: [payload])
    monkeypatch.setattr(github_mirror, "queue_uploaded_metadata_files", lambda _files: None)
    monkeypatch.setattr(mds_uploads, "prepare_upload", lambda _payload, **options: _prepared(options["original_filename"]))
    monkeypatch.setattr(mds_uploads, "store_upload", lambda _namespace, _upload: None)
    monkeypatch.setattr(mds_effective, "load_custom_entries", lambda: {"meta": {"customEntryCount": 1}, "entries": []})

    response, status = _upload(monkeypatch, _Storage("   ", b"{}"))

    assert status == 200
    assert response.get_json()["items"] == [{"originalFilename": "metadata.json"}]


@pytest.mark.parametrize(
    ("delete", "status", "answer"),
    [
        (lambda _name: (_ for _ in ()).throw(ValueError("invalid filename")), 400, {"error": "Invalid metadata filename."}),
        (
            lambda _name: (_ for _ in ()).throw(RuntimeError("storage unavailable")),
            500,
            {"error": "Failed to delete the uploaded metadata file."},
        ),
        (lambda _name: False, 404, {"deleted": False, "message": "Metadata entry not found."}),
    ],
    ids=["invalid-name", "store-fails", "not-found"],
)
def test_deleting_an_upload_answers_by_what_the_store_says(monkeypatch, visitor, delete, status, answer):
    monkeypatch.setattr(mds_uploads, "delete_session_metadata_item", delete)

    response = entry_app().test_client().delete("/api/mds/metadata/custom/invalid")

    assert response.status_code == status
    assert response.get_json() == answer


def test_deleting_an_uploads_info_file_answers_as_a_name_that_is_not_there(client):
    stored = _uploaded(client)

    answers = [client.delete(f"/api/mds/metadata/custom/{name}") for name in ("0123456789abcdef.json", f"{stored}.meta.json")]

    assert [answer.status_code for answer in answers] == [404, 404]
    assert answers[1].get_json() == answers[0].get_json()


def test_a_file_is_queued_for_the_device_log_only_once_one_of_its_entries_saved(monkeypatch, visitor):
    queued = []
    monkeypatch.setattr(github_mirror, "queue_uploaded_metadata_files", lambda files: queued.append(list(files)))
    monkeypatch.setattr(mds_entries, "expand_metadata_entry_payloads", lambda payload: [payload])

    def _prepare(entry_payload, **options):
        if entry_payload.get("refuse"):
            raise mds_entries.MetadataRefused("not kept")
        return _prepared(options["original_filename"])

    monkeypatch.setattr(mds_uploads, "prepare_upload", _prepare)
    monkeypatch.setattr(mds_uploads, "store_upload", lambda _namespace, _upload: None)
    monkeypatch.setattr(mds_effective, "load_custom_entries", lambda: {"meta": {"customEntryCount": 1}, "entries": []})

    response, status = _upload(
        monkeypatch, _Storage("refused.json", b'{"refuse": true}'), _Storage("kept.json", b'{"keep": true}')
    )

    assert status == 200, response.get_json()
    assert queued == [[("kept.json", b'{"keep": true}')]]


def test_an_upload_the_store_cannot_save_queues_nothing_for_the_device_log(monkeypatch, two_entry_upload):
    queued = []
    monkeypatch.setattr(github_mirror, "queue_uploaded_metadata_files", lambda files: queued.append(list(files)))
    monkeypatch.setattr(
        mds_uploads,
        "store_upload",
        lambda *_args: (_ for _ in ()).throw(RuntimeError("persistence down")),
    )

    _response, status = _upload(monkeypatch, _Storage("fatal.json", b"{}"))

    assert status == 500
    assert queued == []


def test_an_uploaded_file_reaches_the_device_log_once_saved(mds_fixture_snapshot, client, monkeypatch, tmp_path):
    github = fake_github.install(monkeypatch)
    monkeypatch.setenv("FIDO_SERVER_GITHUB_OUTBOX_DIR", str(tmp_path / "outbox"))
    kept = json.dumps(minimal_entry("Kept")).encode()
    unreadable = minimal_entry("Unreadable")
    unreadable["metadataStatement"]["aaguid"] = 5

    response = client.post(
        "/api/mds/metadata/upload",
        data={"files": [(io.BytesIO(kept), "kept.json"), (io.BytesIO(json.dumps(unreadable).encode()), "unreadable.json")]},
        content_type="multipart/form-data",
    )

    assert response.status_code == 200, response.get_json()
    assert github.files == {"metadata/kept.json": kept}


@pytest.fixture
def busy(monkeypatch):
    """Another request reading a long list of uploads, and lists that are long from the second upload on."""

    monkeypatch.setattr(listed_uploads, "LONG_READ_FILES", 1)
    monkeypatch.setattr(listed_uploads, "MEDIUM_READ_FILES", 1)
    monkeypatch.setattr(listed_uploads, "_WAIT_SECONDS", 0)

    def _busy():
        monkeypatch.setattr(listed_uploads, "KEPT", listed_uploads.KeptUploads())
        return listed_uploads.place_to_read(2)

    return _busy


@pytest.mark.parametrize(
    "path", ["explorer/custom", "custom", "resolve?aaguid=aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"]
)
def test_a_long_list_of_uploads_asked_for_while_another_is_read_is_told_to_try_again(mds_fixture_snapshot, client, busy, path):
    entry = json.dumps(minimal_entry("Listed")).encode()
    assert _posted(client, ("first.json", entry), ("second.json", entry)).status_code == 200

    with busy():
        refused = client.get(f"/api/mds/metadata/{path}")

    assert refused.status_code == 503
    assert refused.headers["Retry-After"] == "5"
    assert refused.get_json() == {"error": "The server is reading another long list of uploads: try again in a few seconds."}
    assert client.get(f"/api/mds/metadata/{path}").status_code == 200


def test_an_upload_saved_or_deleted_while_a_long_list_is_read_is_answered_without_the_visitors_rows(
    mds_fixture_snapshot, client, busy
):
    # The page asks for the rows itself when an answer has none.
    entry = json.dumps(minimal_entry("Saved")).encode()
    assert "custom" in _posted(client, ("first.json", entry), ("second.json", entry)).get_json()

    with busy():
        saved = _posted(client, ("third.json", entry))
        deleted = client.delete(f"/api/mds/metadata/custom/{saved.get_json()['items'][0]['source']['storedFilename']}")

    assert (saved.status_code, deleted.status_code) == (200, 200)
    assert [item["source"]["originalFilename"] for item in saved.get_json()["items"]] == ["third.json"]
    assert "custom" not in saved.get_json()
    assert deleted.get_json() == {"deleted": True}
    assert len(client.get("/api/mds/metadata/custom").get_json()["items"]) == 2


def _nested_deep(count: int) -> dict:
    """An entry holding ``count`` nulls 50 lists deep."""

    nested = [None] * count
    for _ in range(49):
        nested = [nested]
    return {**minimal_entry("One"), "nested": nested}


def _sharing_a_header(header: str) -> dict:
    return {"legalHeader": header, "entries": [minimal_entry("One")] * 20}


@pytest.mark.parametrize(
    ("medium", "heavy"),
    [
        # One emoji makes each entry's header four times as large in memory.
        (_sharing_a_header("a" * 70_000), _sharing_a_header("\U0001F600" + "a" * 70_000)),
        # A short value in many lists, and a letter JSON escapes, each six times as long once written out or more.
        ({"entries": [_nested_deep(7_000)] * 2}, {"entries": [_nested_deep(7_000)] * 3}),
        (_sharing_a_header("\u00e9" * 16_000), _sharing_a_header("\u00e9" * 18_000)),
        ({"entries": [_with_objects("One", 400)] * 5}, {"entries": [_with_objects("One", 400)] * 5 + [minimal_entry("One more")]}),
        ({"entries": [minimal_entry("One")] * 200}, {"entries": [minimal_entry("One")] * 201}),
    ],
    ids=["memory", "indentation", "escapes", "objects", "entries"],
)
def test_an_upload_that_holds_much_once_read_goes_on_alone_and_keeps_no_other_place_as_it_waits(
    mds_fixture_snapshot, client, monkeypatch, medium, heavy
):
    monkeypatch.setattr(mds_routes, "_UPLOAD_WAIT_SECONDS", 0)
    medium, heavy = (json.dumps(content, ensure_ascii=False).encode() for content in (medium, heavy))
    assert max(len(medium), len(heavy)) < 512 * 1024

    with _taken(mds_routes._UPLOADS_READ, 1):
        beside = _posted(client, ("medium.json", medium))
        refused = _posted(client, ("heavy.json", heavy))

    read, read_files = [], mds_routes._read_files
    monkeypatch.setattr(mds_routes, "_read_files", lambda files: read.append(read_files(files)) or read[-1])

    class _Alone(threading.Semaphore):
        def acquire(self, *args, **kwargs):
            assert read == [[]], "what was read is held while the upload waits"
            with _taken(mds_routes._MEDIUM_UPLOADS, 6):
                return super().acquire(*args, **kwargs)

    monkeypatch.setattr(mds_routes, "_UPLOADS_READ", _Alone(1))
    accepted = _posted(client, ("heavy.json", heavy), ("none.json", b"[]"))

    assert (beside.status_code, refused.status_code, refused.headers["Retry-After"]) == (200, 503, "5")
    assert accepted.status_code == 200
    assert len(accepted.get_json()["items"]) == len(json.loads(heavy)["entries"])
    assert accepted.get_json()["errors"] == ["none.json must contain a JSON object."]


@pytest.mark.parametrize(
    ("few", "many"),
    [
        ([minimal_entry("One")] * 10, [minimal_entry("One")] * 11),
        ([_with_objects("One", 250)] * 2, [_with_objects("One", 250), _with_objects("Two", 251)]),
    ],
    ids=["entries", "objects"],
)
def test_a_small_upload_goes_on_beside_a_long_one_unless_it_holds_much(mds_fixture_snapshot, client, monkeypatch, few, many):
    monkeypatch.setattr(mds_routes, "_UPLOAD_WAIT_SECONDS", 0)
    few, many = {"entries": few}, {"entries": many}
    assert max(len(json.dumps(content)) for content in (few, many)) < 60 * 1024

    with _taken(mds_routes._UPLOADS_READ, 1), _taken(mds_routes._MEDIUM_UPLOADS, 6):
        beside = _posted(client, ("few.json", json.dumps(few).encode()))
        refused = _posted(client, ("many.json", json.dumps(many).encode()))

    assert (beside.status_code, len(beside.get_json()["items"])) == (200, len(few["entries"]))
    assert (refused.status_code, refused.headers["Retry-After"]) == (503, "5")
    assert refused.get_json() == {"error": "The server is reading other metadata uploads: try again in a few seconds."}
    assert len(client.get("/api/mds/metadata/custom").get_json()["items"]) == len(few["entries"])
    assert _posted(client, ("many.json", json.dumps(many).encode())).status_code == 200
