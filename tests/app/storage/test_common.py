"""Tests of common behavior."""

from __future__ import annotations

import contextlib
import os
import threading

import pytest

from server.app.storage import cloud as storage_cloud
from server.app.storage import common as storage_common


def test_normalise_session_identifier_rejects_path_separators(monkeypatch):
    assert storage_common.normalise_session_id("session/abc") is None

    monkeypatch.setattr(os, "altsep", "\\")
    assert storage_common.normalise_session_id("session\\abc") is None


def test_normalise_session_identifier_accepts_clean_value_and_rejects_invalid_shapes():
    assert (
        storage_common.normalise_session_id(
            "550e8400-e29b-41d4-a716-446655440000"
        )
        == "550e8400-e29b-41d4-a716-446655440000"
    )
    assert storage_common.normalise_session_id("  session-1  ") == "session-1"
    assert storage_common.normalise_session_id("   ") is None
    assert storage_common.normalise_session_id(".hidden") is None
    assert storage_common.normalise_session_id(123) is None


def test_using_gcs_depends_on_flag_and_bucket(monkeypatch):
    monkeypatch.setattr(storage_cloud, "gcs_enabled", lambda: True)
    monkeypatch.setenv("FIDO_SERVER_GCS_BUCKET", "bucket-a")
    assert storage_common.using_gcs() is True

    monkeypatch.delenv("FIDO_SERVER_GCS_BUCKET", raising=False)
    assert storage_common.using_gcs() is False


def test_a_write_that_fails_leaves_the_file_as_it_was_and_no_temporary_file(tmp_path, monkeypatch):
    target = tmp_path / "record.json"
    target.write_bytes(b"before")

    def _disk_full(_source, _destination):
        raise OSError("no space left on device")

    monkeypatch.setattr(storage_common.os, "replace", _disk_full)
    with pytest.raises(OSError, match="no space left"):
        storage_common.replace_file(str(target), b"after")

    assert target.read_bytes() == b"before"
    assert sorted(path.name for path in tmp_path.iterdir()) == ["record.json"]


def test_resolve_contained_path_rejects_a_symlink_escape(local_store):
    """Containment is checked after symlink resolution, not just lexically."""

    root = local_store.root
    outside = local_store.tmp_path / "outside"
    outside.mkdir()
    (root / "escape").symlink_to(outside, target_is_directory=True)

    with pytest.raises(ValueError):
        storage_common.resolve_contained_path(str(root), "escape", "loot")
    # The lexical check, before any symlink is looked at.
    with pytest.raises(ValueError):
        storage_common.resolve_contained_path(str(root), "..", "loot")


def test_assert_contained_blob_name_rejects_escapes():

    with pytest.raises(ValueError):
        storage_common.assert_contained_blob_name("user-data/../loot", prefix="user-data")
    with pytest.raises(ValueError):
        storage_common.assert_contained_blob_name("elsewhere/loot", prefix="user-data")
    with pytest.raises(ValueError):
        storage_common.assert_contained_blob_name("user-data//loot", prefix="user-data")
    for name in ("", None, "user-data/a\x00b", "user-data/a\\b"):
        with pytest.raises(ValueError):
            storage_common.assert_contained_blob_name(name, prefix="user-data")

    assert (
        storage_common.assert_contained_blob_name("user-data/ok", prefix="user-data")
        == "user-data/ok"
    )


@pytest.mark.parametrize(
    ("size", "said"),
    [(256 * 1024 * 1024, "256 MiB"), (1024 * 1024, "1 MiB"), (2048, "2,048 bytes"), (3 * 1024 * 1024 + 1, "3,145,729 bytes")],
)
def test_a_size_is_said_in_mib_when_it_is_a_whole_number_of_them(size, said):
    assert storage_common.describe_size(size) == said


def test_calls_made_several_at_a_time_give_their_results_in_the_items_order():
    running, most, lock = 0, 0, threading.Lock()
    together = threading.Barrier(storage_common.CALLS_AT_A_TIME, timeout=10)

    def _call(item):
        nonlocal running, most
        with lock:
            running += 1
            most = max(most, running)
        together.wait()
        with lock:
            running -= 1
        return item * 2

    items = range(storage_common.CALLS_AT_A_TIME * 20)

    with storage_common.calls_in_order(_call, items) as results:
        assert list(results) == [item * 2 for item in items]
    assert most == storage_common.CALLS_AT_A_TIME


def test_one_call_gets_its_turn_beside_many_whose_results_nobody_takes():
    with storage_common.calls_in_order(lambda item: item, range(1_000)) as many:
        next(many)
        with storage_common.calls_in_order(lambda item: item, ["one"]) as one:
            assert list(one) == ["one"]


def test_requests_that_ask_at_once_share_how_many_calls_are_handed_over():
    handed_over = [0] * 6

    def _items(request):
        while True:
            handed_over[request] += 1
            yield request

    with contextlib.ExitStack() as requests:
        results = [requests.enter_context(storage_common.calls_in_order(lambda item: item, _items(request))) for request in range(6)]
        for _ in range(5):
            assert [next(result) for result in results] == list(range(6))
        # Each holds two at most, the one taken among them, so a seventh's first call waits for few.
        assert handed_over == [6] * 6

    with storage_common.calls_in_order(lambda item: item, _items(0)) as alone:
        handed_over[0] = 0
        next(alone)
        assert handed_over[0] >= 2 * storage_common.CALLS_AT_A_TIME


def test_calls_given_up_are_over_once_those_begun_have_ended(monkeypatch):
    began, ended, gate, wait = threading.Semaphore(0), [], threading.Event(), storage_common.wait

    def _call(item):
        began.release()
        assert item == 0 or gate.wait(10)
        ended.append(item)

    with storage_common.calls_in_order(_call, range(1_000)) as results:
        next(results)
        assert all(began.acquire(timeout=10) for _ in range(1 + storage_common.CALLS_AT_A_TIME))
        # Those begun go on only once the others are given up.
        monkeypatch.setattr(storage_common, "wait", lambda calls: gate.set() or wait(calls))

    assert sorted(ended) == list(range(1 + storage_common.CALLS_AT_A_TIME))
    # Nor does what is left of the results ask for more.
    assert list(results) == []


def test_the_first_call_to_fail_in_the_items_order_raises_and_most_are_not_made():
    made, later_failed = [], threading.Event()

    def _call(item):
        made.append(item)
        if item == 3:
            assert later_failed.wait(10)
        if item == 5:
            later_failed.set()
        if item in (3, 5):
            raise OSError(f"item {item}")
        return item

    with storage_common.calls_in_order(_call, range(10_000)) as results:
        assert [next(results) for _ in range(3)] == [0, 1, 2]
        with pytest.raises(OSError, match="item 3"):
            next(results)
    assert len(made) < 1_000
