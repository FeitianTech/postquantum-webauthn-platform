"""gunicorn.conf.py's worker: a client that stalls gives its thread back.

The conf builds on two things gunicorn does not document: its worker hands each connection to
``ThreadWorker.handle``, and reads and answers the client through ``conn.sock``. Real gunicorn runs here, so a
version that no longer does either fails these tests.
"""
from __future__ import annotations

import importlib.util
import itertools
import os
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import pytest
from gunicorn.config import Config
from gunicorn.workers.gthread import TConn

_CONF = Path(__file__).resolve().parents[3] / "gunicorn.conf.py"

# The conf as it is, but for a short patience, two threads and no app to warm up.
_SHORT_CONF = f"""
import importlib.util
spec = importlib.util.spec_from_file_location("site_conf", {str(_CONF)!r})
site_conf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(site_conf)
site_conf.STALL_SECONDS = 1
globals().update({{k: v for k, v in vars(site_conf).items() if not k.startswith("__")}})
threads = 2


def post_worker_init(worker):
    pass
"""

# Reads the body of a POST, and of nothing else; a client that left is a 400, as Werkzeug makes it.
_APP = """
import os


def app(environ, start_response):
    status, body = "200 OK", b""
    if environ["PATH_INFO"] == "/file":
        start_response(status, [("Content-Length", str(os.path.getsize("large")))])
        return environ["wsgi.file_wrapper"](open("large", "rb"))
    if environ["PATH_INFO"] == "/large":
        body = bytes(8_000_000)
    if environ["REQUEST_METHOD"] == "POST":
        try:
            body = environ["wsgi.input"].read()
        except OSError:
            status = "400 Bad Request"
    start_response(status, [("Content-Length", str(len(body)))])
    return [body]
"""


def _load_conf():
    spec = importlib.util.spec_from_file_location("site_conf", _CONF)
    conf = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(conf)
    return conf


def _connect(path: str) -> socket.socket:
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.connect(path)
    return client


@pytest.fixture(scope="module")
def gunicorn_socket():
    # macOS limits unix socket paths to 104 bytes; pytest's tmp_path can be longer.
    directory = Path(tempfile.mkdtemp(prefix="gunicorn-", dir="/tmp" if os.path.isdir("/tmp") else None))
    (directory / "conf.py").write_text(_SHORT_CONF)
    (directory / "stall_app.py").write_text(_APP)
    (directory / "large").write_bytes(bytes(8_000_000))
    path = str(directory / "g.sock")
    process = subprocess.Popen(
        [sys.executable, "-m", "gunicorn", "-c", "conf.py", "--bind", f"unix:{path}", "stall_app:app"],
        cwd=directory,
    )
    try:
        deadline = time.monotonic() + 60
        while True:
            assert process.poll() is None and time.monotonic() < deadline, "gunicorn did not start serving"
            try:
                _connect(path).close()
                break
            except OSError:
                time.sleep(0.1)
        yield path
    finally:
        process.terminate()
        process.wait(timeout=30)
        shutil.rmtree(directory, ignore_errors=True)


@pytest.mark.parametrize(
    ("request_start", "trickle"),
    [
        pytest.param(b"POST / HTTP/1.1\r\nContent-Length: 100000\r\n\r\n", b"", id="silent body"),
        pytest.param(b"POST / HTTP/1.1\r\nContent-Length: 100000\r\n\r\n", b"x", id="trickled body"),
        pytest.param(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n", b"1\r\nx\r\n", id="endless chunks"),
        pytest.param(b"GET / HTTP/1.1\r\nX-Endless: ", b"x", id="endless headers"),
        pytest.param(b"GET / HTTP/1.1\r\nContent-Length: 100000\r\n\r\n", b"x", id="a body the app leaves unread"),
        pytest.param(b"GET /large HTTP/1.1\r\n\r\n", b"", id="an answer never read"),
        pytest.param(b"GET /file HTTP/1.1\r\n\r\n", b"", id="a file never read"),
    ],
)
def test_clients_that_stall_on_every_thread_do_not_keep_others_out(gunicorn_socket, request_start, trickle):
    stalled = [_connect(gunicorn_socket) for _ in range(2)]
    try:
        for client in stalled:
            client.sendall(request_start)
        with _connect(gunicorn_socket) as visitor:
            visitor.sendall(b"GET / HTTP/1.1\r\n\r\n")
            # Never answered without the conf's worker: the minute is for a slow machine.
            deadline = time.monotonic() + 60
            while not select.select([visitor], [], [], 0.1)[0]:
                assert time.monotonic() < deadline, "the stalled clients still hold the threads"
                for client in stalled:
                    try:
                        client.sendall(trickle)
                    except OSError:
                        pass  # Let go already.
            assert visitor.recv(4096).startswith(b"HTTP/1.1 200 OK")
    finally:
        for client in stalled:
            client.close()


@pytest.mark.parametrize("framing", [b"Content-Length: 100000", b"Transfer-Encoding: chunked"])
def test_what_follows_a_stalled_body_is_not_read_as_a_request(gunicorn_socket, framing):
    with _connect(gunicorn_socket) as client:
        client.settimeout(60)
        client.sendall(b"POST / HTTP/1.1\r\n" + framing + b"\r\n\r\n")
        assert client.recv(4096).startswith(b"HTTP/1.1 400")
        try:
            client.sendall(b"GET / HTTP/1.1\r\n\r\n")
            after = client.recv(4096)
        except ConnectionError:
            after = b""
        assert after == b""


def test_a_body_that_arrives_in_pieces_is_read_whole(gunicorn_socket):
    with _connect(gunicorn_socket) as client:
        client.sendall(b"POST / HTTP/1.1\r\nConnection: close\r\nContent-Length: 6\r\n\r\nabc")
        client.sendall(b"def")
        assert b"".join(iter(lambda: client.recv(4096), b"")).endswith(b"\r\n\r\nabcdef")


def _accepted(conf):
    """The conf's worker with one connection accepted, and the client's end of it."""

    def app(environ, start_response):
        start_response("204 No Content", [])
        return []

    cfg = Config()
    log = SimpleNamespace(access=lambda *_: None, debug=lambda *_: None)
    worker = conf.PatientWorker(0, 0, [], None, 0, cfg, log)
    worker.wsgi = app
    worker.nr_conns = 1
    server, client = socket.socketpair()
    return worker, TConn(cfg, server, ("127.0.0.1", 1), ("127.0.0.1", 2)), client


def test_a_connection_left_open_after_its_last_answer_is_closed_off_the_main_loop():
    conf = _load_conf()
    conf.STALL_SECONDS = 0.05
    worker, conn, client = _accepted(conf)
    with client:
        client.sendall(b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n")
        outcome = worker.handle(conn)  # What a thread runs.
        assert conn.sock.fileno() == -1

        done = Future()
        done.set_result(outcome)
        worker.finish_request(conn, done)  # What the main loop runs, and counts.
        assert worker.nr_conns == 0
        assert client.recv(4096).startswith(b"HTTP/1.1 204")


def test_a_slow_request_leaves_the_next_on_its_connection_the_whole_patience():
    worker, conn, client = _accepted(_load_conf())
    with client:
        client.sendall(b"GET / HTTP/1.1\r\n\r\n")
        assert worker.handle(conn) is True
        conn.sock.patience = 1
        client.sendall(b"GET / HTTP/1.1\r\n\r\n")
        assert worker.handle(conn) is True
        assert conn.sock.patience > 10
        conn.close()


def _reads(conf, sizes, seconds_each):
    """A PatientSocket that has read pieces of ``sizes``, each after ``seconds_each`` by its clock."""

    clock = itertools.count(0, seconds_each)
    conf.time = SimpleNamespace(monotonic=lambda: next(clock))
    server, client = socket.socketpair()
    patient = conf.PatientSocket(server.family, server.type, server.proto, fileno=server.detach())
    patient.patience = conf.STALL_SECONDS
    for size in sizes:
        client.sendall(b"x" * size)
        assert len(patient.recv(8192)) == size
    return patient, client


def test_a_reader_that_pauses_gets_its_answer_whole():
    conf = _load_conf()
    conf.STALL_SECONDS = 2
    answer = bytes(range(256)) * 20_000
    server, client = socket.socketpair()
    patient = conf.PatientSocket(server.family, server.type, server.proto, fileno=server.detach())
    with ThreadPoolExecutor(1) as pool, client:
        writing = pool.submit(patient.sendall, answer)
        writing.add_done_callback(lambda _: patient.close())
        pieces = []
        for _ in range(6):  # Longer in all than the patience, each pause well within it.
            time.sleep(0.5)
            pieces.append(client.recv(256 * 1024))
        pieces.extend(iter(lambda: client.recv(256 * 1024), b""))
        assert writing.result() is None
    assert b"".join(pieces) == answer


def test_an_interim_answer_nobody_reads_ends_too():
    conf = _load_conf()
    conf.STALL_SECONDS = 0.05
    server, client = socket.socketpair()
    with client, conf.PatientSocket(server.family, server.type, server.proto, fileno=server.detach()) as patient:
        patient.settimeout(30)
        with pytest.raises(ConnectionResetError):
            while True:  # gunicorn sends "100 Continue" with send.
                patient.send(b"HTTP/1.1 100 Continue\r\n\r\n")
        assert patient.stalled
        assert patient.gettimeout() == 30  # What gunicorn does next with the socket waits as it did.


def test_a_steady_client_is_never_cut_off():
    conf = _load_conf()
    patient, client = _reads(conf, [4096] * 400, 4096 / conf.STEADY_BYTES_PER_SECOND)
    with patient, client:
        assert patient.patience == conf.STALL_SECONDS


def test_what_a_client_sent_fast_does_not_lengthen_a_later_stall():
    conf = _load_conf()
    patient, client = _reads(conf, [8192] * 100, 0)
    with patient, client:
        assert patient.patience == conf.STALL_SECONDS


def test_a_trickling_client_is_cut_off_as_one_that_left():
    conf = _load_conf()
    patient, client = _reads(conf, [1] * (conf.STALL_SECONDS + 1), 1)
    patient.settimeout(30)  # So that a read without the limit fails too, and does not hang.
    with patient, client, pytest.raises(ConnectionResetError):
        patient.recv(8192)


def test_gunicorns_own_shorter_limit_holds():
    conf = _load_conf()
    server, client = socket.socketpair()
    with client, conf.PatientSocket(server.family, server.type, server.proto, fileno=server.detach()) as patient:
        patient.patience = conf.STALL_SECONDS
        patient.settimeout(0.05)  # As it does while it closes a connection left open.
        with pytest.raises(ConnectionResetError):
            patient.recv(8192)
        assert patient.patience > conf.STALL_SECONDS / 2
        assert patient.gettimeout() == 0.05
