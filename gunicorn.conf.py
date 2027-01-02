"""Gunicorn settings for the Cloud Run container."""

import errno
import os
import select
import socket
import time

from gunicorn.workers.gthread import ThreadWorker

bind = f"0.0.0.0:{os.environ.get('PORT', '8080')}"

# One process keeps a single copy of the in-memory MDS caches; threads let one
# instance serve a whole page load (HTML plus its static assets) concurrently.
workers = 1
threads = int(os.environ.get("GUNICORN_THREADS", "16"))

# A client that stalls holds the thread that reads from it, and gunicorn waits for one
# without end. Here each request waits this long for its client, its headers, its body
# and the closing together, and a second more for every 16 KiB that arrived: a client
# as fast as that is never cut off, and one that stops is let go within this time. An
# answer taken slowly, or not at all, still waits until Cloud Run ends the request.
STALL_SECONDS = 20
STEADY_BYTES_PER_SECOND = 16 * 1024

# Cloud Run enforces the request timeout.
timeout = 0
graceful_timeout = 8
keepalive = 5
loglevel = os.environ.get("GUNICORN_LOG_LEVEL", "warning")

# No control socket (gunicorn 25.1+, for gunicornc), which nothing here uses: it
# would be made under $HOME, and the image's user has none.
control_socket_disable = True


class PatientSocket(socket.socket):
    """A client's socket that waits to read from it only as long as its patience lasts."""

    stalled = False

    def recv(self, size, flags=0):
        started = time.monotonic()
        timeout = self.gettimeout()
        readable = select.poll()
        readable.register(self, select.POLLIN)
        # gunicorn sets shorter limits of its own, in seconds; poll's is in milliseconds.
        arrived = readable.poll(1000 * (self.patience if timeout is None else min(timeout, self.patience)))
        data = super().recv(size, flags) if arrived else b""
        left = self.patience - (time.monotonic() - started) + len(data) / STEADY_BYTES_PER_SECOND
        self.patience = min(max(left, 0), STALL_SECONDS)
        if not arrived:
            # What gunicorn and the app already take quietly, as a client that left.
            self.stalled = True
            raise ConnectionResetError(errno.ECONNRESET, "The client stalled")
        return data


class PatientWorker(ThreadWorker):
    """gunicorn's threaded worker, whose threads wait for a client only so long."""

    def handle(self, conn):
        if not isinstance(conn.sock, PatientSocket):
            sock = conn.sock
            conn.sock = PatientSocket(sock.family, sock.type, sock.proto, fileno=sock.detach())
        conn.sock.patience = STALL_SECONDS
        outcome = super().handle(conn)
        if conn.sock.stalled:
            # What comes after half a request is not another one, though gunicorn may keep
            # the connection: a chunked body that failed once reads as ended.
            outcome = False
        if not outcome:
            # gunicorn closes a connection on its one main loop, waiting up to 2 s for the
            # client to close its side: nobody is served meanwhile. It is closed here instead.
            conn.close(graceful=True)
            conn.close = lambda graceful=False: None
        return outcome


worker_class = PatientWorker


def post_worker_init(worker):
    from server.app.startup import start_background_warmup

    start_background_warmup()
