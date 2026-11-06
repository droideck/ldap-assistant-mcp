"""One bounded queue and one exclusively owned append-only local file."""

from __future__ import annotations

import fcntl
import logging
import os
import queue
import stat
import threading
from dataclasses import dataclass, field

from .events import Event

logger = logging.getLogger(__name__)


@dataclass
class Receipt:
    done: threading.Event = field(default_factory=threading.Event)
    written: bool = False


class JsonlWriter:
    def __init__(self, path: str, max_bytes: int, queue_size: int = 1024):
        self._path = path
        self._max_bytes = max_bytes
        self._queue: queue.Queue = queue.Queue(maxsize=queue_size)
        self._lock = threading.RLock()
        self._closing = threading.Event()
        self._thread: threading.Thread | None = None
        self._fd: int | None = None
        self._size = 0
        self._can_write = True
        self._final_event = None
        self.reason = None
        self.dropped = 0

    def fail(self, reason):
        with self._lock:
            if reason in ('write_failed', 'file_full'):
                self._can_write = False
            if self.reason is None:
                self.reason = reason
                # Fixed vocabulary only: never log a filename or exception.
                logger.warning('metrics_collection_disabled reason=%s', reason)

    def start(self):
        try:
            fd = os.open(self._path, os.O_WRONLY | os.O_APPEND | os.O_CREAT |
                         os.O_NONBLOCK | os.O_NOFOLLOW, 0o600)
        except OSError:
            self.fail('open_failed')
            return
        try:
            st = os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or
                    stat.S_IMODE(st.st_mode) & 0o077 or st.st_nlink != 1):
                self.fail('unsafe_file')
                return
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                self.fail('writer_conflict')
                return
            self._size = st.st_size
            if self._size >= self._max_bytes:
                self.fail('file_full')
                return
            self._fd = fd
            # Separate a previous crash's torn tail without reading its content.
            if self._size:
                if os.write(fd, b'\n') != 1:
                    raise OSError()
                self._size += 1
            self._thread = threading.Thread(target=self._run, name='ldap-metrics-writer', daemon=True)
            self._thread.start()
        except Exception:
            self.fail('open_failed')
            self._fd = None
        finally:
            if self._fd != fd:
                os.close(fd)

    def submit(self, event: Event) -> Receipt:
        receipt = Receipt()
        data = (event.model_dump_json() + '\n').encode('utf-8')
        with self._lock:
            if self.reason or self._closing.is_set() or self._thread is None:
                self.dropped += 1
                receipt.done.set()
                return receipt
            try:
                self._queue.put_nowait((data, receipt))
            except queue.Full:
                self.dropped += 1
                self.fail('queue_full')
                receipt.done.set()
        return receipt

    def _write(self, data):
        if self._size + len(data) > self._max_bytes:
            self.fail('file_full')
            return False
        # A partial OS write leaves a malformed record, which the importer flags.
        written = os.write(self._fd, data)
        self._size += written
        if written != len(data):
            self.fail('write_failed')
            return False
        return True

    def _run(self):
        try:
            while not self._closing.is_set() or not self._queue.empty():
                try:
                    data, receipt = self._queue.get(timeout=0.05)
                except queue.Empty:
                    continue
                try:
                    # Drain accepted events after queue exhaustion, but do not
                    # append behind a partial/failed write or a full file.
                    if self._can_write:
                        receipt.written = self._write(data)
                    if not receipt.written:
                        with self._lock:
                            self.dropped += 1
                except Exception:
                    with self._lock:
                        self.dropped += 1
                    self.fail('write_failed')
                finally:
                    receipt.done.set()
                    self._queue.task_done()
            if self._can_write and self._final_event:
                try:
                    self._write((self._final_event().model_dump_json() + '\n').encode())
                except Exception:
                    self.fail('write_failed')
        finally:
            if self._fd is not None:
                os.close(self._fd)
                self._fd = None

    def close(self, final_event=None):
        self._final_event = final_event
        self._closing.set()
        if self._thread:
            self._thread.join(timeout=2)
            if self._thread.is_alive():
                self.fail('shutdown_timeout')

    def status(self):
        return {'state': 'degraded' if self.reason else ('stopped' if self._closing.is_set() else 'active'),
                'reason': self.reason, 'dropped_events': self.dropped}
