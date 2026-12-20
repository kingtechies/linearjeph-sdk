"""Bounded background queue that reports guard events in batches. Never blocks a request and never raises into one."""
import logging
import queue
import threading

__all__ = ["EventQueue"]

log = logging.getLogger("linearjeph.lof")
_STOP = object()


class EventQueue(object):
    """``put`` is non-blocking: when the queue is full the event is dropped and counted (``dropped``). One daemon thread
    sends batches of up to ``batch_size`` events via ``send(batch)``, waiting at most ``flush_s`` seconds to fill one."""

    def __init__(self, send, max_size=1000, batch_size=100, flush_s=2.0):
        self._send = send
        self._q = queue.Queue(maxsize=max_size)
        self.batch_size = batch_size
        self.flush_s = flush_s
        self.dropped = 0
        self.sent = 0
        self.failed = 0
        self._thread = None
        self._lock = threading.Lock()
        self._closed = False

    def _start(self):
        with self._lock:
            if self._thread is None and not self._closed:
                self._thread = threading.Thread(target=self._run, name="lof-events", daemon=True)
                self._thread.start()

    def put(self, event):
        if self._closed:
            return False
        self._start()
        try:
            self._q.put_nowait(event)
            return True
        except queue.Full:
            self.dropped += 1
            return False

    def _run(self):
        while True:
            item = self._q.get()
            if item is _STOP:
                self._q.task_done()
                return
            batch, stop = [item], False
            while len(batch) < self.batch_size:
                try:
                    nxt = self._q.get(timeout=self.flush_s if len(batch) == 1 and self.flush_s else 0.0)
                except queue.Empty:
                    break
                if nxt is _STOP:
                    stop = True
                    self._q.task_done()
                    break
                batch.append(nxt)
            try:
                self._send(batch)
                self.sent += len(batch)
            except Exception as exc:  # reporting must never break the app
                self.failed += len(batch)
                log.warning("LOF event batch not delivered (%s)", exc.__class__.__name__)
            finally:
                for _ in batch:
                    self._q.task_done()
            if stop:
                return

    def flush(self, timeout=5.0):
        """Wait until everything queued so far has been sent (or ``timeout``). Returns True when drained."""
        if self._thread is None:
            return self._q.empty()
        done = threading.Event()

        def waiter():
            self._q.join()
            done.set()
        threading.Thread(target=waiter, daemon=True).start()
        return done.wait(timeout)

    def close(self, timeout=5.0):
        self.flush(timeout)
        self._closed = True
        try:
            self._q.put_nowait(_STOP)
        except queue.Full:
            pass
