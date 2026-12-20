"""Replay protection (contract J): ``nonce.check(store, nonce, ttl)``. Standard library only.

The store needs one atomic method, ``set_if_absent(key, ttl_seconds) -> bool`` (True when the key was new): Redis
``SET key 1 NX EX ttl`` is exactly that. ``MemoryStore`` is bounded and expires entries.
"""
import threading
import time

__all__ = ["check", "MemoryStore"]

_MIN_LEN, _MAX_LEN = 8, 256


class MemoryStore(object):
    def __init__(self, max_entries=100000, clock=time.time):
        self._d = {}
        self._lock = threading.Lock()
        self.max_entries = max_entries
        self._clock = clock

    def set_if_absent(self, key, ttl):
        now = self._clock()
        with self._lock:
            exp = self._d.get(key)
            if exp is not None and exp > now:
                return False
            if len(self._d) >= self.max_entries:
                for k in [k for k, e in self._d.items() if e <= now]:
                    del self._d[k]
                if len(self._d) >= self.max_entries:
                    # refuse to forget live nonces: report a replay rather than allow one (fail closed)
                    return False
            self._d[key] = now + ttl
            return True


def check(store, nonce, ttl=300, namespace="lof:nonce:"):
    """True the first time ``nonce`` is seen within ``ttl`` seconds, False for a replay or an unusable nonce."""
    if not isinstance(nonce, str) or not (_MIN_LEN <= len(nonce) <= _MAX_LEN):
        return False
    if not isinstance(ttl, int) or isinstance(ttl, bool) or ttl <= 0:
        raise ValueError("ttl must be a positive number of seconds")
    return bool(store.set_if_absent(namespace + nonce, ttl))
