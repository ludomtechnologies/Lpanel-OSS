from collections import OrderedDict
from collections.abc import Iterator
from contextlib import contextmanager
from hmac import digest
from math import ceil
from secrets import token_bytes
from threading import BoundedSemaphore, Lock
from time import monotonic

from lpanel.services import auth, client_budgets

# The request gate permits at most two requests from one hosting account.
# Cold credentials across all accounts use at most two WebDAV-only hash slots.
_hash_slots = BoundedSemaphore(2)
CACHE_TTL = 15
CACHE_LIMIT = 1024
BUCKET_LIMIT = 8192
_key = token_bytes(32)
_cache_lock = Lock()
_cache: OrderedDict[bytes, tuple[int, str, float]] = OrderedDict()


@contextmanager
def hash_slot(*, wait: float) -> Iterator[None]:
    if not _hash_slots.acquire(timeout=wait):
        raise auth.PasswordHashBusy
    try:
        yield
    finally:
        _hash_slots.release()


def proof(account_id: int, site_id: int, name: str, epoch: str, password: str) -> bytes:
    message = f"{account_id}\0{site_id}\0{name}\0{epoch}\0{password}"
    return digest(_key, message.encode(), "sha256")


def cached(proof: bytes) -> bool:
    with _cache_lock:
        entry = _cache.get(proof)
        if entry is not None and entry[2] > monotonic():
            return True
        _cache.pop(proof, None)
        return False


def remember(proof: bytes, account_id: int, name: str) -> None:
    with _cache_lock:
        _cache[proof] = (account_id, name, monotonic() + CACHE_TTL)
        _cache.move_to_end(proof)
        if len(_cache) > CACHE_LIMIT:
            _cache.popitem(last=False)


def invalidate(account_id: int, name: str | None = None) -> None:
    with _cache_lock:
        for proof, (owner, login, _) in list(_cache.items()):
            if owner == account_id and (name is None or login == name):
                del _cache[proof]


class Budget:
    def __init__(self, burst: int, per_second: int) -> None:
        self.burst = burst
        self.per_second = per_second
        self._lock = Lock()
        self._buckets: OrderedDict[str, tuple[float, float]] = OrderedDict()

    def charge(self, subject: str) -> None:
        with self._lock:
            now = monotonic()
            refill_time = self.burst / self.per_second
            while self._buckets:
                oldest, (_, updated) = next(iter(self._buckets.items()))
                if now - updated < refill_time:
                    break
                del self._buckets[oldest]

            tokens, updated = self._buckets.get(subject, (float(self.burst), now))
            tokens = min(self.burst, tokens + (now - updated) * self.per_second)
            if tokens < 1:
                self._reject(ceil((1 - tokens) / self.per_second))
            if subject not in self._buckets and len(self._buckets) >= BUCKET_LIMIT:
                # Keep active budgets intact when sources churn through IPs.
                _, oldest_update = next(iter(self._buckets.values()))
                self._reject(ceil(oldest_update + refill_time - now))
            self._buckets[subject] = (tokens - 1, now)
            self._buckets.move_to_end(subject)

    @staticmethod
    def _reject(seconds: int) -> None:
        raise client_budgets.RateLimited(
            "WebDAV authentication limit reached.", seconds
        )


account_budget = Budget(burst=120, per_second=10)
source_budget = Budget(burst=240, per_second=20)


def charge_source(ip: str) -> None:
    source_budget.charge(auth.ip_bucket(ip))
