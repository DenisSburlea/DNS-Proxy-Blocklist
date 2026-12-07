"""Cache cu TTL pentru răspunsurile DNS."""

import threading
import time

from dnslib import RCODE, DNSRecord

import config

_cache = {}
_lock = threading.RLock()  # (domeniu, tip) -> (moment_expirare, răspuns)


def _min_ttl(response):
    """Cel mai mic TTL din răspuns, sau None dacă nu merită păstrat."""
    try:
        record = DNSRecord.parse(response)
    except Exception:  # noqa: BLE001
        return None
    if record.header.rcode != RCODE.NOERROR or not record.rr:
        return None
    return min(rr.ttl for rr in record.rr)


def _evict():
    """Face loc: întâi scoate ce a expirat, apoi cele mai vechi intrări."""
    now = time.monotonic()
    for key in [k for k, (expires, _) in _cache.items() if now >= expires]:
        del _cache[key]
    while len(_cache) >= config.CACHE_MAX_ENTRIES:
        del _cache[next(iter(_cache))]


def put(domain, qtype, response, ttl=None):
    """Salvează un răspuns. Întoarce True dacă a fost păstrat."""
    if ttl is None:
        ttl = _min_ttl(response)
    if not ttl or ttl <= 0:
        return False
    ttl = min(ttl, config.CACHE_MAX_TTL)
    with _lock:
        if len(_cache) >= config.CACHE_MAX_ENTRIES:
            _evict()
        _cache[(domain, qtype)] = (time.monotonic() + ttl, response)
    return True


def get(domain, qtype):
    """Întoarce răspunsul salvat (bytes) sau None dacă lipsește sau a expirat."""
    with _lock:
        entry = _cache.get((domain, qtype))
        if entry is None:
            return None
        expires, response = entry
        if time.monotonic() >= expires:
            del _cache[(domain, qtype)]
            return None
        return response


def clear():
    with _lock:
        _cache.clear()


def size():
    with _lock:
        return len(_cache)
