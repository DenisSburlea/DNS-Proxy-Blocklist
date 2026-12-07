import threading
from types import SimpleNamespace

from dnslib import RCODE, RR, A, DNSRecord

import cache
import config


def setup_function():
    cache.clear()


def fake_clock(monkeypatch):
    clock = SimpleNamespace(now=1000.0)
    clock.monotonic = lambda: clock.now
    monkeypatch.setattr(cache, "time", clock)
    return clock


def make_response(ttl, rcode=RCODE.NOERROR):
    reply = DNSRecord.question("ok.test").reply()
    reply.header.rcode = rcode
    if rcode == RCODE.NOERROR:
        reply.add_answer(RR("ok.test", rdata=A("1.2.3.4"), ttl=ttl))
    return reply.pack()


def test_put_then_get():
    cache.put("a.test", "A", b"data", ttl=10)
    assert cache.get("a.test", "A") == b"data"


def test_miss_returns_none():
    assert cache.get("nu-exista.test", "A") is None


def test_qtype_is_part_of_the_key():
    cache.put("a.test", "A", b"data", ttl=10)
    assert cache.get("a.test", "AAAA") is None


def test_entry_expires(monkeypatch):
    clock = fake_clock(monkeypatch)
    cache.put("a.test", "A", b"data", ttl=10)
    clock.now += 9
    assert cache.get("a.test", "A") == b"data"
    clock.now += 2
    assert cache.get("a.test", "A") is None


def test_ttl_is_capped(monkeypatch):
    clock = fake_clock(monkeypatch)
    monkeypatch.setattr(config, "CACHE_MAX_TTL", 5)
    cache.put("a.test", "A", b"data", ttl=1000)
    clock.now += 6
    assert cache.get("a.test", "A") is None


def test_zero_ttl_is_not_cached():
    assert cache.put("a.test", "A", b"data", ttl=0) is False
    assert cache.get("a.test", "A") is None


def test_ttl_is_read_from_response(monkeypatch):
    clock = fake_clock(monkeypatch)
    assert cache.put("ok.test", "A", make_response(30)) is True
    clock.now += 29
    assert cache.get("ok.test", "A") is not None
    clock.now += 2
    assert cache.get("ok.test", "A") is None


def test_error_responses_are_not_cached():
    response = make_response(0, RCODE.NXDOMAIN)
    assert cache.put("x.test", "A", response) is False


def test_cache_is_bounded(monkeypatch):
    monkeypatch.setattr(config, "CACHE_MAX_ENTRIES", 2)
    cache.put("a.test", "A", b"1", ttl=60)
    cache.put("b.test", "A", b"2", ttl=60)
    cache.put("c.test", "A", b"3", ttl=60)
    assert cache.size() == 2
    assert cache.get("a.test", "A") is None
    assert cache.get("c.test", "A") == b"3"


def test_concurrent_access_is_safe(monkeypatch):
    monkeypatch.setattr(config, "CACHE_MAX_ENTRIES", 50)
    errors = []

    def worker(n):
        try:
            for i in range(500):
                cache.put(f"d{n}-{i % 80}.test", "A", b"x", ttl=60)
                cache.get(f"d{n}-{(i + 1) % 80}.test", "A")
        except Exception as e:  # noqa: BLE001
            errors.append(e)

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert cache.size() <= 50
