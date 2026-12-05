import threading
from types import SimpleNamespace

import pytest

import config
import security


def setup_function():
    security.reset()

def fake_clock(monkeypatch):
    clock = SimpleNamespace(now=1000.0)
    clock.monotonic = lambda: clock.now
    monkeypatch.setattr(security, "time", clock)
    return clock

def test_client_is_limited(monkeypatch):
    fake_clock(monkeypatch)
    monkeypatch.setattr(config, "RATE_LIMIT", 3)
    results = [security.allow_client("1.1.1.1") for _ in range(4)]
    assert results == [True, True, True, False]

def test_limit_expires_after_window(monkeypatch):
    clock = fake_clock(monkeypatch)
    monkeypatch.setattr(config, "RATE_LIMIT", 2)
    security.allow_client("1.1.1.1")
    security.allow_client("1.1.1.1")
    assert security.allow_client("1.1.1.1") is False
    clock.now += security.WINDOW + 1
    assert security.allow_client("1.1.1.1") is True

def test_clients_are_independent(monkeypatch):
    fake_clock(monkeypatch)
    monkeypatch.setattr(config, "RATE_LIMIT", 1)
    assert security.allow_client("1.1.1.1") is True
    assert security.allow_client("1.1.1.1") is False
    assert security.allow_client("2.2.2.2") is True

def test_old_clients_are_cleaned_up(monkeypatch):
    clock = fake_clock(monkeypatch)
    monkeypatch.setattr(security, "MAX_CLIENTS", 2)
    security.allow_client("1.1.1.1")
    security.allow_client("2.2.2.2")
    clock.now += security.WINDOW + 1
    security.allow_client("3.3.3.3")
    assert list(security._hits) == ["3.3.3.3"]

def test_entropy_values():
    assert security.entropy("") == 0.0
    assert security.entropy("aaaa") == pytest.approx(0.0)
    assert security.entropy("abcd") == pytest.approx(2.0)

def test_normal_domains_are_not_suspicious():
    assert security.is_suspicious("www.google.com") is False
    assert security.is_suspicious("mail.google.com") is False
    assert security.is_suspicious("example.com") is False

def test_high_entropy_label_is_suspicious():
    assert security.is_suspicious("q8x2k9z1m4v7b3n6c5d0.tunnel.example.com") is True

def test_long_but_predictable_label_is_not_suspicious():
    assert security.is_suspicious("a" * 24 + ".example.com") is False

def test_very_long_label_is_suspicious():
    assert security.is_suspicious("a" * 51 + ".example.com") is True

def test_very_long_domain_is_suspicious():
    domain = ".".join(["abcdefghij"] * 11) + ".com"
    assert security.is_suspicious(domain) is True

def test_case_and_trailing_dot_are_ignored():
    assert security.is_suspicious("Q8X2K9Z1M4V7B3N6C5D0.Tunnel.Example.com.") is True

def test_rate_limit_is_exact_under_threads(monkeypatch):
    fake_clock(monkeypatch)
    monkeypatch.setattr(config, "RATE_LIMIT", 100)
    results = []

    def worker():
        for _ in range(50):
            results.append(security.allow_client("1.1.1.1"))

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count(True) == 100
    assert results.count(False) == 300
