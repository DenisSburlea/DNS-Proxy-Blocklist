import random

from dnslib import DNSRecord

import blocklist
import cache
import config
import logger
import resolver
import security
import server


class FakeSocket:
    """Un socket fals: păstrează ce s-ar fi trimis."""

    def __init__(self):
        self.sent = []

    def sendto(self, data, addr):
        self.sent.append((data, addr))


def setup_function():
    cache.clear()
    security.reset()
    logger.reset()


def query(domain="ok.test"):
    return DNSRecord.question(domain).pack()


def answer(domain="ok.test"):
    reply = DNSRecord.question(domain).reply()
    return reply.pack()


CLIENT = ("1.2.3.4", 5555)


def test_invalid_packets_get_no_reply():
    sock = FakeSocket()
    for data in [b"", b"\x00", b"\xff" * 12, b"\x12\x34" + b"\x00" * 10]:
        server.process(sock, data, CLIENT)
    assert sock.sent == []


def test_truncated_packets_do_not_crash(monkeypatch):
    monkeypatch.setattr(resolver, "forward", lambda data: None)
    sock = FakeSocket()
    good = query()
    for cut in range(len(good)):
        server.process(sock, good[:cut], CLIENT)


def test_random_bytes_never_crash(monkeypatch):
    monkeypatch.setattr(resolver, "forward", lambda data: None)
    rng = random.Random(1234)
    sock = FakeSocket()
    for i in range(300):
        data = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 80)))
        server.process(sock, data, (f"10.0.{i // 250}.{i % 250 + 1}", 5555))


def test_response_packet_is_ignored(monkeypatch):
    monkeypatch.setattr(resolver, "forward", lambda data: None)
    sock = FakeSocket()
    server.process(sock, answer(), CLIENT)
    assert sock.sent == []


def test_valid_query_works_after_garbage(monkeypatch):
    monkeypatch.setattr(blocklist, "is_blocked", lambda d: False)
    monkeypatch.setattr(resolver, "forward", lambda data: answer())
    sock = FakeSocket()
    server.process(sock, b"\x00", CLIENT)
    server.process(sock, query(), CLIENT)
    assert len(sock.sent) == 1


def test_garbage_from_upstream_is_not_cached(monkeypatch):
    monkeypatch.setattr(blocklist, "is_blocked", lambda d: False)
    monkeypatch.setattr(resolver, "forward", lambda data: b"garbage")
    server.process(FakeSocket(), query(), CLIENT)
    assert cache.size() == 0


def test_upstream_down_gets_servfail(monkeypatch):
    monkeypatch.setattr(blocklist, "is_blocked", lambda d: False)
    monkeypatch.setattr(resolver, "forward", lambda data: None)
    sock = FakeSocket()
    server.process(sock, query(), CLIENT)
    reply = DNSRecord.parse(sock.sent[0][0])
    assert reply.header.rcode == 2  # SERVFAIL


def test_flooding_client_gets_limited(monkeypatch):
    monkeypatch.setattr(config, "RATE_LIMIT", 2)
    monkeypatch.setattr(blocklist, "is_blocked", lambda d: False)
    monkeypatch.setattr(resolver, "forward", lambda data: answer())
    sock = FakeSocket()
    for _ in range(5):
        server.process(sock, query(), CLIENT)
    assert len(sock.sent) == 2
