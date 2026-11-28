from dnslib import RCODE, RR, A, DNSRecord

import blocklist
import cache
import resolver
import server


def make_query(domain):
    return DNSRecord.question(domain).pack()


def test_blocked_domain_gets_nxdomain(monkeypatch):
    monkeypatch.setattr(blocklist, "is_blocked", lambda d: True)
    reply, action, _, _ = server.handle_query(make_query("ads.test"))
    assert action == "BLOCKED"
    assert DNSRecord.parse(reply).header.rcode == RCODE.NXDOMAIN


def test_allowed_domain_is_forwarded(monkeypatch):
    monkeypatch.setattr(blocklist, "is_blocked", lambda d: False)
    fake = DNSRecord.question("ok.test").reply().pack()
    monkeypatch.setattr(resolver, "forward", lambda data: fake)
    reply, action, _, _ = server.handle_query(make_query("ok.test"))
    assert action == "FORWARDED"
    assert reply == fake


def test_upstream_failure_gives_servfail(monkeypatch):
    monkeypatch.setattr(blocklist, "is_blocked", lambda d: False)
    monkeypatch.setattr(resolver, "forward", lambda data: None)
    reply, action, _, _ = server.handle_query(make_query("ok.test"))
    assert action == "FAILED"
    assert DNSRecord.parse(reply).header.rcode == RCODE.SERVFAIL


def setup_function():
    cache.clear()


def make_answer(domain, ttl=60):
    reply = DNSRecord.question(domain).reply()
    reply.add_answer(RR(domain, rdata=A("1.2.3.4"), ttl=ttl))
    return reply.pack()


def test_second_query_comes_from_cache(monkeypatch):
    monkeypatch.setattr(blocklist, "is_blocked", lambda d: False)
    calls = []

    def fake_forward(data):
        calls.append(1)
        return make_answer("ok.test")

    monkeypatch.setattr(resolver, "forward", fake_forward)
    server.handle_query(make_query("ok.test"))
    _, action, _, _ = server.handle_query(make_query("ok.test"))
    assert action == "CACHED"
    assert len(calls) == 1


def test_cached_reply_uses_id_of_new_query(monkeypatch):
    monkeypatch.setattr(blocklist, "is_blocked", lambda d: False)
    monkeypatch.setattr(resolver, "forward", lambda data: make_answer("ok.test"))
    server.handle_query(make_query("ok.test"))
    query = DNSRecord.question("ok.test")
    query.header.id = 4321
    reply, action, _, _ = server.handle_query(query.pack())
    assert action == "CACHED"
    assert DNSRecord.parse(reply).header.id == 4321
