import socket
import threading

import pytest
from dnslib import DNSRecord

import blocklist
import cache
import config
import logger
import resolver
import security
import server


def setup_function():
    cache.clear()
    security.reset()
    logger.reset()


def query(domain="ok.test"):
    return DNSRecord.question(domain).pack()


def answer(domain="ok.test"):
    return DNSRecord.question(domain).reply().pack()


def start_handler():
    """Un client și un 'server' legate între ele, fără rețea reală."""
    client, server_side = socket.socketpair()
    client.settimeout(2)
    thread = threading.Thread(
        target=server.handle_tcp_connection, args=(server_side, ("1.2.3.4", 5555))
    )
    thread.start()
    return client, thread


def send_msg(client, data):
    client.sendall(len(data).to_bytes(2, "big") + data)


def recv_exact(client, n):
    buf = b""
    while len(buf) < n:
        chunk = client.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def recv_msg(client):
    header = recv_exact(client, 2)
    return recv_exact(client, int.from_bytes(header, "big"))


def allow_everything(monkeypatch, fake):
    monkeypatch.setattr(blocklist, "is_blocked", lambda d: False)
    monkeypatch.setattr(resolver, "forward", lambda data: fake)


def test_tcp_query_gets_prefixed_reply(monkeypatch):
    fake = answer()
    allow_everything(monkeypatch, fake)
    client, thread = start_handler()
    send_msg(client, query())
    assert recv_msg(client) == fake
    client.close()
    thread.join(2)
    assert not thread.is_alive()


def test_multiple_messages_on_one_connection(monkeypatch):
    fake = answer()
    allow_everything(monkeypatch, fake)
    client, thread = start_handler()
    for _ in range(3):
        send_msg(client, query())
        assert recv_msg(client) == fake
    client.close()
    thread.join(2)


def test_garbage_message_is_ignored_and_connection_stays(monkeypatch):
    fake = answer()
    allow_everything(monkeypatch, fake)
    client, thread = start_handler()
    send_msg(client, b"garbage!")
    send_msg(client, query())
    assert recv_msg(client) == fake
    client.close()
    thread.join(2)


def test_oversized_message_closes_connection():
    client, thread = start_handler()
    client.sendall((config.TCP_MAX_MESSAGE + 1).to_bytes(2, "big"))
    assert client.recv(10) == b""
    thread.join(2)
    assert not thread.is_alive()


def test_zero_length_closes_connection():
    client, thread = start_handler()
    client.sendall(b"\x00\x00")
    assert client.recv(10) == b""
    thread.join(2)
    assert not thread.is_alive()


def test_slow_client_is_disconnected(monkeypatch):
    monkeypatch.setattr(config, "TCP_TIMEOUT", 0.3)
    client, thread = start_handler()
    client.sendall(b"\x00")  # doar jumătate din lungime, apoi tăcere
    assert client.recv(10) == b""  # serverul a închis conexiunea
    thread.join(2)
    assert not thread.is_alive()


def test_tcp_shares_rate_limit_with_udp(monkeypatch):
    fake = answer()
    allow_everything(monkeypatch, fake)
    monkeypatch.setattr(config, "RATE_LIMIT", 1)
    client, thread = start_handler()
    send_msg(client, query())
    assert recv_msg(client) == fake
    send_msg(client, query())
    client.settimeout(0.5)
    with pytest.raises(TimeoutError):
        client.recv(10)
    client.close()
    thread.join(2)
