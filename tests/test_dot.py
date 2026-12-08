import socket
import threading

from dnslib import DNSRecord

import config
import resolver


class FakeContext:
    """Un 'context TLS' care nu criptează nimic: testăm doar mesajele."""

    def wrap_socket(self, sock, server_hostname=None):
        return sock


def make_query():
    q = DNSRecord.question("ok.test")
    q.header.id = 0x1234
    return q.pack()


def prefixed(message):
    return len(message).to_bytes(2, "big") + message


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def fake_upstream(monkeypatch, reply_fn):
    """Leagă resolver-ul la un 'upstream' fals din același proces."""
    client_end, server_end = socket.socketpair()

    def run():
        with server_end:
            length = int.from_bytes(recv_exact(server_end, 2), "big")
            data = recv_exact(server_end, length)
            server_end.sendall(reply_fn(data))

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    monkeypatch.setattr(
        resolver.socket, "create_connection", lambda *a, **k: client_end
    )
    monkeypatch.setattr(resolver, "_tls_context", lambda: FakeContext())
    return thread


def test_dot_returns_reply_with_same_id(monkeypatch):
    fake_upstream(monkeypatch, lambda d: prefixed(d + b"x"))
    query = make_query()
    assert resolver.forward_tls(query, timeout=2) == query + b"x"


def test_dot_ignores_reply_with_wrong_id(monkeypatch):
    fake_upstream(monkeypatch, lambda d: prefixed(b"\xff\xff" + d[2:]))
    assert resolver.forward_tls(make_query(), timeout=2) is None


def test_dot_rejects_oversized_length(monkeypatch):
    fake_upstream(monkeypatch, lambda d: (5000).to_bytes(2, "big"))
    assert resolver.forward_tls(make_query(), timeout=2) is None


def test_dot_handshake_failure_returns_none(monkeypatch):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]

    def run():
        conn, _ = listener.accept()
        conn.close()
        listener.close()

    threading.Thread(target=run, daemon=True).start()
    monkeypatch.setattr(config, "UPSTREAM_HOST", "127.0.0.1")
    monkeypatch.setattr(config, "UPSTREAM_DOT_PORT", port)
    assert resolver.forward_tls(make_query(), timeout=2) is None


def test_dot_connection_refused_returns_none(monkeypatch):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    monkeypatch.setattr(config, "UPSTREAM_HOST", "127.0.0.1")
    monkeypatch.setattr(config, "UPSTREAM_DOT_PORT", port)
    assert resolver.forward_tls(make_query(), timeout=1) is None


def test_forward_uses_dot_only_when_enabled(monkeypatch):
    monkeypatch.setattr(resolver, "forward_tls", lambda data, timeout=3: "tls")
    monkeypatch.setattr(resolver, "forward_udp", lambda data, timeout=3: "udp")
    monkeypatch.setattr(config, "UPSTREAM_DOT", False)
    assert resolver.forward(b"x") == "udp"
    monkeypatch.setattr(config, "UPSTREAM_DOT", True)
    assert resolver.forward(b"x") == "tls"
