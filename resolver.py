import functools
import socket
import ssl
import time

import config


def forward_udp(data, timeout=3):
    """Trimite cererea la upstream prin UDP. Întoarce răspunsul (bytes) sau None."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.sendto(data, (config.UPSTREAM_HOST, config.UPSTREAM_PORT))
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            s.settimeout(remaining)
            try:
                reply, addr = s.recvfrom(4096)
            except TimeoutError:
                return None
            # acceptăm doar răspunsuri de la upstream, cu același ID ca cererea
            if addr[0] == config.UPSTREAM_HOST and reply[:2] == data[:2]:
                return reply
    except OSError:
        return None
    finally:
        s.close()


@functools.lru_cache(maxsize=1)
def _tls_context():
    """Contextul TLS, creat o singură dată: verifică certificatul serverului."""
    return ssl.create_default_context()


def _read_exact(sock, n, deadline):
    """Citește exact n octeți înainte de deadline."""
    buf = b""
    while len(buf) < n:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("upstream prea lent")
        sock.settimeout(remaining)
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("upstream a închis conexiunea")
        buf += chunk
    return buf


def forward_tls(data, timeout=3):
    """Trimite cererea la upstream prin DNS over TLS. Întoarce răspunsul sau None."""
    deadline = time.monotonic() + timeout
    try:
        with socket.create_connection(
            (config.UPSTREAM_HOST, config.UPSTREAM_DOT_PORT),timeout=timeout
        ) as raw, _tls_context().wrap_socket(
            raw, server_hostname=config.UPSTREAM_HOST
        ) as tls:
            tls.sendall(len(data).to_bytes(2, "big") + data)
            length = int.from_bytes(_read_exact(tls, 2, deadline), "big")
            if not 12 <= length <= 4096:
                return None
            reply = _read_exact(tls, length, deadline)
    except OSError:
        return None
    if reply[:2] != data[:2]:
        return None
    return reply


def forward(data, timeout=3):
    """Trimite cererea la upstream, prin DoT dacă e activat, altfel prin UDP."""
    if config.UPSTREAM_DOT:
        return forward_tls(data, timeout)
    return forward_udp(data, timeout)
