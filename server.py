import os
import socket
import threading
import time

from dnslib import QTYPE, RCODE, DNSRecord

import blocklist
import cache
import config
import dashboard
import logger
import resolver
import security


def make_reply(req, rcode):
    reply = req.reply()
    reply.header.rcode = rcode
    return reply.pack()


def handle_query(data):
    """Procesează o cerere. Întoarce (răspuns, action, domain, qtype)."""
    req = DNSRecord.parse(data)
    if req.header.qr == 1:
        raise ValueError("pachetul e un răspuns, nu o cerere")
    if len(req.questions) != 1:
        raise ValueError("o cerere trebuie să aibă exact o întrebare")
    domain = str(req.q.qname).rstrip(".").lower()
    qtype = QTYPE.get(req.q.qtype, str(req.q.qtype))
    if blocklist.is_blocked(domain):
        return make_reply(req, RCODE.NXDOMAIN), "BLOCKED", domain, qtype
    cached = cache.get(domain, qtype)
    if cached is not None:
        return data[:2] + cached[2:], "CACHED", domain, qtype
    reply_data = resolver.forward(data)
    if reply_data is None:
        return make_reply(req, RCODE.SERVFAIL), "FAILED", domain, qtype
    cache.put(domain, qtype, reply_data)
    return reply_data, "FORWARDED", domain, qtype


def answer(data, ip):
    """Procesează un mesaj primit de la ip. Întoarce răspunsul sau None.
    Nu aruncă niciodată excepții. Folosită și de UDP, și de TCP."""
    if not security.allow_client(ip):
        logger.log_query(ip, "-", "-", "RATE_LIMITED", 0.0)
        return None
    start = time.perf_counter()
    try:
        reply_data, action, domain, qtype = handle_query(data)
        ms = (time.perf_counter() - start) * 1000
        print(f"{ip} {qtype} {logger.safe(domain)} {action} {ms:.1f}ms")
        logger.log_query(ip, domain, qtype, action, ms)
        if security.is_suspicious(domain):
            logger.log_suspicious(ip, domain)
        return reply_data
    except Exception as e:  # noqa: BLE001
        print(f"Pachet ignorat de la {ip}: {e}")
        return None


def process(sock, data, client):
    """UDP: procesează un pachet și trimite răspunsul."""
    reply = answer(data, client[0])
    if reply is None:
        return
    try:
        sock.sendto(reply, client)
    except OSError as e:
        print(f"Nu am putut trimite răspunsul către {client[0]}: {e}")


def read_exact(conn, n, deadline):
    """Citește exact n octeți înainte de deadline. None dacă clientul a închis."""
    buf = b""
    while len(buf) < n:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("mesaj TCP prea lent")
        conn.settimeout(remaining)
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def handle_tcp_connection(conn, addr):
    """Servește o conexiune TCP: mesaje DNS cu prefix de lungime pe 2 octeți."""
    ip = addr[0]
    try:
        with conn:
            for _ in range(config.TCP_MAX_MESSAGES):
                deadline = time.monotonic() + config.TCP_TIMEOUT
                header = read_exact(conn, 2, deadline)
                if header is None:
                    return
                length = int.from_bytes(header, "big")
                if length == 0 or length > config.TCP_MAX_MESSAGE:
                    return
                data = read_exact(conn, length, deadline)
                if data is None:
                    return
                reply = answer(data, ip)
                if reply is not None:
                    conn.sendall(len(reply).to_bytes(2, "big") + reply)
    except OSError as e:
        print(f"Conexiune TCP închisă ({ip}): {e}")


def run_tcp_connection(conn, addr, slots):
    try:
        handle_tcp_connection(conn, addr)
    finally:
        slots.release()


def make_tcp_socket():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if os.name != "nt":
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((config.LISTEN_HOST, config.LISTEN_PORT))
    srv.listen(64)
    srv.settimeout(1)
    return srv


def serve_tcp(srv):
    """Primește conexiuni TCP; fiecare rulează într-un fir separat."""
    slots = threading.BoundedSemaphore(config.MAX_TCP_CONNECTIONS)
    while True:
        try:
            conn, addr = srv.accept()
        except TimeoutError:
            continue
        except OSError as e:
            print("Eroare accept TCP:", e)
            time.sleep(0.1)
            continue
        if not slots.acquire(blocking=False):
            conn.close()
            continue
        threading.Thread(
            target=run_tcp_connection, args=(conn, addr, slots), daemon=True
        ).start()


def main():
    logger.setup()
    dashboard.start()
    print(f"Pagina e pe http://{config.DASHBOARD_HOST}:{config.DASHBOARD_PORT}")
    count = blocklist.load(config.BLOCKLIST_PATH)
    allowed = blocklist.load_whitelist(config.WHITELIST_PATH)
    print(f"Blocklist: {count} domenii, whitelist: {allowed}")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((config.LISTEN_HOST, config.LISTEN_PORT))
    sock.settimeout(1)  # ca Ctrl+C să meargă imediat și pe Windows
    tcp_sock = make_tcp_socket()
    threading.Thread(target=serve_tcp, args=(tcp_sock,), daemon=True).start()
    print(f"Ascult pe {config.LISTEN_HOST}:{config.LISTEN_PORT} (UDP și TCP)")
    try:
        while True:
            try:
                data, client = sock.recvfrom(4096)
            except TimeoutError:
                continue
            except OSError as e:
                print("Eroare socket:", e)
                continue
            process(sock, data, client)
    except KeyboardInterrupt:
        print("Oprit.")


if __name__ == "__main__":
    main()
