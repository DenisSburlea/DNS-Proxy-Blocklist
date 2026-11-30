import socket
import time

from dnslib import QTYPE, RCODE, DNSRecord

import blocklist
import cache
import config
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


def process(sock, data, client):
    """Procesează un pachet primit. Nu aruncă niciodată excepții."""
    ip = client[0]
    if not security.allow_client(ip):
        logger.log_query(ip, "-", "-", "RATE_LIMITED", 0.0)
        return
    start = time.perf_counter()
    try:
        reply_data, action, domain, qtype = handle_query(data)
        sock.sendto(reply_data, client)
        ms = (time.perf_counter() - start) * 1000
        print(f"{ip} {qtype} {domain} {action} {ms:.1f}ms")
        logger.log_query(ip, domain, qtype, action, ms)
        if security.is_suspicious(domain):
            logger.log_suspicious(ip, domain)
    except Exception as e:  # noqa: BLE001
        print(f"Pachet ignorat de la {ip}: {e}")


def main():
    logger.setup()
    count = blocklist.load(config.BLOCKLIST_PATH)
    print(f"Blocklist: {count} domenii")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((config.LISTEN_HOST, config.LISTEN_PORT))
    sock.settimeout(1)  # ca Ctrl+C să meargă imediat și pe Windows
    print(f"Ascult pe {config.LISTEN_HOST}:{config.LISTEN_PORT}")
    while True:
        try:
            data, client = sock.recvfrom(4096)
        except TimeoutError:
            continue
        except OSError as e:
            print("Eroare socket:", e)
            continue
        process(sock, data, client)


if __name__ == "__main__":
    main()
