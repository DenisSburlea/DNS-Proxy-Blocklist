"""Atacuri asupa partii TCP al proxy-ului. Ruleaza dupa ce astepti 60 de secunde de la alte teste."""

import socket
import time

from dnslib import DNSRecord

HOST, PORT = "127.0.0.1", 5300
QUERY = DNSRecord.question("google.com").pack()


def check(name, ok):
    print(("OK    " if ok else "ATENȚIE ") + name)


def closed_by_server(sock, wait=3):
    """True dacă serverul a închis conexiunea în `wait` secunde."""
    sock.settimeout(wait)
    try:
        return sock.recv(10) == b""
    except TimeoutError:
        return False
    except OSError:
        return True


# 1. mesaj mai mare decât limita
with socket.create_connection((HOST, PORT), timeout=3) as s:
    s.sendall((65535).to_bytes(2, "big"))
    check("lungime 65535 -> conexiune închisă", closed_by_server(s))

# 2. lungime zero
with socket.create_connection((HOST, PORT), timeout=3) as s:
    s.sendall(b"\x00\x00")
    check("lungime 0 -> conexiune închisă", closed_by_server(s))

# 3. mesaj promis, dar netrimis (Slowloris)
with socket.create_connection((HOST, PORT), timeout=3) as s:
    start = time.time()
    s.sendall((100).to_bytes(2, "big") + b"abc")
    closed = closed_by_server(s, wait=10)
    check(f"mesaj incomplet -> închis după {time.time() - start:.1f} s", closed)

# 4. prea multe conexiuni simultane
socks = []
for _ in range(60):
    try:
        socks.append(socket.create_connection((HOST, PORT), timeout=2))
    except OSError:
        break
answered = 0
for s in socks:
    try:
        s.sendall(len(QUERY).to_bytes(2, "big") + QUERY)
        s.settimeout(1)
        if len(s.recv(2)) == 2:
            answered += 1
    except OSError:
        pass
print(f"{len(socks)} conexiuni deschise, {answered} au primit răspuns (limita e MAX_TCP_CONNECTIONS)")
check("serverul a limitat conexiunile", answered <= 50)
for s in socks:
    s.close()