import socket

from dnslib import DNSRecord

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(0.5)
answered = 0
for _ in range(150):
    s.sendto(DNSRecord.question("google.com").pack(), ("127.0.0.1", 5300))
    try:
        s.recvfrom(4096)
        answered += 1
    except TimeoutError:
        pass
print(f"Răspunsuri primite: {answered} din 150")
