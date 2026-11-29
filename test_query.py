import sys

from dnslib import DNSRecord

domain = sys.argv[1] if len(sys.argv) > 1 else "google.com"
port = int(sys.argv[2]) if len(sys.argv) > 2 else 5300

q = DNSRecord.question(domain)
raw = q.send("127.0.0.1", port, timeout=10)
print(DNSRecord.parse(raw))