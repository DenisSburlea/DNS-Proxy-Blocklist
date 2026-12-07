import sys

from dnslib import DNSRecord

use_tcp = "--tcp" in sys.argv[1:]
args = [a for a in sys.argv[1:] if a != "--tcp"]
domain = args[0] if args else "google.com"
port = int(args[1]) if len(args) > 1 else 5300

q = DNSRecord.question(domain)
raw = q.send("127.0.0.1", port, tcp=use_tcp, timeout=10)
print(DNSRecord.parse(raw))
