import os

LISTEN_HOST = os.environ.get("LISTEN_HOST", "127.0.0.1")
LISTEN_PORT = int(os.environ.get("LISTEN_PORT", "5300"))
UPSTREAM_HOST = os.environ.get("UPSTREAM_HOST", "1.1.1.1")
UPSTREAM_PORT = 53
BLOCKLIST_PATH = "blocklists/hosts.txt"
RATE_LIMIT = 100            # cereri pe minut per client
CACHE_MAX_TTL = 300         # secunde: cât păstrăm cel mult un răspuns
CACHE_MAX_ENTRIES = 10000   # numărul maxim de răspunsuri în cache