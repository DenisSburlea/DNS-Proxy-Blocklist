import os

LISTEN_HOST = os.environ.get("LISTEN_HOST", "127.0.0.1")
LISTEN_PORT = int(os.environ.get("LISTEN_PORT", "5300"))
UPSTREAM_HOST = os.environ.get("UPSTREAM_HOST", "1.1.1.1")
UPSTREAM_PORT = 53
BLOCKLIST_PATH = "blocklists/hosts.txt"
RATE_LIMIT = 100            # cereri pe minut per client
CACHE_MAX_TTL = 300         # secunde: cât păstrăm cel mult un răspuns
CACHE_MAX_ENTRIES = 10000   # numărul maxim de răspunsuri în cache
TCP_TIMEOUT = 5 # secunde: cat timp are un client sa trimita un mesaj TCP complet
TCP_MAX_MESSAGE = 4096 # bytes: un mesaj mai mare e respins
TCP_MAX_MESSAGES = 100 # cate mesaje acceptam pe o singura conexiune
MAX_TCP_CONNECTIONS = 50 # conexiuni tcp simultane maxime
DASHBOARD_HOST = os.environ.get("DASHBOARD_HOST", "127.0.0.1")
DASHBOARD_PORT = int(os.environ.get("DASHBOARD_PORT", "8080"))
UPSTREAM_DOT = os.environ.get("UPSTREAM_DOT", "0") == "1"   # DNS over TLS către upstream
UPSTREAM_DOT_PORT = 853
WHITELIST_PATH = "blocklists/whitelist.txt"