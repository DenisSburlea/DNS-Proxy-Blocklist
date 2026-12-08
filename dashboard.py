"""Pagina web cu statistici"""

import html
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import config
import logger

STYLE = """body{font-family:system-ui,sans-serif;max-width:760px;margin:2rem auto;padding:0 1rem;background-color:#000000; color:#ffffff}
table{border-collapse:collapse;width:100%;margin-bottom:1.5rem}
th,td{border-bottom:1px solid #8884;padding:.4rem .6rem;text-align:left}
td:last-child,th:last-child{text-align:right}
"""

def _table(title, label, rows):
    body = "".join(
        f"<tr><td>{html.escape(str(name))}</td><td>{int(count)}</td></tr>"
        for name, count in rows
    )
    if not body:
        body = '<tr><td> colspan="2">-</td></tr>'
    return (
        f"<h2>{html.escape(title)}</h2>"
        f"<table><tr><th>{html.escape(label)}</th><th>Cereri</th></tr>{body}</table>"
    )

def render_page(stats):
    actions = stats["by_action"]
    served = actions.get("CACHED", 0) + actions.get("FORWARDED", 0)
    rate = f"{actions.get('CACHED', 0) / served:.0%}" if served else "-"
    return "".join(
        [
            "<!doctype html><html lang='ro'><head><meta charset='utf-8'>",
            "<meta http-equiv='refresh' content='5'>",
            f"<title>Proxy DNS</title><style>{STYLE}</style></head><body>",
            "<h1>Proxy DNS cu blocklist</h1>",
            f"<p>Total interogări: <b>{int(stats['total'])}</b> &middot; ",
            f"rata de cache: <b>{rate}</b></p>",
            _table("Pe acțiuni", "Acțiune", sorted(actions.items())),
            _table("Top domenii blocate", "Domeniu", stats["top_blocked"]),
            _table("Top clienți", "Client", stats["top_clients"]),
            _table("Domenii suspecte", "Domeniu", stats.get("suspicious", [])),
            "</body></html>",
        ]
    )

class Handler(BaseHTTPRequestHandler):
    timeout = 5 # un client HTTP lent nu tine conexiunea la nesfarsit

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/":
            page = render_page(logger.get_stats())
            self._send(200, "text/html; charset=utf-8", page.encode("utf-8"))
        elif path == "/stats.json":
            body = json.dumps(logger.get_stats()).encode("utf-8")
            self._send(200, "application/json", body)
        else:
            self._send(404, "text/plain; charset=utf-8", b"Not found")
    def _send(self, code, content_type, body):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header(
            "Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'"
        )
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass # fara zgomot in terminalul proxyului

def make_server():
    return ThreadingHTTPServer((config.DASHBOARD_HOST, config.DASHBOARD_PORT), Handler)

def start():
    """Porneste pagina intr-un thread separat. Intoarce serverul."""
    httpd = make_server()
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd

if __name__ == "__main__":
    # mod demo: date inventate, pentru a vedea pagina fara proxy
    logger.log_query("127.0.0.1", "ad.doubleclick.net", "A", "BLOCKED", 0.2)
    logger.log_query("127.0.0.1", "ad.doubleclick.net", "A", "BLOCKED", 0.1)
    logger.log_query("127.0.0.1", "google.com", "A", "FORWARDED", 15.0)
    logger.log_query("127.0.0.1", "google.com", "A", "CACHED", 0.1)
    logger.log_query("127.0.0.1", "<script>alert(1)</script>.test", "A", "BLOCKED", 0.2)
    logger.log_suspicious("127.0.0.1", "q8x2k9z1m4v7b3n6c5d0.tunnel.example.com")
    server = make_server()
    print(f"Pagina e pe http://{config.DASHBOARD_HOST}:{config.DASHBOARD_PORT}")
    server.serve_forever()