"""Verifică pagina de statistici: metode, căi și cereri neobișnuite."""

import http.client

HOST, PORT = "127.0.0.1", 8080


def request(method, path):
    try:
        conn = http.client.HTTPConnection(HOST, PORT, timeout=5)
        conn.request(method, path)
        resp = conn.getresponse()
        resp.read()
        conn.close()
        return resp.status
    except OSError as e:
        return f"conexiune închisă ({type(e).__name__})"


CHECKS = [
    ("GET /", "GET", "/", 200),
    ("GET /stats.json", "GET", "/stats.json", 200),
    ("GET cu parametri", "GET", "/?x=<script>alert(1)</script>", 200),
    ("GET cale necunoscută", "GET", "/../../etc/passwd", 404),
    ("POST (trebuie respins)", "POST", "/", 501),
    ("DELETE (trebuie respins)", "DELETE", "/", 501),
    ("cale de 70.000 de caractere", "GET", "/" + "a" * 70000, 414),
]

for name, method, path, expected in CHECKS:
    status = request(method, path)
    print(
        f"{'OK  ' if status == expected else 'ATENȚIE'} {name}: {status} (așteptat {expected})"
    )
