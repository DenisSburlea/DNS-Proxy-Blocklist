import http.client
import json

import config
import dashboard
import logger


def setup_function():
    logger.reset()

def fetch(port, path, method="GET"):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    conn.request(method, path)
    resp = conn.getresponse()
    body = resp.read()
    conn.close()
    return resp.status, resp.headers, body

def sample_stats():
    return {
        "total": 4,
        "by_action": {"BLOCKED": 2, "CACHED": 1, "FORWARDED": 1},
        "top_blocked": [("ads.test", 2)],
        "top_clients": [("1.1.1.1", 4)],
        "suspiciosus": [],
    }

def test_render_contains_numbers():
    page = dashboard.render_page(sample_stats())
    assert "Total interogări: <b>4</b>" in page
    assert "ads.test" in page
    assert "50%" in page

def test_domain_is_escaped():
    stats = sample_stats()
    stats["top_blocked"] = [("<script>alert(1)</script>", 3)]
    page = dashboard.render_page(stats)
    assert "<script>" not in page
    assert "&lt;script&gt;" in page

def test_empty_stats_render():
    empty = {"total": 0, "by_action": {}, "top_blocked": [], "top_clients": []}
    page = dashboard.render_page(empty)
    assert "rata de cache: <b>-</b>" in page

def test_http_endpoints(monkeypatch):
    monkeypatch.setattr(config, "DASHBOARD_HOST", "127.0.0.1")
    monkeypatch.setattr(config, "DASHBOARD_PORT", 0)
    logger.log_query("1.1.1.1", "ads.test", "A", "BLOCKED", 0.5)
    httpd = dashboard.start()
    port = httpd.server_address[1]
    try:
        status, headers, body = fetch(port, "/")
        assert status == 200
        assert "ads.test" in body.decode("utf-8")
        assert "default-src 'none'" in headers["Content-Security-Policy"]

        status, _, body = fetch(port, "/stats.json")
        assert status == 200
        assert json.loads(body)["total"] == 1

        status, _, _ = fetch(port, "/nu-exista")
        assert status == 404

        status, _, _ = fetch(port, "/", method="POST")
        assert status == 501
    finally:
        httpd.shutdown()
        httpd.server_close()
