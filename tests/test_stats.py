import stats

LINES = [
    "2026-11-29 10:00:00,100 1.1.1.1 A ads.test BLOCKED 0.5ms",
    "2026-11-29 10:00:01,100 1.1.1.1 A ads.test BLOCKED 0.4ms",
    "2026-11-29 10:00:02,100 2.2.2.2 A tracker.test BLOCKED 0.6ms",
    "2026-11-29 10:00:03,100 2.2.2.2 A google.com FORWARDED 30.0ms",
    "2026-11-29 10:00:04,100 2.2.2.2 A google.com CACHED 0.2ms",
    "2026-11-29 10:00:05,100 3.3.3.3 - - RATE_LIMITED 0.0ms",
    "2026-11-29 10:00:06,100 SUSPICIOUS 1.1.1.1 weird.test",
    "linie care nu e din log",
    "",
]


def test_parse_query_line():
    item = stats.parse_line(LINES[0])
    assert item == {
        "kind": "query",
        "ip": "1.1.1.1",
        "qtype": "A",
        "domain": "ads.test",
        "action": "BLOCKED",
        "ms": 0.5,
    }


def test_parse_suspicious_line():
    item = stats.parse_line(LINES[6])
    assert item == {"kind": "suspicious", "ip": "1.1.1.1", "domain": "weird.test"}


def test_parse_invalid_line_returns_none():
    assert stats.parse_line("linie care nu e din log") is None
    assert stats.parse_line("2026-11-29 10:00:00,100 1.1.1.1 A a.test BLOCKED xms") is None


def test_compute_counts():
    result = stats.compute(LINES)
    assert result["total"] == 6
    assert result["by_action"]["BLOCKED"] == 3
    assert result["top_blocked"][0] == ("ads.test", 2)
    assert result["top_clients"][0] == ("2.2.2.2", 3)
    assert result["suspicious"] == [("weird.test", 1)]
    assert result["skipped"] == 1


def test_compute_cache_rate_and_times():
    result = stats.compute(LINES)
    assert result["cache_hit_rate"] == 0.5
    assert result["avg_ms"]["FORWARDED"] == 30.0


def test_empty_log():
    result = stats.compute([])
    assert result["total"] == 0
    assert result["cache_hit_rate"] is None
    assert result["avg_ms"]["CACHED"] is None


def test_report_contains_main_numbers():
    text = stats.format_report(stats.compute(LINES))
    assert "Total interogari: 6" in text
    assert "ads.test" in text
    assert "50%" in text


def test_main_without_file(tmp_path, capsys):
    assert stats.main([str(tmp_path / "nu-exista.log")]) == 1
    assert "Nu gasesc " in capsys.readouterr().out