import pytest

import logger


def setup_function():
    logger.reset()

def test_counts_by_action():
    logger.log_query("1.2.3.4", "ads.test", "A", "BLOCKED", 0.5)
    logger.log_query("1.2.3.4", "google.com", "A", "FORWARDED", 20.0)
    stats = logger.get_stats()
    assert stats["total"] == 2
    assert stats["by_action"]["BLOCKED"] == 1
    assert stats["by_action"]["FORWARDED"] == 1

def test_top_blocked_domains():
    for _ in range(3):
        logger.log_query("1.2.3.4", "ads.test", "A", "BLOCKED", 0.5)
    logger.log_query("1.2.3.4", "tracker.test", "A", "BLOCKED", 0.5)
    assert logger.get_stats()["top_blocked"][0] == ("ads.test", 3)

def test_top_clients():
    logger.log_query("1.1.1.1", "a.test", "A", "FORWARDED", 1.0)
    logger.log_query("2.2.2.2", "a.test", "A", "FORWARDED", 1.0)
    logger.log_query("2.2.2.2", "b.test", "A", "FORWARDED", 1.0)
    assert logger.get_stats()["top_clients"][0] == ("2.2.2.2", 2)

def test_invalid_action_raises():
    with pytest.raises(ValueError):
        logger.log_query("1.2.3.4", "a.test", "A", "NOPE", 1.0)

def test_setup_writes_file(tmp_path):
    logger.setup(str(tmp_path))
    try:
        logger.log_query("1.2.3.4", "ads.test", "A", "BLOCKED", 0.5)
    finally:
        logger.close()
    content = (tmp_path / "queries.log").read_text(encoding="utf-8")
    assert "ads.test" in content
    assert "BLOCKED" in content

def test_suspicious_domains_are_counted():
    logger.log_suspicious("1.2.3.4", "weird.example.com")
    assert logger.get_stats()["suspicious"] == [("weird.example.com", 1)]

def test_safe_keeps_normal_domain():
    assert logger.safe("Ads.example.com") == "Ads.example.com"


def test_safe_escapes_control_chars_and_spaces():
    assert logger.safe("a b\n\x1b[31m") == "a\\x20b\\x0a\\x1b[31m"


def test_safe_truncates_long_text():
    assert len(logger.safe("a" * 1000)) == 255


def test_log_injection_is_neutralized(tmp_path):
    fake = "evil.test\n2026-12-05 00:00:00,000 9.9.9.9 A fake.test BLOCKED 0.1ms"
    logger.setup(str(tmp_path))
    try:
        logger.log_query("1.2.3.4", fake, "A", "FORWARDED", 1.0)
    finally:
        logger.close()
    lines = (tmp_path / "queries.log").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    assert "\\x0a" in lines[0]
    assert "9.9.9.9 A fake.test BLOCKED" not in lines[0]