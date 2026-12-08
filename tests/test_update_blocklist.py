import pytest

import update_blocklist


def hosts(n):
    return "".join(f"0.0.0.0 d{i}.test\n" for i in range(n)).encode()


def test_update_replaces_file(tmp_path):
    target = tmp_path / "hosts.txt"
    target.write_text("0.0.0.0 old.test\n", encoding="utf-8")
    count = update_blocklist.update(str(target), fetch=lambda: hosts(1500))
    assert count == 1500
    assert "d1499.test" in target.read_text(encoding="utf-8")
    assert [p.name for p in tmp_path.iterdir()] == ["hosts.txt"]


def test_short_list_is_rejected_and_old_file_kept(tmp_path):
    target = tmp_path / "hosts.txt"
    target.write_text("0.0.0.0 old.test\n", encoding="utf-8")
    with pytest.raises(ValueError):
        update_blocklist.update(str(target), fetch=lambda: hosts(10))
    assert target.read_text(encoding="utf-8") == "0.0.0.0 old.test\n"
    assert [p.name for p in tmp_path.iterdir()] == ["hosts.txt"]


def test_garbage_is_rejected(tmp_path):
    target = tmp_path / "hosts.txt"
    target.write_text("0.0.0.0 old.test\n", encoding="utf-8")
    with pytest.raises(ValueError):
        update_blocklist.update(str(target), fetch=lambda: b"<html>nu e hosts</html>")
    assert target.read_text(encoding="utf-8") == "0.0.0.0 old.test\n"


def test_main_reports_failure(monkeypatch, capsys):
    def fail():
        raise OSError("fără rețea")

    monkeypatch.setattr(update_blocklist, "update", fail)
    assert update_blocklist.main() == 1
    assert "Actualizare eșuată" in capsys.readouterr().out