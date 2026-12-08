"""Actualizează blocklists/hosts.txt de la StevenBlack.
Rulare: python update_blocklist.py   (apoi repornește serverul)"""

import os
import sys
import tempfile
import urllib.request

import blocklist
import config

URL = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
MAX_BYTES = 50 * 1024 * 1024
MIN_DOMAINS = 1000


def download(url=URL, max_bytes=MAX_BYTES):
    with urllib.request.urlopen(url, timeout=20) as resp:
        data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError("fișierul descărcat e prea mare")
    return data


def update(path=None, fetch=download):
    """Descarcă lista, o validează și abia apoi înlocuiește fișierul vechi.
    Întoarce numărul de domenii. Atenție: modifică lista din memoria acestui proces."""
    path = path or config.BLOCKLIST_PATH
    data = fetch()
    folder = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=folder, suffix=".tmp")
    ok = False
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        count = blocklist.load(tmp)
        if count < MIN_DOMAINS:
            raise ValueError(f"lista are doar {count} domenii, o ignor")
        os.replace(tmp, path)
        ok = True
    finally:
        if not ok and os.path.exists(tmp):
            os.remove(tmp)
    return count


def main():
    try:
        count = update()
    except (OSError, ValueError) as e:
        print(f"Actualizare eșuată: {e}")
        return 1
    print(f"Blocklist actualizat: {count} domenii")
    return 0


if __name__ == "__main__":
    sys.exit(main())