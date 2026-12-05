import math
import threading
import time
from collections import Counter, deque

import config

WINDOW = 60 # secundeL: fereastra pentru rate limiting
MAX_CLIENTS = 10000 # numarul maxim de clienti
MAX_DOMAIN_LEN = 100 # lungimea maxima a unui domeniu
MAX_LABEL_LEN = 50 # lungimea maxima a unei etichete dintr-un domeniu
ENTROPY_MIN_LEN = 20 #lungimea minima a unei etichete pentru a calcula entropia
ENTROPY_LIMIT = 3.5 # limita de entropie

_hits = {} #ip -> momentele cererilor din ultimul minut
_lock = threading.Lock()

def _cleanup(now):
    """Sterge clientii care nu au mai trimis nimic in ultima fereastra"""
    old = [ip for ip, hits in _hits.items() if not hits or now - hits[-1] > WINDOW]
    for ip in old:
        del _hits[ip]

def allow_client(ip):
    """True daca clientul mai are voie sa trimita o cerere"""
    with _lock:
        now = time.monotonic()
        hits = _hits.setdefault(ip, deque())
        while hits and now - hits[0] > WINDOW:
            hits.popleft()
        if len(hits) >= config.RATE_LIMIT:
            return False
        hits.append(now)
        if len(_hits) > MAX_CLIENTS:
            _cleanup(now)
        return True

def entropy(text):
    """Entropie Shannon: Cat de aleatoare este o secventa de caractere"""
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum(c / total * math.log2(c / total) for c in counts.values())

def is_suspicious(domain):
    """True daca domeniul seamana cu un DNS tunneling (date ascunse in numele domeniului)"""
    domain = domain.strip().lower().rstrip(".")
    if len(domain) > MAX_DOMAIN_LEN:
        return True
    for label in domain.split(".")[:-2]:
        if len(label) > MAX_LABEL_LEN:
            return True
        if len(label) >= ENTROPY_MIN_LEN and entropy(label) > ENTROPY_LIMIT:
            return True

    return False

def reset():
    with _lock:
        _hits.clear()