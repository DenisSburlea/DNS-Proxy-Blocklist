# Design: Arhitectură și Protocol — DNS Proxy cu Blocklist

Acest document descrie arhitectura internă, modelul de concurență, detaliile de protocol (UDP, TCP, DoT) și mecanismele de securitate ale proiectului **DNS-Proxy-Blocklist**.

---

## 1. Vedere de ansamblu (Arhitectură)

Proxy-ul funcționează ca un intermediar între clienții locali și un resolver DNS upstream (implicit Cloudflare `1.1.1.1`). Toate cererile — indiferent dacă vin prin UDP sau TCP — trec printr-un pipeline unic de procesare (`server.answer` → `server.handle_query`).

```text
                    ┌────────────────────────────────────────────────────────┐
                    │                      server.py                         │
  Client DNS        │                                                        │        Upstream DNS
  (UDP :5300) ─────►│  UDP Loop (main thread) ──┐                            │        1.1.1.1
                    │                           ▼                            │
  Client DNS        │                    ┌─────────────┐    ┌─────────────┐  │    UDP :53
  (TCP :5300) ─────►│  TCP Accept Thread │  answer()   │───►│ resolver.py │──┼─── sau ───►
                    │  (BoundedSemaphore │  + security │    └─────────────┘  │    DoT :853
                    │   max 50 threads) ─┘  + logging  │          ▲          │
                    │                           │      │          │ miss     │
                    │                           ▼      │          │          │
                    │  ┌──────────────┐  ┌────────────┐│          │          │
                    │  │ blocklist.py │  │  cache.py  ├───────────┘          │
                    │  │ (set + WL)   │  │ (TTL/RLock)│                      │
                    │  └──────────────┘  └────────────┘                      │
                    │                           │                            │
                    │                           ▼                            │
                    │  ┌──────────────┐  ┌──────────────┐                    │
  Browser / API ◄───┼──┤ dashboard.py │◄─┤  logger.py   │──► logs/queries.log│
  (HTTP :8080)      │  │ (GET /, json)│  │ (Counter +   │                    │
                    │  └──────────────┘  │  Lock)       │                    │
                    └────────────────────┴──────────────┴────────────────────┘
```

### Responsabilitățile modulelor

| Modul | Rol | Stocare / Sincronizare |
| --- | --- | --- |
| `server.py` | Inițializare, buclă UDP, acceptare TCP cu `BoundedSemaphore(50)`, orchestrare pipeline. | Thread principal (UDP) + 1 thread accept TCP + max 50 thread-uri worker TCP. |
| `blocklist.py` | Parsează `hosts.txt` și `whitelist.txt`; verifică domeniul și toate sufixele-părinte. | Două `set`-uri Python încărcate la pornire (read-only în runtime). |
| `cache.py` | Cache în memorie `(domain, qtype) -> (expires_at, raw_reply)` cu eviction bazat pe TTL și capacitate. | `dict` protejat de `threading.RLock()`. |
| `resolver.py` | Forwarding către upstream prin UDP (`forward_udp`) sau DNS over TLS (`forward_tls`). | Socket per cerere; context TLS cached prin `@lru_cache(maxsize=1)`. |
| `security.py` | Rate limiting per IP (sliding window 60s) și detecție DNS tunneling (entropie Shannon). | `dict[ip, deque]` protejat de `threading.Lock()`. |
| `logger.py` | Scriere în `logs/queries.log` cu sanitizare `safe()` și statistici live în memorie. | `logging.FileHandler` + `Counter`-e protejate de `threading.Lock()`. |
| `dashboard.py` | Server HTTP (`ThreadingHTTPServer`) ce expune `/` (HTML) și `/stats.json`. | Thread daemon; citește snapshot-ul de la `logger.get_stats()`. |
| `update_blocklist.py` | Descarcă și validează lista StevenBlack înainte de înlocuirea atomică (`os.replace`). | Scriere în fișier temporar în același director pentru atomicitate. |
| `stats.py` | Parsare offline a `logs/queries.log` și agregare statistici + latențe medii. | Proces CLI separat. |

---

## 2. Fluxul de procesare al unei interogări

Pentru fiecare mesaj DNS brut (`data`) primit de la o adresă IP (`ip`):

1. **Rate limiting (`security.allow_client(ip)`):**
   - Dacă IP-ul a atins limita (`100` cereri în ultimele `60` secunde), cererea este înregistrată cu acțiunea `RATE_LIMITED` și ignorată silențios (fără răspuns, evitând amplificarea traficului).
2. **Parsare și validare (`DNSRecord.parse(data)`):**
   - Pachetele malformate sau trunchiate aruncă excepție și sunt ignorate fără a afecta serverul.
   - Se resping pachetele care sunt deja răspunsuri (`header.qr == 1`) sau care nu au exact o întrebare (`len(req.questions) != 1`).
   - Domeniul este normalizat: `lowercase` fără punctul final (`.`).
3. **Verificare Blocklist / Whitelist (`blocklist.is_blocked(domain)`):**
   - Se generează toate sufixele candidat: pentru `a.b.ads.com` → `a.b.ads.com`, `b.ads.com`, `ads.com`, `com`.
   - Dacă oricare candidat este în `whitelist`, domeniul este permis.
   - Altfel, dacă oricare candidat este în `_blocked`, proxy-ul construiește local un răspuns `RCODE.NXDOMAIN` (`3`) și îl returnează (`action = BLOCKED`).
4. **Căutare în Cache (`cache.get(domain, qtype)`):**
   - Cheia este tuplul `(domain, qtype)` (astfel `A` și `AAAA` nu intră în coliziune).
   - La cache hit, se înlocuiesc primii 2 octeți ai răspunsului salvat (Transaction ID) cu cei ai cererii curente: `data[:2] + cached[2:]` (`action = CACHED`).
5. **Forwarding Upstream (`resolver.forward(data)`):**
   - În funcție de `config.UPSTREAM_DOT`, cererea este trimisă prin UDP (`:53`) sau DoT (`:853`) cu timeout de `3` secunde.
   - Dacă upstream-ul eșuează sau expiră timeout-ul, proxy-ul returnează `RCODE.SERVFAIL` (`2`) (`action = FAILED`).
   - Răspunsul valid este salvat în cache (`cache.put`) doar dacă `rcode == NOERROR`, conține cel puțin un record în secțiunea `Answer` și `min(ttl) > 0` (`action = FORWARDED`).
6. **Logging și analiză de securitate:**
   - Se măsoară latența cu `time.perf_counter()` și se loghează în `logs/queries.log`.
   - Dacă `security.is_suspicious(domain)` întoarce `True`, se adaugă un avertisment `SUSPICIOUS` în log și în dashboard (fără a bloca automat cererea, pentru a evita alarmele false).

---

## 3. Specificația Protocolului

### 3.1. Formatul pachetului DNS (RFC 1035)

Proxy-ul procesează pachete DNS standard în format binar (network byte order / big-endian):

```text
 0  1  2  3  4  5  6  7  8  9 10 11 12 13 14 15
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|               Transaction ID                  |  2 octeți (rescris la cache hit)
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|QR|   Opcode  |AA|TC|RD|RA|   Z    |   RCODE   |  2 octeți (QR=0 cerere, QR=1 răspuns)
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                    QDCOUNT                    |  2 octeți (validat == 1)
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                    ANCOUNT                    |  2 octeți
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                    NSCOUNT                    |  2 octeți
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                    ARCOUNT                    |  2 octeți
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|              Question / Answer ...            |  lungime variabilă
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
```

**Coduri de răspuns (`RCODE`) generate de proxy:**
- `0` (`NOERROR`): răspuns valid returnat din cache sau upstream.
- `2` (`SERVFAIL`): upstream indisponibil, timeout sau răspuns upstream invalid.
- `3` (`NXDOMAIN`): domeniu blocat de blocklist.

### 3.2. Transport UDP (Client ↔ Proxy și Proxy ↔ Upstream)

- **Port implicit:** `5300` (client → proxy), `53` (proxy → upstream).
- **Buffer maxim:** `4096` octeți (`recvfrom(4096)`).
- **Validare răspuns upstream (`resolver.forward_udp`):** bucla de citire ignoră orice datagramă care nu provine de la `UPSTREAM_HOST` sau al cărei Transaction ID (`reply[:2]`) nu coincide cu cel al cererii (`data[:2]`), protejând împotriva răspunsurilor spoofing / întârziate.

### 3.3. Transport TCP (RFC 1035 §4.2.2 — Client ↔ Proxy)

Deoarece TCP este orientat pe flux de octeți, fiecare mesaj DNS este încadrat cu un prefix de lungime pe 2 octeți (unsigned big-endian):

```text
+------------------+-----------------------------------+
|  Length (2 B)    |        Mesaj DNS (Length B)       |
|  big-endian      |        (1 .. 4096 octeți)         |
+------------------+-----------------------------------+
```

**Reguli de framing și protecție (`server.handle_tcp_connection`):**
- Suportă până la `TCP_MAX_MESSAGES = 100` interogări pe aceeași conexiune (pipelining/reuse).
- Fiecare mesaj are un deadline strict de `TCP_TIMEOUT = 5` secunde (citire incrementală prin `read_exact` — elimină atacurile Slowloris).
- Mesajele cu `length == 0` sau `length > 4096` determină închiderea imediată a conexiunii.
- Numărul de conexiuni TCP concurente este limitat strict la `MAX_TCP_CONNECTIONS = 50` printr-un `threading.BoundedSemaphore` non-blocking; conexiunile peste limită sunt închise imediat.
- Dacă o cerere DNS este malformată pe TCP, mesajul este ignorat, dar conexiunea rămâne deschisă pentru mesajele valide următoare.

### 3.4. DNS over TLS — DoT (RFC 7858 — Proxy ↔ Upstream)

Când `UPSTREAM_DOT=1`, `resolver.forward_tls` înlocuiește forwarding-ul UDP cu o conexiune TLS pe portul `853`:

1. Se stabilește conexiunea TCP către `(UPSTREAM_HOST, 853)`.
2. Se efectuează handshake-ul TLS prin `ssl.create_default_context()` cu `server_hostname=config.UPSTREAM_HOST` (verifică lanțul de certificate CA și hostname-ul/IP-ul din SAN).
3. Mesajul DNS este trimis cu prefix de lungime pe 2 octeți (identic cu DNS over TCP).
4. Se citesc cei 2 octeți de lungime ai răspunsului; se acceptă doar lungimi în intervalul `[12, 4096]` (minim dimensiunea header-ului DNS) și se verifică potrivirea Transaction ID-ului.

### 3.5. Protocolul Dashboard HTTP & Formatul Logurilor

- **HTTP (`dashboard.py`):**
  - `GET /` → `200 OK` (`text/html; charset=utf-8`), auto-refresh la 5s (`<meta http-equiv='refresh' content='5'>`).
  - `GET /stats.json` → `200 OK` (`application/json`) cu cheile `total`, `by_action`, `top_blocked`, `top_clients`, `suspicious`.
  - Alte căi → `404 Not Found`; metode neimplementate (`POST`, `DELETE`) → `501 Not Implemented`.
  - Headere de securitate: `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'`, `timeout = 5s` per conexiune.
- **Format `logs/queries.log`:**
  - Interogare: `<timestamp> <ip> <qtype> <domain> <ACTION> <latency>ms`
  - Alertă tunneling: `<timestamp> SUSPICIOUS <ip> <domain>`

---

## 4. Mecanisme de Securitate

| Amenințare | Mitigare implementată |
| --- | --- |
| **Flood / DoS** | Rate limiting per IP (`100` req / `60s`, fereastră glisantă, partajat UDP+TCP) + curățare automată a IP-urilor inactive la > `10.000` clienți. |
| **Slowloris / Exhaustare TCP** | `TCP_TIMEOUT=5s` per mesaj, `TCP_MAX_MESSAGE=4096`, `TCP_MAX_MESSAGES=100`, `BoundedSemaphore(50)`. |
| **DNS Tunneling / Exfiltrare** | Detecție euristică: domeniu > 100 caractere, etichetă subdomeniu > 50 caractere, sau etichetă ≥ 20 caractere cu entropie Shannon $H > 3.5$. |
| **Log Injection / ANSI Escape** | `logger.safe()` trunchiază la 255 caractere și encodează orice caracter din afara intervalului ASCII printabil fără spații (`!`–`~`) ca `\xNN` / `\uNNNN`. |
| **XSS în Dashboard** | Toate valorile afișate trec prin `html.escape()` și pagina aplică CSP strict (`default-src 'none'`). |
| **Corupere Blocklist la update** | `update_blocklist.py` limitează descărcarea la 50 MB, validează minim 1000 de domenii valide și înlocuiește fișierul atomic (`os.replace`). |
| **Cache Poisoning / Spoofing** | Validare IP sursă upstream + Transaction ID (UDP/DoT); nu se pun în cache erorile (`NXDOMAIN`/`SERVFAIL`), pachetele invalide sau cele cu `TTL=0`. |

---

## 5. Decizii de design și limitări cunoscute

- **UDP single-threaded vs. TCP multi-threaded:** Bucla UDP procesează pachetele secvențial în thread-ul principal; pentru o rețea locală mică este simplu și sigur, însă sub sarcină mare cu upstream lent, un pool de worker-i UDP (`ThreadPoolExecutor`) ar reduce latența.
- **Cache FIFO la capacitate maximă:** Eviction-ul elimină întâi intrările expirate și apoi cele mai vechi inserate (ordinea de inserție din `dict`), nu strict LRU.
- **DoT per cerere:** `forward_tls` deschide o conexiune TLS nouă pentru fiecare cache miss (fără connection pooling), ceea ce adaugă latența handshake-ului TLS la prima interogare pentru un domeniu.
- **Reload blocklist:** Actualizarea cu `update_blocklist.py` înlocuiește fișierul de pe disc; serverul trebuie repornit pentru a reîncărca noul `hosts.txt` în memorie.