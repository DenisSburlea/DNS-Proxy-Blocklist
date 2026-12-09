# DNS Proxy cu Blocklist

Proxy DNS în Python (UDP și TCP) cu filtrare de domenii (blocklist `hosts` + whitelist), cache cu TTL, suport opțional **DNS over TLS (DoT)** către upstream, rate limiting, detecție DNS tunneling și dashboard web live.

Detaliile complete de arhitectură și protocol sunt în [design.md](design.md).

## Funcționalități pe scurt

- **UDP & TCP** pe același port (`5300`), cu conexiuni TCP persistente și limitate (`50` simultane).
- **Blocklist & Whitelist:** blochează domenii și subdomenii cu `NXDOMAIN` (lista implicită StevenBlack/hosts); whitelist-ul are prioritate.
- **Cache cu TTL:** stochează răspunsurile `NOERROR` (max `300s`, `10.000` intrări) și rescrie Transaction ID-ul la cache hit.
- **Securitate:** rate limiting per IP (`100` req/min), detecție DNS tunneling (entropie Shannon), protecție log injection & XSS, opțiune **DoT** (`1.1.1.1:853`).
- **Observabilitate:** loguri în `logs/queries.log`, statistici CLI (`stats.py`) și dashboard web (`http://127.0.0.1:8080`).

---

## Folosirea aplicației

### 1. Instalare (local)

Necesită **Python 3.13+**.

```bash
git clone [https://github.com/DenisSburlea/DNS-Proxy-Blocklist.git](https://github.com/DenisSburlea/DNS-Proxy-Blocklist.git)
cd DNS-Proxy-Blocklist

python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows (PowerShell):
.venv\Scripts\Activate.ps1

pip install -r requirements.txt
```

### 2. Pornirea serverului (local)

**Implicit (UDP + TCP pe `127.0.0.1:5300`, dashboard pe `http://127.0.0.1:8080`):**

```bash
python server.py
```

**Cu DNS over TLS (DoT) către upstream (`1.1.1.1:853`):**

```bash
# Linux / macOS
UPSTREAM_DOT=1 python server.py

# Windows (PowerShell)
$env:UPSTREAM_DOT="1"; python server.py
```

### 3. Rulare cu Docker

Proiectul include `Dockerfile` și `docker-compose.yml`. Containerul rulează proxy-ul intern pe portul `53` (`0.0.0.0`), mapează pe host `127.0.0.1:5300` (UDP și TCP) și persistă logurile în `./logs`.

```bash
# Construire și pornire în foreground (loguri live în terminal)
docker compose up --build

# Sau pornire în fundal (detached)
docker compose up -d --build

# Urmărire loguri container
docker compose logs -f

# Oprire și ștergere container
docker compose down
```

**Opțional (în `docker-compose.yml`):**
- Pentru **DoT** către upstream, adaugă `UPSTREAM_DOT: "1"` în `environment`.
- Pentru **dashboard-ul web**, adaugă `DASHBOARD_HOST: "0.0.0.0"` în `environment` și `"127.0.0.1:8080:8080"` în `ports`.

### 4. Trimiterea interogărilor DNS

Funcționează identic atât pentru rularea locală, cât și pentru Docker:

```bash
# Interogare UDP (domeniu permis)
python test_query.py google.com

# Interogare TCP
python test_query.py --tcp google.com

# Domeniu blocat (returnează NXDOMAIN)
python test_query.py ad.doubleclick.net

# Sau direct cu dig:
dig @127.0.0.1 -p 5300 google.com
dig @127.0.0.1 -p 5300 +tcp google.com
```

### 5. Statistici, dashboard și blocklist

- **Dashboard live:** `http://127.0.0.1:8080` (sau `/stats.json` pentru JSON).
- **Raport în terminal din loguri:** `python stats.py`
- **Actualizare blocklist** (descarcă și validează lista StevenBlack, apoi repornește serverul): `python update_blocklist.py`
- **Whitelist:** adaugă domenii (unul pe linie) în `blocklists/whitelist.txt`.

### 6. Configurare (variabile de mediu)

| Variabilă | Implicit | Rol |
| --- | --- | --- |
| `LISTEN_HOST` / `LISTEN_PORT` | `127.0.0.1` / `5300` | Adresa și portul DNS (UDP + TCP) |
| `UPSTREAM_HOST` | `1.1.1.1` | Resolverul DNS upstream |
| `UPSTREAM_DOT` | `0` | `1` activează DNS over TLS (port `853`) |
| `DASHBOARD_HOST` / `DASHBOARD_PORT` | `127.0.0.1` / `8080` | Adresa și portul dashboard-ului HTTP |

### 7. Teste și verificări de securitate

```bash
pip install -r requirements-dev.txt
ruff check .
pytest
```

Teste manuale împotriva serverului pornit: `python flood.py`, `python malformed.py`, `python tools/attack_names.py`, `python tools/attack_tcp.py`, `python tools/attack_dashboard.py`.

---

## Capturi Wireshark

| Scenariu | Comandă de test | Filtru Wireshark | Ce demonstrează | Fișier |
| --- | --- | --- | --- | --- |
| **1. Domeniu permis (Cache Miss)** | `python test_query.py google.com` | `(udp.port == 5300 \|\| ip.addr == 1.1.1.1) && dns` | 4 pachete: cerere locală → forwarding către `1.1.1.1:53` → răspuns upstream → răspuns client (`NOERROR`) | `docs/screenshots/wireshark_allowed.png` |
| **2. Cache Hit** | `python test_query.py google.com` (a 2-a rulare) | `(udp.port == 5300 \|\| ip.addr == 1.1.1.1) && dns` | Doar 2 pachete pe `127.0.0.1`, zero trafic către `1.1.1.1`, Transaction ID rescris | `docs/screenshots/wireshark_cached.png` |
| **3. Domeniu blocat** | `python test_query.py ad.doubleclick.net` | `udp.port == 5300 && dns` | Doar 2 pachete locale, fără upstream; în *Flags*: `Reply code: No such name (3)` (`NXDOMAIN`) | `docs/screenshots/wireshark_blocked.png` |


![Forwarding UDP permis](docs/screenshots/wireshark_allowed.png)

![Cache Hit](docs/screenshots/wireshark_cached.png)

![Domeniu blocat NXDOMAIN](docs/screenshots/wireshark_blocked.png)


---

## Cum am folosit AI

- **Explicarea structurii proiectului clarificarea detaliilor de arhitectură ale proiectului.**
- **Împărțirea proiectului pe taskuri separate fiecărui membru**  
- **Code review și găsirea unor eventuale bug-uri** 

---

## Licență

Distribuit sub licența [MIT](LICENSE).