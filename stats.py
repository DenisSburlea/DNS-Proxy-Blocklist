"""Statistici din logs/queries.log"""

import sys
from collections import Counter

DEFAULT_LOG = "logs/queries.log"

def parse_line(line):
    parts = line.split()
    # 2026-11-39 10:00:06, 100 SUSPICIOUS 1.1.1.1 weird.test
    if len(parts) == 5 and parts[2] == "SUSPICIOUS":
        return {"kind": "suspicious", "ip": parts[3], "domain": parts[4]}
    # 2026-11-29 10:00:00, 100 1.1.1.1 A ads.test BLOCKED 0.5ms
    if len(parts) == 7 and parts[6].endswith("ms"):
        try:
            ms = float(parts[6][:-2])
        except ValueError:
            return None
        return{
            "kind": "query",
            "ip": parts[2],
            "qtype": parts[3],
            "domain": parts[4],
            "action": parts[5],
            "ms": ms,
        }
    return None

def compute(lines):
    actions = Counter()
    blocked = Counter()
    clients = Counter()
    suspicious = Counter()
    times = {"FORWARDED": [], "CACHED": []}
    skipped = 0
    for line in lines:
        if not line.strip():
            continue
        item = parse_line(line)
        if item is None:
            skipped+=1
            continue
        if item["kind"] == "suspicious":
            suspicious[item["domain"]]+=1
            continue
        actions[item["action"]]+=1
        clients[item["ip"]]+=1
        if item["action"] == "BLOCKED":
            blocked[item["domain"]]+=1
        if item["action"] in times:
            times[item["action"]].append(item["ms"])
    served = actions["FORWARDED"] + actions["CACHED"]
    return {
        "total": sum(actions.values()),
        "by_action": dict(actions),
        "top_blocked": blocked.most_common(10),
        "top_clients": clients.most_common(10),
        "suspicious": suspicious.most_common(10),
        "avg_ms": {
            name: sum(values) / len(values) if values else None
            for name, values in times.items()
        },
        "cache_hit_rate": actions["CACHED"] / served if served else None,
        "skipped": skipped,
    }

def format_report(stats):
    out = [f"Total interogari: {stats['total']}", "", "Pe actiunei:"]
    for action, count in sorted(stats["by_action"].items()):
        out.append(f" {action:<13} {count}")
    for title, key in [
        ("Top domenii blocate", "top_blocked"),
        ("Top clienti", "top_clients"),
        ("Domenii suspecte", "suspicious"),
    ]:
        out.append("")
        out.append(f"{title}:")
        for name, count in stats[key] or [("-", 0)]:
            out.append(f" {count:>6} {name}")
    out.append("")
    rate = stats["cache_hit_rate"]
    out.append("Rata de cache: " + ("-" if rate is None else f"{rate:.0%}"))
    for name, avg in stats["avg_ms"].items():
        out.append(f"Timp mediu {name}: " + ("-" if avg is None else f"{avg:.1f} ms"))
    if stats["skipped"]:
        out.append(f"Linii ignorate: {stats['skipped']}")
    return "\n".join(out)

def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    path = argv[0] if argv else DEFAULT_LOG
    try:
        with open(path, encoding="utf-8") as f:
            stats = compute(f)
    except FileNotFoundError:
        print(f"Nu gasesc fisierul {path}. Porneste prima data serverul.")
        return 1
    print(format_report(stats))
    return 1

if __name__ == "__main__":
    sys.exit(main())