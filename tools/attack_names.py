"""Trimite nume DNS ciudate către proxy. Apoi verifică logs/queries.log și dashboard-ul."""

import socket
import struct

HOST, PORT = "127.0.0.1", 5300
RCODES = {0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN"}


def raw_query(labels, qtype=1, qid=0x1234):
    """Construiește manual un pachet DNS, cu etichete arbitrare (octeți)."""
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(label)]) + label for label in labels) + b"\x00"
    return header + qname + struct.pack("!HH", qtype, 1)


def send(data):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        s.sendto(data, (HOST, PORT))
        try:
            return s.recvfrom(4096)[0]
        except TimeoutError:
            return None


CASES = [
    (
        "domeniu blocat cu majuscule (trebuie NXDOMAIN)",
        [b"AD", b"DoubleClick", b"NET"],
        1,
    ),
    ("linie nouă într-o etichetă", [b"evil\nFAKE", b"test"], 1),
    ("spații într-o etichetă", [b"a b c", b"test"], 1),
    ("secvență ESC (culori în terminal)", [b"x\x1b[31mred", b"test"], 1),
    ("octet nul", [b"a\x00b", b"test"], 1),
    ("etichetă de 63 de octeți", [b"a" * 63, b"test"], 1),
    ("etichetă script", [b"<script>alert(1)</script>", b"test"], 1),
    ("fără etichete (rădăcina)", [], 1),
    ("tip AAAA", [b"google", b"com"], 28),
    ("tip necunoscut (9999)", [b"google", b"com"], 9999),
]

for name, labels, qtype in CASES:
    reply = send(raw_query(labels, qtype))
    result = "fără răspuns" if reply is None else RCODES.get(reply[3] & 0x0F, "?")
    print(f"{name:<50} -> {result}")
