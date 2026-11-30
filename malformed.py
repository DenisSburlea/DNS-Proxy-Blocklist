import socket

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for data in [b"", b"\x00", b"\xff" * 100, b"hello", b"\x12\x34" + b"\x00" * 10]:
    s.sendto(data, ("127.0.0.1", 5300))
print("Trimis 5 pachete stricate")
