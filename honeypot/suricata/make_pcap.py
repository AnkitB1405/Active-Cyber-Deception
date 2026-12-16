#!/usr/bin/env python3
"""Write a one-flow HTTP pcap (handshake, GET, 200, FIN). Usage: make_pcap.py OUT HOST PATH [DST_IP]"""
import struct, sys

def csum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16: s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF

def ip(a): return bytes(int(x) for x in a.split("."))

def pkt(src, dst, sp, dp, seq, ack, flags, data=b""):
    tcp = struct.pack("!HHIIBBHHH", sp, dp, seq, ack, 5 << 4, flags, 65535, 0, 0)
    pseudo = ip(src) + ip(dst) + struct.pack("!BBH", 0, 6, len(tcp) + len(data))
    tcp = tcp[:16] + struct.pack("!H", csum(pseudo + tcp + data)) + tcp[18:]
    h = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(tcp) + len(data), 1, 0, 64, 6, 0) + ip(src) + ip(dst)
    h = h[:10] + struct.pack("!H", csum(h)) + h[12:]
    macs = bytes.fromhex("020000000002020000000001") if src.startswith("10.") else bytes.fromhex("020000000001020000000002")
    return macs + b"\x08\x00" + h + tcp + data

def main(out, host, path, srv="198.51.100.7"):
    cli, cp, sp = "10.0.0.4", 40000, 8000
    req = f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Wget/1.21\r\nConnection: close\r\n\r\n".encode()
    body = b"#!/bin/sh\necho hi\n"
    rsp = f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n".encode() + body
    c, s = 1000, 5000
    P = [(cli, srv, cp, sp, c, 0, 0x02, b""),
         (srv, cli, sp, cp, s, c + 1, 0x12, b""),
         (cli, srv, cp, sp, c + 1, s + 1, 0x10, b""),
         (cli, srv, cp, sp, c + 1, s + 1, 0x18, req),
         (srv, cli, sp, cp, s + 1, c + 1 + len(req), 0x18, rsp),
         (cli, srv, cp, sp, c + 1 + len(req), s + 1 + len(rsp), 0x11, b""),
         (srv, cli, sp, cp, s + 1 + len(rsp), c + 2 + len(req), 0x11, b""),
         (cli, srv, cp, sp, c + 2 + len(req), s + 2 + len(rsp), 0x10, b"")]
    with open(out, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, p in enumerate(P):
            raw = pkt(*p)
            f.write(struct.pack("<IIII", 1700000000 + i // 4, (i % 4) * 1000, len(raw), len(raw)) + raw)

if __name__ == "__main__":
    main(*sys.argv[1:])
