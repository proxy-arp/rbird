#!/usr/bin/env python3
"""Decode an MRT TABLE_DUMP_V2 file (RFC 6396/8050) and check expected content.
usage: mrt_check.py FILE PREFIX [PREFIX...]   (each PREFIX must be present)"""
import ipaddress, struct, sys

def records(b):
    i = 0
    while i < len(b):
        ts, typ, sub, ln = struct.unpack_from(">IHHI", b, i)
        yield typ, sub, b[i + 12:i + 12 + ln]
        i += 12 + ln
    assert i == len(b), "trailing bytes"

def attrs(d):
    out, i = {}, 0
    while i < len(d):
        fl, code = d[i], d[i + 1]
        if fl & 0x10:
            ln = struct.unpack_from(">H", d, i + 2)[0]; i += 4
        else:
            ln = d[i + 2]; i += 3
        out[code] = d[i:i + ln]; i += ln
    return out

def main():
    b = open(sys.argv[1], "rb").read()
    peers, nets, view = None, {}, None
    for typ, sub, body in records(b):
        assert typ == 13, f"type {typ}"
        if sub == 1:
            nets = {}  # a file may hold several dumps; check the last one
            vl = struct.unpack_from(">H", body, 4)[0]
            view = body[6:6 + vl].decode()
            n = struct.unpack_from(">H", body, 6 + vl)[0]
            peers, j = [], 8 + vl
            for _ in range(n):
                t = body[j]; j += 1
                bid = body[j:j + 4]; j += 4
                al = 16 if t & 1 else 4
                addr = ipaddress.ip_address(body[j:j + al]); j += al
                asn = struct.unpack_from(">I" if t & 2 else ">H", body, j)[0]; j += 4 if t & 2 else 2
                peers.append((addr, asn))
            continue
        assert sub in (2, 4, 8, 10), f"subtype {sub}"
        assert peers is not None, "RIB before PEER_INDEX_TABLE"
        v6, ap = sub in (4, 10), sub in (8, 10)
        plen = body[4]; nb = (plen + 7) // 8
        raw = body[5:5 + nb] + bytes((16 if v6 else 4) - nb)
        net = ipaddress.ip_network((raw, plen))
        cnt = struct.unpack_from(">H", body, 5 + nb)[0]; j = 7 + nb
        for _ in range(cnt):
            pi, _t = struct.unpack_from(">HI", body, j); j += 6
            if ap:
                j += 4
            al = struct.unpack_from(">H", body, j)[0]; j += 2
            a = attrs(body[j:j + al]); j += al
            assert pi < len(peers), "bad peer index"
            nets.setdefault(str(net), []).append((peers[pi], a))
        assert j == len(body), "RIB entry length mismatch"
    print(f"view {view}: {len(peers)} peers, {len(nets)} nets")
    for p in sys.argv[2:]:
        assert p in nets, f"missing {p}"
        (addr, asn), a = nets[p][0]
        path = a.get(2, b"")
        print(f"{p}: peer {addr} AS{asn}, attrs {sorted(a)}, path {path.hex()}")
        assert asn == 65001, "peer AS"
        assert path[2:6] == struct.pack(">I", 65001), "AS_PATH not 4-byte 65001"
        if ":" in p:
            assert 14 in a and a[14][0] in (16, 32), "IPv6 next hop missing"
        else:
            assert 3 in a, "NEXT_HOP missing"
    print("MRT OK")

main()
