#!/usr/bin/env python3
"""Decode MRT BGP4MP records (RFC 6396 4.4) and check a session was dumped:
FSM reaches Established and OPEN, KEEPALIVE and UPDATE messages were received."""
import ipaddress, struct, sys

b = open(sys.argv[1], "rb").read()
i, states, msgs = 0, [], []
while i < len(b):
    ts, typ, sub, ln = struct.unpack_from(">IHHI", b, i)
    body = b[i + 12:i + 12 + ln]
    i += 12 + ln
    assert typ == 16 and sub in (4, 5, 9), f"type {typ}/{sub}"
    peer_as, local_as, _ifx, afi = struct.unpack_from(">IIHH", body, 0)
    al = 4 if afi == 1 else 16
    peer = ipaddress.ip_address(body[12:12 + al])
    rest = body[12 + 2 * al:]
    if sub == 5:
        states.append(struct.unpack(">HH", rest))
    else:
        assert rest[:16] == b"\xff" * 16, "marker"
        mlen, mtyp = struct.unpack_from(">HB", rest, 16)
        assert mlen == len(rest), "BGP length"
        msgs.append(mtyp)
assert i == len(b), "trailing bytes"
print(f"peer {peer} AS{peer_as} local AS{local_as}: states {states}, msg types {sorted(set(msgs))}")
assert local_as == 65002 and peer_as == 65001, "AS numbers"
assert (5, 6) in states, "no OpenConfirm -> Established"
for t in (1, 2, 4):
    assert t in msgs, f"message type {t} not dumped"
print("BGP4MP OK")
