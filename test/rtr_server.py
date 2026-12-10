#!/usr/bin/env python3
"""Minimal RPKI-to-Router cache (RFC 8210 v1 / RFC 6810 v0) for tests.

usage: rtr_server.py PORT ROAFILE
ROAFILE lines: "prefix maxlen asn", e.g. "203.0.113.0/24 24 65001".
The file is re-read every second; on change a Serial Notify is sent and
serial queries are answered with Cache Reset (forcing a full resync).
"""
import ipaddress, os, socket, struct, sys, threading, time

PORT, FILE = int(sys.argv[1]), sys.argv[2]
SESSION = 4242
state = {"serial": 1, "roas": [], "mtime": None}
clients = []
lock = threading.Lock()


def load():
    roas = []
    with open(FILE) as f:
        for line in f:
            p = line.split()
            if len(p) == 3:
                roas.append((ipaddress.ip_network(p[0]), int(p[1]), int(p[2])))
    return roas


def pdu(ver, typ, sess, body=b""):
    return struct.pack("!BBHI", ver, typ, sess, 8 + len(body)) + body


def full(ver):
    out = pdu(ver, 3, SESSION)
    for net, maxlen, asn in state["roas"]:
        if net.version == 4:
            out += pdu(ver, 4, 0, struct.pack("!BBBB", 1, net.prefixlen, maxlen, 0) + net.network_address.packed + struct.pack("!I", asn))
        else:
            out += pdu(ver, 6, 0, struct.pack("!BBBB", 1, net.prefixlen, maxlen, 0) + net.network_address.packed + struct.pack("!I", asn))
    if ver >= 1:
        out += pdu(ver, 7, SESSION, struct.pack("!IIII", state["serial"], 5, 2, 30))
    else:
        out += pdu(ver, 7, SESSION, struct.pack("!I", state["serial"]))
    return out


def serve(c):
    ver = 1
    try:
        while True:
            h = c.recv(8, socket.MSG_WAITALL)
            if len(h) < 8:
                return
            ver, typ, _, ln = struct.unpack("!BBHI", h)
            if ln > 8:
                c.recv(ln - 8, socket.MSG_WAITALL)
            with lock:
                if typ == 2:
                    c.sendall(full(ver))
                elif typ == 1:
                    c.sendall(pdu(ver, 8, 0))
    except OSError:
        pass
    finally:
        with lock:
            if (c, ver) in clients:
                clients.remove((c, ver))


def watcher():
    while True:
        try:
            m = os.stat(FILE).st_mtime_ns
            if m != state["mtime"]:
                with lock:
                    state["roas"], state["mtime"] = load(), m
                    state["serial"] += 1
                    for c, v in list(clients):
                        try:
                            c.sendall(pdu(v, 0, SESSION, struct.pack("!I", state["serial"])))
                        except OSError:
                            pass
                print(f"rtr: {len(state['roas'])} ROAs, serial {state['serial']}", flush=True)
        except FileNotFoundError:
            pass
        time.sleep(1)


threading.Thread(target=watcher, daemon=True).start()
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", PORT))
s.listen()
print(f"rtr: listening on {PORT}", flush=True)
while True:
    c, _ = s.accept()
    with lock:
        clients.append((c, 1))
    threading.Thread(target=serve, args=(c,), daemon=True).start()
