# rbird — BIRD-style BGP daemon in Rust

Rust implementation targeting compatibility with upstream **BIRD 3.4.0** ([release commit](https://gitlab.nic.cz/labs/bird/-/commit/c3669497e3949b942d86d07e343092cc439b4659), [user guide](https://bird.nic.cz/doc/bird-3.4.0.html)). This is a partial port, not a drop-in replacement: the existing implementation is BGP-focused and much of its config syntax was carried forward from BIRD 2.x.

The upstream C binary is a test reference only; `rbird` does not link or execute it. The first compatibility slice is Linux Unix control sockets with BIRD 3.4.0 framing for `show status`. Other CLI commands, configuration semantics, routing protocols and OS routing integration are not covered by that compatibility claim.

## Credits

The original `rbird` source was provided by [@xMatei69](https://github.com/xMatei69) and is published with permission. The initial import includes subsequent compatibility work; publication does not imply authorship of the original code by the repository owner.

## Build / run

```sh
. ./env.sh                      # PATH for cargo + mingw (Windows GNU toolchain)
cargo build --release
./target/release/rbird -p -c bird.conf           # check config
./target/release/rbird -c bird.conf -s 127.0.0.1:3179
./target/release/rbird birdc -s 127.0.0.1:3179   # interactive client
./target/release/rbird birdc show route all      # one-shot command
```

Example: `test/a.conf` + `test/b.conf` are two instances that peer over localhost.

## What it does

- **BGP-4**: FSM, OPEN/KEEPALIVE/UPDATE/NOTIFICATION/ROUTE-REFRESH, IPv4 + IPv6 (MP-BGP), 4-byte ASN (AS4_PATH merge),
  ADD-PATH rx/tx, extended messages, extended next hop, enhanced route refresh, graceful restart (receiver side, Hard Reset),
  LLGR capability, hostname, BGP roles + OTC (RFC 9234), RFC 7606 treat-as-withdraw, route reflection (originator/cluster list),
  confederations, rs client, AS loop detection, `allow local as`, `enforce first as`, next hop self/keep/address,
  import/receive/export limits (warn/block/restart/disable), error wait backoff, passive, multihop, collision handling.
- **Tables**: master4/master6 + extra tables, BIRD best-path selection (preference, local_pref, AS path, origin, MED, eBGP>iBGP,
  IGP metric, router id, cluster list, peer address).
- **Protocols**: bgp, static (via/ECMP/recursive/blackhole/unreachable/prohibit + per-route attributes), pipe, device, direct, kernel*.
- **Filters**: full BIRD-style language — `filter`, `function` (params, return, recursion), `define`, if/else, case, for,
  sets (`[10.0.0.0/8+, (65000,*), 1..5]`), path masks `[= * 65000 ? =]`, communities / ext / large, methods (`.len`, `.first`,
  `.add`, `.delete`, `.filter`, `.prepend`, ...), `defined()`, `unset()`, print.
- **CLI**: `show status|protocols [all]|route [all|for|table|protocol|where|filter|export|filtered|count|primary]|symbols|memory`,
  `enable|disable|restart`, `reload [in|out]`, `configure [soft|check]`, `eval`, `down`.

## Platform limitations (Windows)

- `kernel` does not write the OS routing table; it keeps the synced FIB view (export stats visible).
- No TCP-MD5 (`password` is accepted and ignored with a warning), no TTL security, no BFD.
- Control socket is TCP on localhost instead of a UNIX socket.
- `neighbor range` (dynamic BGP) accepts connections into one protocol instead of spawning instances.
- OSPF, RIP, Babel, RPKI and the other non-BGP protocols are not implemented (they are skipped with a warning).
