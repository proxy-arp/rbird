# rbird — a BIRD-compatible routing daemon in Rust

rbird speaks BIRD's configuration language, filter language and control protocol, so existing
`bird.conf` files and `birdc` habits carry over. It's written in safe, async Rust and adds a built-in
web UI, dynamic BGP, RPKI and Linux kernel integration on top.

## Install / build

```sh
cargo build --release
sudo install -m755 target/release/rbird /usr/local/sbin/rbird
```

On Windows (development only) run `. ./env.sh` first to put cargo + MinGW on `PATH`.

## Run

```sh
rbird -p -c /etc/rbird.conf          # check the configuration and exit
sudo rbird -c /etc/rbird.conf        # start (control socket /run/rbird.ctl)
rbird birdc                          # interactive client (birdc-compatible)
rbird birdc show protocols all       # one-shot command; exit status 1 on error
```

Signals: `SIGTERM`/`SIGINT` shut down cleanly (kernel routes are removed unless `persist`),
`SIGHUP` reloads the configuration like `birdc configure`.

`-s` accepts a UNIX socket path (default `/run/rbird.ctl` on Linux) or `host:port` for TCP.

### Web UI

```sh
rbird web-setup -c /etc/rbird.conf   # asks for user, password, listen address (default 127.0.0.1:8179)
```

This creates `rbird-web.json` next to the config. The daemon starts the UI automatically when that file exists.
It covers a dashboard, protocols, routes, config editing with check/apply, a console, logs and password change.
Logins use argon2 password hashes, HttpOnly session cookies and CSRF protection, and lock out an IP after repeated failures.
For scripted setups, set `RBIRD_WEB_PASSWORD` (plus optionally `RBIRD_WEB_USER` and `RBIRD_WEB_LISTEN`).

## Features

- **BGP-4**: IPv4 + IPv6 (MP-BGP), 4-byte ASN, ADD-PATH rx/tx, extended messages, extended next hop,
  route refresh + enhanced route refresh, graceful restart (receiver), LLGR capability, hostname capability,
  BGP roles + OTC (RFC 9234), RFC 7606 error handling, route reflection, confederations, route server clients,
  `allow local as`, `enforce first as`, `next hop self/keep/address`, import/receive/export limits,
  error wait backoff, passive, multihop, collision handling.
- **Dynamic BGP**: `neighbor range 10.0.0.0/24` spawns one instance per peer (`dynamic name "peer"; dynamic name digits 2;`).
  Instances disappear when their session ends and survive reconfiguration.
- **Security** (Linux): TCP-MD5 (`password "..."`), GTSM (`ttl security on`), multihop TTL.
- **RPKI**: `roa4 table r4;`, `protocol rpki { roa4 { table r4; }; remote "rtr.example" port 323; }` with an RTR v1 client
  that falls back to v0, `roa_check(r4, net, bgp_path.last)` and `roa_check(r4)`, and `ROA_VALID/INVALID/UNKNOWN`.
  When ROAs change, imports are re-validated automatically (`rpki reload`, on by default). `show route table r4` lists ROAs.
- **BFD** (RFC 5880/5881/5883): `protocol bfd { interface "*" { min rx interval 20 ms; min tx interval 50 ms; multiplier 3; }; multihop { ... }; neighbor 192.0.2.1; }`
  and `bfd on|graceful` in BGP. Authentication: `authentication simple|keyed md5|keyed sha1|meticulous keyed md5|meticulous keyed sha1; password "x" { id 5; };`. Sessions use jittered transmission, slow timers until Up and a Poll/Final sequence.
  A BFD failure drops BGP in milliseconds (Cease / "BFD session down"). Run `show bfd sessions` to see them.
- **MRT** (RFC 6396 TABLE_DUMP_V2, RFC 8050 ADD-PATH): `protocol mrt { table "master*"; filename "/var/log/bird/%N-%F-%T.mrt"; period 300; where net.len <= 24; }`
  dumps all routes of the matching tables periodically; `mrt dump table master4 to "/tmp/rib.mrt" [filter F | where ...]`
  dumps on demand. Files open with bgpdump/bgpkit. `always add path` forces ADD-PATH records.
- **Graceful restart of rbird itself** (RFC 4724 restarting speaker): `birdc graceful restart` stops without
  NOTIFICATIONs and leaves kernel routes in place; start again with `rbird -R`. BGP then sends Restart State and
  Forwarding bits, defers its export until every peer sent End-of-RIB (or `graceful restart wait`, default 240 s),
  and the kernel protocol keeps the old routes until recovery ends. `show status` shows the progress.
- **mrtdump** (BGP4MP): `mrtdump "/var/log/bird/bgp.mrt"; mrtdump protocols { states, messages };` logs received
  BGP messages and FSM transitions of every BGP session; per-protocol `mrtdump all|off|{ ... };` overrides it.
- **RIP** (RFC 2453 RIPv2, RFC 2080 RIPng): `protocol rip [ng] { interface "eth*" { metric 2; update time 30; authentication cryptographic; password "k"; }; }`
  with plaintext and keyed MD5 auth, split horizon / poison reverse, triggered updates, `rip_metric` / `rip_tag`. Interop-tested against BIRD 2.
- **OSPFv2** (RFC 2328): `protocol ospf v2 { ipv4 { export all; }; area 0 { interface "eth*" { type broadcast; cost 10; hello 10; authentication cryptographic; password "k" { algorithm hmac sha256; }; }; stubnet 192.0.2.0/24; }; }`
  with broadcast (DR/BDR election), point-to-point and point-to-multipoint links, multiple areas with ABR summaries, stub areas,
  plaintext / keyed MD5 / HMAC-SHA (RFC 5709) authentication, type 1/2 externals with `ospf_metric1` / `ospf_metric2` / `ospf_tag`, ECMP,
  `show ospf [neighbors|interface|lsadb]`. Interop-tested against BIRD 2. OSPFv3, NSSA translation and virtual links are not implemented yet.
- **Babel** (RFC 8966, RFC 9229 v4-via-v6): `protocol babel { ipv4 { export all; }; ipv6 { export all; }; interface "eth*" { type wired; hello interval 4 s; }; interface "wlan*" { type wireless; }; }`.
  2-out-of-3 (wired) and ETX (wireless) link costs, feasibility distances, seqno requests on starvation and forwarding,
  prefix compression, mandatory sub-TLV handling, `babel_metric`. Interop-tested against BIRD 2. MAC authentication (RFC 8967) is not implemented yet.
- **RAdv** (RFC 4861, RFC 4191, RFC 8106): `protocol radv { ipv6 { export all; }; trigger 2001:db8::/32; propagate routes yes;
  rdnss 2001:db8::53; dnssl "example.org"; interface "eth*" { max ra interval 600; managed yes; prefix 2001:db8:1::/64 { valid lifetime 7200; }; }; }`.
  Advertises interface prefixes (or configured ones, `skip` to hide), M/O flags, MTU, default router lifetime/preference,
  RDNSS/DNSSL, and exported routes as Route Information options (`ra_preference = RA_PREF_HIGH; ra_lifetime = 900;`).
  Answers Router Solicitations, rate-limits per RFC 4861 6.2, and sends a final RA with lifetime 0 on shutdown.
  The `trigger` route makes rbird a default router only while that route exists.
- **Kernel** (Linux netlink): exports best routes to any kernel table (`kernel table N`, `metric`) as `proto bird`.
  It rescans periodically and repairs drift, can learn foreign routes (`learn`), and removes its routes on shutdown unless `persist`.
- **Device / Direct** (Linux netlink): interface tracking; connected networks for interfaces matching `interface "eth*", "-lo"`.
- **Tables**: master4/master6 + extra tables, BIRD best-path selection.
- **Protocols**: bgp, static (via / ECMP / recursive / blackhole / unreachable / prohibit + attributes), pipe, kernel,
  device, direct, rpki, bfd, mrt, rip, babel, radv, ospf.
- **Filters**: the BIRD filter language: `filter`, `function` (params, return, recursion), `define`, if/else, case, for,
  sets, path masks, standard / extended / large communities, methods, `defined()`, `unset()`, `print`.
- **CLI** (BIRD reply framing and codes): `show status | protocols [all] | route [all|for|table|protocol|where|filter|export|
  filtered|count|primary] | interfaces | symbols | memory`, `enable | disable | restart`, `reload [in|out]`,
  `configure [soft|check]`, `eval`, `down`.

## Tests

- `cargo test`: unit tests plus a UNIX control-socket framing test against BIRD 3.4 output.
- `test/linux/run.sh` (root, Linux, also runs in CI) covers a BGP session with MD5 + GTSM, direct routes from a dummy
  interface, kernel install/withdraw in table 100, and cleanup on SIGTERM.
- `test/rtr_server.py` is a minimal RTR cache. `test/rpki_a.conf` + `test/rpki_b.conf` exercise route origin validation end to end.
- `test/igp/rip.sh`, `test/igp/babel.sh` and `test/igp/ospf.sh` (RIP, Babel and OSPF against BIRD 2) and `test/igp/radv.sh` (RAdv against the Linux host stack and `rdisc6`) run in network namespaces in CI.
- Localhost pairs: `test/a.conf` + `test/b.conf` (BGP), `test/dyn.conf` + `test/p2.conf`/`p3.conf` (dynamic BGP).

## Not implemented yet

OSPFv3 and OSPF NSSA/virtual links, Babel MAC authentication, Flowspec, L3VPN/MPLS, RPKI over SSH.
 These protocol blocks are currently skipped with a warning. See `ROADMAP.md`.
