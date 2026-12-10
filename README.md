# rbird

An experimental routing daemon written in Rust, targeting compatibility with [BIRD 3.4.0](https://bird.nic.cz/doc/bird-3.4.0.html). Linux is the primary target. **This is a partial port, not a drop-in replacement.** Use it in a lab before considering deployment. See the [compatibility roadmap](ROADMAP.md).

## Quick start

With a current Rust toolchain, build the daemon and validate a checked-in example without starting it:

```sh
cargo build --release --locked
./target/release/rbird -p -c test/a.conf
```

On Linux, try the control socket in an isolated network namespace (requires `unshare` and `ip`):

```sh
unshare -Urn bash -euc '
  ip link set lo up
  tmp=$(mktemp -d)
  trap '\''rm -rf -- "$tmp"'\'' EXIT
  printf "router id 192.0.2.42;\nprotocol device {}\n" > "$tmp/bird.conf"
  ./target/release/rbird -f -c "$tmp/bird.conf" -s "$tmp/bird.ctl" &
  pid=$!
  trap '\''kill "$pid" 2>/dev/null || true; wait "$pid" || true; rm -rf -- "$tmp"'\'' EXIT
  for i in {1..50}; do
    [ ! -S "$tmp/bird.ctl" ] || break
    sleep 0.1
  done
  ./target/release/rbird birdc -s "$tmp/bird.ctl" show status
'
```

## What's implemented

| Area | Current scope |
| --- | --- |
| Routing | IPv4 and IPv6 BGP, dynamic peers, Static, Pipe, multiple tables and BIRD-style filters |
| Linux integration | Device and Direct interface discovery, kernel route import/export through netlink, TCP-MD5 and GTSM |
| Other routing features | RPKI over RTR, BFD, and TABLE_DUMP_V2 MRT snapshots |
| Operations | Unix control socket on Linux, bundled `birdc` subcommand, and optional web UI (`rbird web-setup -c <config>`) |

Feature presence is not parity. OSPF, RIP, Babel, RAdv, Flowspec and L3VPN/MPLS are not implemented. Windows builds are for development and do not provide the Linux networking integration. The Rust daemon runs independently of the upstream C binary.

## Tests

```sh
cargo test --locked --all-targets
```

- [GitHub Actions](https://github.com/proxy-arp/rbird/actions) runs build and test jobs on Linux and Windows and runs Linux integration scenarios for BGP, kernel routes, RPKI, BFD and MRT.
- [`test/bird340_control.py`](test/bird340_control.py) checks the Unix control socket against the original BIRD 3.4.0. Its header shows the command, including the network namespace and paths to the reference binaries.
- See [CONTRIBUTING.md](CONTRIBUTING.md) for what to include in a regression test or bug report.

## Credits

The original rbird source was provided by [@xMatei69](https://github.com/xMatei69) and published with permission. This repository includes subsequent work from its contributors. The [CZ.NIC BIRD project](https://gitlab.nic.cz/labs/bird) defines the compatibility target and provides the reference implementation for testing.
