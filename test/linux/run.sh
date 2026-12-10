#!/bin/bash
# Linux integration test (needs root): TCP-MD5 + TTL security BGP session over loopback,
# kernel export into table 100, direct routes from a dummy interface, UNIX control socket.
set -u
cd "$(dirname "$0")/../.."
R=./target/release/rbird
D=/tmp/rbird-it
rm -rf $D; mkdir -p $D
fail() { echo "FAIL: $*"; exit 1; }
ip link add rbdummy0 type dummy && ip link set rbdummy0 up && ip addr add 10.99.0.1/24 dev rbdummy0
ip addr add 127.0.0.2/8 dev lo 2>/dev/null || true
$R -c test/linux/r1.conf -s $D/r1.ctl & P1=$!
$R -c test/linux/r2.conf -s $D/r2.ctl & P2=$!
trap 'kill $P1 $P2 2>/dev/null; ip link del rbdummy0 2>/dev/null' EXIT
up=""
for i in $(seq 1 30); do
  sleep 1
  if $R birdc -s $D/r2.ctl show protocols | grep -q "r1 .*Established"; then up=1; break; fi
done
$R birdc -s $D/r1.ctl show protocols all r2 | head -20
[ -n "$up" ] || fail "BGP session with MD5 + TTL security did not come up"
echo "OK: BGP Established (MD5 + GTSM) over UNIX control socket"
sleep 2
$R birdc -s $D/r2.ctl show route
$R birdc -s $D/r2.ctl show route | grep -q "10.99.0.0/24" || fail "direct route from dummy interface not received"
echo "OK: direct route learned from interface"
ip route show table 100
ip route show table 100 proto bird | grep -q "198.51.100.0/24" || fail "kernel table 100 missing 198.51.100.0/24"
ip route show table 100 proto bird | grep -q "10.99.0.0/24" || fail "kernel table 100 missing 10.99.0.0/24"
echo "OK: routes installed into kernel table 100"
# withdraw: disable static on r1 -> route must leave the kernel
$R birdc -s $D/r1.ctl disable static1 >/dev/null
sleep 3
ip route show table 100 proto bird | grep -q "198.51.100.0/24" && fail "withdrawn route still in kernel"
echo "OK: withdrawal removed from kernel"
$R birdc -s $D/r2.ctl show protocols
kill $P2; wait $P2 2>/dev/null
sleep 1
ip route show table 100 proto bird | grep -q . && fail "routes left in kernel after shutdown (persist off)"
echo "OK: kernel routes removed on shutdown"
echo "ALL LINUX TESTS PASSED"
