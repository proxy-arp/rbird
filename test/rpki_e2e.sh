#!/bin/bash
# RPKI end-to-end: RTR cache -> ROA table -> roa_check() import filter -> automatic revalidation.
set -u
cd "$(dirname "$0")/.."
R=./target/release/rbird
D=$(mktemp -d)
fail() { echo "FAIL: $*"; for f in $D/*.log; do echo "== $f"; tail -n 40 $f; done; exit 1; }
printf '203.0.113.0/24 24 65001\n198.51.100.0/24 24 65099\n' > $D/roas.txt
python3 -u test/rtr_server.py 11323 $D/roas.txt > $D/rtr.log 2>&1 & P0=$!
sleep 1
$R -c test/rpki_b.conf -s 127.0.0.1:3282 > $D/b.log 2>&1 & P1=$!
$R -c test/rpki_a.conf -s 127.0.0.1:3281 > $D/a.log 2>&1 & P2=$!
trap 'kill $P0 $P1 $P2 2>/dev/null' EXIT
for i in $(seq 1 20); do sleep 1; $R birdc -s 127.0.0.1:3282 show protocols | grep -q "^a .*Established" && break; done
sleep 2
out=$($R birdc -s 127.0.0.1:3282 show route)
echo "$out"
echo "$out" | grep -q "203.0.113.0/24" || fail "valid route missing"
echo "$out" | grep -q "10.66.0.0/16" || fail "unknown route missing"
echo "$out" | grep -q "198.51.100.0/24" && fail "invalid route accepted"
echo "OK: origin validation"
printf '203.0.113.0/24 24 65001\n198.51.100.0/24 24 65001\n10.66.0.0/16 16 65077\n' > $D/roas.txt
sleep 6
out=$($R birdc -s 127.0.0.1:3282 show route)
echo "$out"
echo "$out" | grep -q "198.51.100.0/24" || fail "route not revalidated to valid"
echo "$out" | grep -q "10.66.0.0/16" && fail "route not revalidated to invalid"
echo "OK: automatic revalidation after ROA change"
echo "ALL RPKI TESTS PASSED"
