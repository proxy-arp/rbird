#!/bin/bash
# MRT end-to-end: routes learned over BGP are dumped by `protocol mrt` and `mrt dump`,
# then decoded independently by test/mrt_check.py.
set -u
cd "$(dirname "$0")/.."
R=./target/release/rbird
D=$(mktemp -d)
PY=python3; $PY -c 1 2>/dev/null || PY=python
fail() { echo "FAIL: $*"; cat $D/*.log; exit 1; }
rm -f target/mrt-*.mrt
$R -c test/a.conf -s 127.0.0.1:3391 > $D/a.log 2>&1 & P1=$!
$R -c test/mrt_b.conf -s 127.0.0.1:3392 > $D/b.log 2>&1 & P2=$!
trap 'kill $P1 $P2 2>/dev/null' EXIT
for i in $(seq 1 20); do sleep 1; $R birdc -s 127.0.0.1:3392 show route 203.0.113.0/24 | grep -q 65001 && break; done
sleep 2
$PY test/mrt_check.py target/mrt-master4.mrt 203.0.113.0/24 198.51.100.0/24 || fail "periodic master4 dump"
$PY test/mrt_check.py target/mrt-master6.mrt 2001:db8:a::/48 || fail "periodic master6 dump"
$R birdc -s 127.0.0.1:3392 mrt dump table master4 to "\"$D/cli.mrt\"" where "net ~ 203.0.113.0/24"
$PY test/mrt_check.py $D/cli.mrt 203.0.113.0/24 || fail "mrt dump CLI"
$PY test/bgp4mp_check.py target/mrt-bgp4mp.mrt || fail "mrtdump BGP4MP"
echo "ALL MRT TESTS PASSED"
