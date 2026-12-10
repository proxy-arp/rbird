#!/bin/bash
# BFD end-to-end: BGP + BFD between two instances; freezing one peer must drop BGP via BFD
# within the detection time (3 x 50 ms), long before the BGP hold timer.
set -u
cd "$(dirname "$0")/.."
R=./target/release/rbird
D=$(mktemp -d)
fail() { echo "FAIL: $*"; for s in 3291 3292; do $R birdc -s 127.0.0.1:$s show protocols all peer; $R birdc -s 127.0.0.1:$s show bfd sessions; done; ss -tanp 2>/dev/null | grep -E "1137[12]"; ss -uanp 2>/dev/null | grep -E ":378[45]"; cat $D/*.log; exit 1; }
$R -c test/bfd1.conf -s 127.0.0.1:3291 > $D/1.log 2>&1 & P1=$!
$R -c test/bfd2.conf -s 127.0.0.1:3292 > $D/2.log 2>&1 & P2=$!
trap 'kill -CONT $P2 2>/dev/null; kill $P1 $P2 2>/dev/null' EXIT
for i in $(seq 1 20); do sleep 1; $R birdc -s 127.0.0.1:3291 show bfd sessions | grep -q " Up " && break; done
$R birdc -s 127.0.0.1:3291 show bfd sessions
$R birdc -s 127.0.0.1:3291 show bfd sessions | grep -q " Up " || fail "BFD session not up"
$R birdc -s 127.0.0.1:3291 show protocols | grep -q "^peer .*Established" || fail "BGP not established"
echo "OK: BFD Up, BGP Established"
kill -STOP $P2
sleep 1
$R birdc -s 127.0.0.1:3291 show protocols | grep "^peer"
$R birdc -s 127.0.0.1:3291 show protocols | grep -q "^peer .*BFD session down" || fail "BGP not dropped by BFD"
echo "OK: BGP dropped by BFD within 1 s"
echo "ALL BFD TESTS PASSED"
