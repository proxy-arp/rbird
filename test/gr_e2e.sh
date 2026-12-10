#!/bin/bash
# Graceful restart of rbird itself (RFC 4724 restarting speaker):
# A `graceful restart` -> B keeps A's routes; A restarts with -R -> recovery ends on
# B's End-of-RIB and the session is back with fresh routes.
set -u
cd "$(dirname "$0")/.."
R=./target/release/rbird
D=$(mktemp -d)
fail() { echo "FAIL: $*"; for f in $D/*.log; do echo "== $f"; tail -n 30 $f; done; exit 1; }
A="-s 127.0.0.1:3491"; B="-s 127.0.0.1:3492"
sed "s/hold time 30;/hold time 30; graceful restart on;/" test/a.conf > $D/a.conf
$R -c $D/a.conf $A > $D/a.log 2>&1 & PA=$!
$R -c test/b.conf $B > $D/b.log 2>&1 & PB=$!
trap 'kill $PA $PB 2>/dev/null' EXIT
up() { for i in $(seq 1 25); do sleep 1; $R birdc $B show route 203.0.113.0/24 | grep -q 65001 && return 0; done; return 1; }
up || fail "initial session"
$R birdc $A graceful restart | grep -q "Graceful restart requested" || fail "graceful restart command"
sleep 2
$R birdc $B show protocols all a | grep -i "graceful restart" || fail "B did not enter neighbor GR"
$R birdc $B show route 203.0.113.0/24 | grep -q 65001 || fail "B dropped A's routes"
echo "OK: B keeps routes during A's restart"
$R -R -c $D/a.conf $A > $D/a2.log 2>&1 & PA=$!
for i in $(seq 1 25); do sleep 1; $R birdc $B show protocols | grep -q "^a .*Established" && break; done
$R birdc $B show protocols | grep -q "^a .*Established" || fail "session after restart"
up || fail "routes after restart"
for i in $(seq 1 10); do grep -q "recovery done (all channels ready)" $D/a2.log && break; sleep 1; done
grep "recovery" $D/a2.log
grep -q "recovery done (all channels ready)" $D/a2.log || fail "recovery did not end on End-of-RIB"
$R birdc $A show status | grep -q "recovery in progress" && fail "status still shows recovery"
echo "ALL GR TESTS PASSED"
