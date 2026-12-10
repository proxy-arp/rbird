#!/bin/bash
# RIPv2 (keyed MD5) + RIPng interop: rbird <-> BIRD 2 over a veth pair.
cd "$(dirname "$0")/../.."
. test/igp/netns.sh
R=$PWD/target/release/rbird
L=/tmp/rbird-igp; rm -rf $L; mkdir -p $L
trap cleanup_ns EXIT
RB $R -c test/igp/rip_rb.conf -s $L/rb.ctl > $L/rb.log 2>&1 &
BD bird -f -c test/igp/rip_bd.conf -s $L/bd.ctl > $L/bd.log 2>&1 &
fail() { echo "FAIL: $*"; echo "== rbird"; RB $R birdc -s $L/rb.ctl show route all; tail -n 40 $L/rb.log; echo "== bird"; BD birdc -s $L/bd.ctl show route all; tail -n 40 $L/bd.log; exit 1; }
rb_has() { RB $R birdc -s $L/rb.ctl show route "$@" | grep -q "$1"; }
bd_has() { BD birdc -s $L/bd.ctl show route "$1" all | grep -qi "type: rip"; }
wait_for "rbird learns 10.62/16" rb_has 10.62.0.0/16 || fail "rbird did not learn RIPv2 route from BIRD"
wait_for "BIRD learns 10.61/16" bd_has 10.61.0.0/16 || fail "BIRD did not learn RIPv2 route from rbird"
wait_for "rbird learns 2001:db8:62::/48" rb_has 2001:db8:62::/48 || fail "rbird did not learn RIPng route"
wait_for "BIRD learns 2001:db8:61::/48" bd_has 2001:db8:61::/48 || fail "BIRD did not learn RIPng route"
echo "OK: RIPv2 (MD5) and RIPng routes exchanged both ways"
RB $R birdc -s $L/rb.ctl show route 10.62.0.0/16 all
RB $R birdc -s $L/rb.ctl show route 10.62.0.0/16 all | grep -q "rip_metric: 2" || fail "metric should be 1 (BIRD) + 1 (link cost) = 2"
RB $R birdc -s $L/rb.ctl show route 10.62.0.0/16 | grep -q "via 10.50.0.2 on vrb" || fail "next hop"
RB $R birdc -s $L/rb.ctl show route 2001:db8:62::/48 | grep -q "via fe80::" || fail "RIPng next hop must be link-local"
BD birdc -s $L/bd.ctl show route 10.63.0.0/16 all
BD birdc -s $L/bd.ctl show route 10.63.0.0/16 all | grep -Eiq "rip[._]metric: 6" || fail "exported rip_metric 5 + 1 at BIRD"
BD birdc -s $L/bd.ctl show route 10.63.0.0/16 all | grep -Eiq "rip[._]tag: 0*7" || fail "rip_tag not carried"
echo "OK: metrics, tags and next hops"
RB ip route show 10.62.0.0/16 | grep -q "via 10.50.0.2 dev vrb proto bird" || fail "RIP route not in kernel"
RB ip -6 route show 2001:db8:62::/48 | grep -q "via fe80::.* dev vrb proto bird" || fail "RIPng route not in kernel"
echo "OK: RIP routes installed in the kernel"
BD birdc -s $L/bd.ctl disable s4 >/dev/null
WAIT=20 wait_for "withdrawal" sh -c "! ip netns exec rb $R birdc -s $L/rb.ctl show route 10.62.0.0/16 all | grep -qi 'type: rip'" || fail "withdrawn route still present (triggered update)"
echo "OK: withdrawal propagated by triggered update"
RB $R birdc -s $L/rb.ctl disable s4 >/dev/null
WAIT=20 wait_for "withdrawal to BIRD" sh -c "! ip netns exec bd birdc -s $L/bd.ctl show route 10.61.0.0/16 all | grep -qi 'type: rip'" || fail "BIRD kept route withdrawn by rbird"
echo "OK: rbird withdrawal reached BIRD"
echo "ALL RIP INTEROP TESTS PASSED"
