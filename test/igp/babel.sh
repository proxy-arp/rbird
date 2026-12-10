#!/bin/bash
# Babel interop: rbird <-> BIRD 2 over a veth pair (IPv4 with Next Hop TLV, IPv6).
cd "$(dirname "$0")/../.."
. test/igp/netns.sh
R=$PWD/target/release/rbird
L=/tmp/rbird-igp; rm -rf $L; mkdir -p $L
trap cleanup_ns EXIT
RB $R -c test/igp/babel_rb.conf -s $L/rb.ctl > $L/rb.log 2>&1 &
BD bird -f -c test/igp/babel_bd.conf -s $L/bd.ctl > $L/bd.log 2>&1 &
fail() { echo "FAIL: $*"; echo "== rbird"; RB $R birdc -s $L/rb.ctl show protocols all b1; RB $R birdc -s $L/rb.ctl show route all; tail -n 40 $L/rb.log; echo "== bird"; BD birdc -s $L/bd.ctl show babel neighbors; BD birdc -s $L/bd.ctl show route all; tail -n 40 $L/bd.log; exit 1; }
rb_has() { RB $R birdc -s $L/rb.ctl show route "$1" all | grep -qi "type: babel"; }
bd_has() { BD birdc -s $L/bd.ctl show route "$1" all | grep -qi "type: babel"; }
wait_for "rbird learns 10.72/16" rb_has 10.72.0.0/16 || fail "rbird did not learn IPv4 route from BIRD"
wait_for "rbird learns 2001:db8:72::/48" rb_has 2001:db8:72::/48 || fail "rbird did not learn IPv6 route from BIRD"
wait_for "BIRD learns 10.71/16" bd_has 10.71.0.0/16 || fail "BIRD did not learn IPv4 route from rbird"
wait_for "BIRD learns 2001:db8:71::/48" bd_has 2001:db8:71::/48 || fail "BIRD did not learn IPv6 route from rbird"
echo "OK: Babel routes exchanged both ways"
BD birdc -s $L/bd.ctl show babel neighbors
RB $R birdc -s $L/rb.ctl show route 10.72.0.0/16 all
RB $R birdc -s $L/rb.ctl show route 10.72.0.0/16 all | grep -q "babel_metric: 96" || fail "metric should be 0 + rxcost 96"
RB $R birdc -s $L/rb.ctl show route 10.72.0.0/16 | grep -q "via 10.50.0.2 on vrb" || fail "IPv4 next hop from Next Hop TLV"
RB $R birdc -s $L/rb.ctl show route 2001:db8:72::/48 | grep -q "via fe80::" || fail "IPv6 next hop must be link-local"
BD birdc -s $L/bd.ctl show route 10.73.0.0/16 all
BD birdc -s $L/bd.ctl show route 10.73.0.0/16 all | grep -Eiq "babel[._]metric: 596" || fail "BIRD should see babel_metric 500 + 96"
BD birdc -s $L/bd.ctl show route 10.71.0.0/16 | grep -q "via 10.50.0.1 on vbd" || fail "BIRD IPv4 next hop"
echo "OK: metrics and next hops"
RB ip route show 10.72.0.0/16 | grep -q "via 10.50.0.2 dev vrb proto bird" || fail "Babel route not in kernel"
RB ip -6 route show 2001:db8:72::/48 | grep -q "via fe80::.* dev vrb proto bird" || fail "Babel IPv6 route not in kernel"
echo "OK: Babel routes installed in the kernel"
BD birdc -s $L/bd.ctl disable s4 >/dev/null
WAIT=20 wait_for "retraction" sh -c "! ip netns exec rb $R birdc -s $L/rb.ctl show route 10.72.0.0/16 all | grep -qi 'type: babel'" || fail "retracted route still present"
echo "OK: BIRD retraction reached rbird"
RB $R birdc -s $L/rb.ctl disable s4 >/dev/null
WAIT=20 wait_for "retraction to BIRD" sh -c "! ip netns exec bd birdc -s $L/bd.ctl show route 10.71.0.0/16 all | grep -qi 'type: babel'" || fail "BIRD kept route retracted by rbird"
echo "OK: rbird retraction reached BIRD"
RB $R birdc -s $L/rb.ctl disable b1 >/dev/null
WAIT=20 wait_for "shutdown retraction" sh -c "! ip netns exec bd birdc -s $L/bd.ctl show route 2001:db8:71::/48 all | grep -qi 'type: babel'" || fail "routes stay at BIRD after rbird Babel shutdown"
echo "OK: routes retracted on protocol shutdown"
echo "ALL BABEL INTEROP TESTS PASSED"
