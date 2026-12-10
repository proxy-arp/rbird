#!/bin/bash
# OSPFv2 interop: rbird <-> BIRD 2 over a veth pair (broadcast link, DR election,
# HMAC-SHA256 auth, stub networks, type 1/2 externals with tag, retraction).
cd "$(dirname "$0")/../.."
. test/igp/netns.sh
R=$PWD/target/release/rbird
L=/tmp/rbird-igp; rm -rf $L; mkdir -p $L
trap cleanup_ns EXIT
RB ip link add dummy0 type dummy; RB ip link set dummy0 up; RB ip addr add 10.91.0.1/24 dev dummy0
BD ip link add dummy1 type dummy; BD ip link set dummy1 up; BD ip addr add 10.92.0.1/24 dev dummy1
RB $R -c test/igp/ospf_rb.conf -s $L/rb.ctl > $L/rb.log 2>&1 &
BD bird -f -c test/igp/ospf_bd.conf -s $L/bd.ctl > $L/bd.log 2>&1 &
rbc() { RB $R birdc -s $L/rb.ctl "$@"; }
bdc() { BD birdc -s $L/bd.ctl "$@"; }
fail() { echo "FAIL: $*"; echo "== rbird"; rbc show protocols all o1; rbc show ospf neighbors; rbc show ospf lsadb; rbc show route all; tail -n 40 $L/rb.log; echo "== bird"; bdc show ospf neighbors; bdc show ospf lsadb; bdc show route all; tail -n 40 $L/bd.log; exit 1; }
rb_has() { rbc show route "$1" all | grep -q "Type: $2 "; }
bd_has() { bdc show route "$1" all | grep -q "Type: $2 "; }
WAIT=60 wait_for "adjacency Full" sh -c "ip netns exec bd birdc -s $L/bd.ctl show ospf neighbors | grep -q 'Full'" || fail "no Full adjacency at BIRD"
wait_for "rbird sees Full/DR" sh -c "ip netns exec rb $R birdc -s $L/rb.ctl show ospf neighbors | grep -q 'Full/DR'" || fail "rbird neighbor not Full/DR (BIRD has priority 10)"
echo "OK: adjacency Full, BIRD elected DR"
rbc show ospf neighbors
wait_for "rbird learns 10.92/24" rb_has 10.92.0.0/24 OSPF || fail "rbird did not learn BIRD stub network"
wait_for "rbird learns 10.82/16" rb_has 10.82.0.0/16 OSPF-E2 || fail "rbird did not learn BIRD external"
wait_for "BIRD learns 10.91/24" bd_has 10.91.0.0/24 OSPF || fail "BIRD did not learn rbird stub network"
wait_for "BIRD learns 10.81/16" bd_has 10.81.0.0/16 OSPF-E2 || fail "BIRD did not learn rbird E2 external"
wait_for "BIRD learns 10.83/16" bd_has 10.83.0.0/16 OSPF-E1 || fail "BIRD did not learn rbird E1 external"
echo "OK: intra-area and external routes exchanged both ways"
rbc show route 10.92.0.0/24 all
rbc show route 10.92.0.0/24 all | grep -q "ospf_metric1: 20" || fail "intra metric should be 10 (link) + 10 (stub)"
rbc show route 10.92.0.0/24 | grep -q "via 10.50.0.2 on vrb" || fail "intra next hop"
rbc show route 10.82.0.0/16 all
rbc show route 10.82.0.0/16 all | grep -q "ospf_metric2: 777" || fail "E2 metric2 777"
rbc show route 10.82.0.0/16 all | grep -q "ospf_tag: 0x0000002a" || fail "E2 tag 42"
rbc show route 10.82.0.0/16 | grep -q "E2 (150/10/777) \[2a\] \[10.50.0.2\]" || fail "BIRD-style E2 route info"
bdc show route 10.91.0.0/24 all
bdc show route 10.91.0.0/24 all | grep -Eiq "ospf[._]metric1: 12" || fail "BIRD should see 7 + 5"
bdc show route 10.81.0.0/16 all | grep -Eiq "ospf[._]metric2: 10000" || fail "default E2 metric 10000"
bdc show route 10.83.0.0/16 all | grep -Eiq "ospf[._]metric1: 57" || fail "E1 metric 50 + 7"
bdc show route 10.91.0.0/24 | grep -q "via 10.50.0.1 on vbd" || fail "BIRD next hop"
echo "OK: metrics, tags and next hops"
RB ip route show 10.92.0.0/24 | grep -q "via 10.50.0.2 dev vrb proto bird" || fail "OSPF route not in kernel"
RB ip route show 10.82.0.0/16 | grep -q "via 10.50.0.2 dev vrb proto bird" || fail "OSPF external not in kernel"
echo "OK: OSPF routes installed in the kernel"
rbc show protocols all o1 | grep -q "Routes: .* 2 exported" || fail "export counter should be 2 (10.81/16, 10.83/16)"
echo "OK: export statistics"
rbc show ospf interface | grep -q "Designated router (ID): 10.50.0.2" || fail "show ospf interface DR"
rbc show ospf lsadb | grep -Eq "^ 0005  10.82.[0-9.]+ +10.50.0.2 " || fail "lsadb lists BIRD's external LSA"
echo "OK: show ospf interface / lsadb"
bdc disable s4 >/dev/null
WAIT=20 wait_for "external flush" sh -c "! ip netns exec rb $R birdc -s $L/rb.ctl show route 10.82.0.0/16 all | grep -q 'Type: OSPF'" || fail "flushed external still at rbird"
echo "OK: BIRD external flush reached rbird"
rbc disable s4 >/dev/null
WAIT=20 wait_for "flush to BIRD" sh -c "! ip netns exec bd birdc -s $L/bd.ctl show route 10.81.0.0/16 all | grep -q 'Type: OSPF'" || fail "BIRD kept external flushed by rbird"
echo "OK: rbird external flush reached BIRD"
rbc disable o1 >/dev/null
WAIT=20 wait_for "shutdown" sh -c "! ip netns exec bd birdc -s $L/bd.ctl show route 10.91.0.0/24 all | grep -q 'Type: OSPF'" || fail "routes stay at BIRD after rbird OSPF shutdown"
echo "OK: routes withdrawn after protocol shutdown"
echo "ALL OSPF INTEROP TESTS PASSED"
