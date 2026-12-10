#!/bin/bash
# RAdv: rbird advertises on vrb; the Linux host stack in netns "bd" (accept_ra=2) and rdisc6 consume it.
cd "$(dirname "$0")/../.."
. test/igp/netns.sh
R=$PWD/target/release/rbird
L=/tmp/rbird-igp; rm -rf $L; mkdir -p $L
trap cleanup_ns EXIT
BD sysctl -qw net.ipv6.conf.vbd.accept_ra=2 net.ipv6.conf.vbd.autoconf=1 net.ipv6.conf.vbd.accept_ra_rt_info_max_plen=64
BD ip -6 addr flush dev vbd scope global
RB $R -c test/igp/radv_rb.conf -s $L/rb.ctl > $L/rb.log 2>&1 &
fail() { echo "FAIL: $*"; RB $R birdc -s $L/rb.ctl show protocols all ra1; BD ip -6 route; BD ip -6 addr show dev vbd; tail -n 30 $L/rb.log; exit 1; }
has_default() { BD ip -6 route show default | grep -q "via fe80::.* dev vbd proto ra"; }
wait_for "default route from RA" has_default || fail "host did not install default route"
BD ip -6 route show default | grep -q "pref high" || fail "default router preference high not applied"
echo "OK: default router learned (preference high)"
wait_for "SLAAC address" sh -c "ip netns exec bd ip -6 addr show dev vbd | grep -q 'inet6 2001:db8:50:0:'" || fail "no SLAAC address from prefix option"
BD ip -6 addr show dev vbd | grep -A1 "2001:db8:50:0:" | grep -Eq "valid_lft (7[01][0-9]{2}|7200)sec" || fail "valid lifetime 7200 not applied"
echo "OK: SLAAC address with configured lifetimes"
BD ip -6 route show 2001:db8:66::/48 | grep -q "via fe80::.*proto ra.*pref high" || fail "RFC 4191 route not installed"
echo "OK: propagated route (RFC 4191) installed"
[ "$(BD sysctl -n net.ipv6.conf.vbd.mtu)" = 1400 ] || fail "MTU option not applied (IPv6 MTU is $(BD sysctl -n net.ipv6.conf.vbd.mtu))"
echo "OK: MTU option"
out=$(BD rdisc6 -1 -w 3000 vbd 2>&1)
echo "$out"
echo "$out" | grep -q "Recursive DNS server.*2001:db8:50::53" || fail "RDNSS missing"
echo "$out" | grep -q "DNS search list.*example.org" || fail "DNSSL missing"
echo "$out" | grep -Eq "Stateful other conf[a-z.]* *: *Yes" || fail "O flag missing"
echo "OK: solicited RA with RDNSS, DNSSL and O flag"
RB $R birdc -s $L/rb.ctl disable trig >/dev/null
WAIT=20 wait_for "default route gone after trigger loss" sh -c "! ip netns exec bd ip -6 route show default | grep -q 'proto ra'" || fail "default route kept after trigger withdrawn"
echo "OK: trigger withdrawal sends router lifetime 0"
RB $R birdc -s $L/rb.ctl enable trig >/dev/null
wait_for "default route back" has_default || fail "default route not restored with trigger"
RB $R birdc -s $L/rb.ctl disable ra1 >/dev/null
WAIT=10 wait_for "final RA on shutdown" sh -c "! ip netns exec bd ip -6 route show default | grep -q 'proto ra'" || fail "no final RA with lifetime 0"
echo "OK: final RA on protocol shutdown"
echo "ALL RADV TESTS PASSED"
