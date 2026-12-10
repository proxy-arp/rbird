#!/bin/bash
# Shared setup for IGP interop tests: namespaces "rb" (rbird) and "bd" (BIRD) joined by veth
# vrb <-> vbd (10.50.0.1/24, 10.50.0.2/24, link-local IPv6 without DAD delay).
# Usage: source netns.sh; then use RB/BD wrappers. Cleanup runs on exit.
set -u
cleanup_ns() {
  ip netns pids rb 2>/dev/null | xargs -r kill 2>/dev/null
  ip netns pids bd 2>/dev/null | xargs -r kill 2>/dev/null
  ip netns del rb 2>/dev/null; ip netns del bd 2>/dev/null
}
cleanup_ns
ip netns add rb; ip netns add bd
ip link add vrb type veth peer name vbd
ip link set vrb netns rb; ip link set vbd netns bd
for n in rb bd; do
  ip netns exec $n sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0 net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
  ip netns exec $n ip link set lo up
done
ip netns exec rb ip link set vrb up; ip netns exec rb ip addr add 10.50.0.1/24 dev vrb
ip netns exec bd ip link set vbd up; ip netns exec bd ip addr add 10.50.0.2/24 dev vbd
ip netns exec rb ip -6 addr add 2001:db8:50::1/64 dev vrb nodad
ip netns exec bd ip -6 addr add 2001:db8:50::2/64 dev vbd nodad
sleep 1
RB() { ip netns exec rb "$@"; }
BD() { ip netns exec bd "$@"; }
# wait_for DESC CMD...: retry CMD for up to $WAIT seconds
wait_for() { local d=$1; shift; for i in $(seq 1 ${WAIT:-40}); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; echo "FAIL: $d"; return 1; }
