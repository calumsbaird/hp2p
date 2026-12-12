#!/usr/bin/env bash
# HP2P test bench network: a fake "internet" bridge in the root namespace
# (203.0.113.0/24, Worker + STUN/TURN + proxy on .1) and two clients, each
# behind its own NAT router namespace.
#
#   hp2p-cli-a 10.0.1.2 -- hp2p-nat-a (wan 203.0.113.10) --+
#                                                           +-- hp2pbr 203.0.113.1 (root)
#   hp2p-cli-b 10.0.2.2 -- hp2p-nat-b (wan 203.0.113.20) --+
#
# usage: net.sh up | down
#        net.sh profile <a|b> <open|cone|full|symmetric|udp-blocked|no-udp|tcp-only|proxy-only>
#        net.sh cut <on|off>   drop (or let through again) UDP between the two routers' WAN
#                              addresses: a direct path dies, the Worker and TURN stay up
set -euo pipefail
PUB=203.0.113
BR=hp2pbr

up() {
  ip link add $BR type bridge
  ip addr add $PUB.1/24 dev $BR
  ip link set $BR up
  # Where br_netfilter is loaded (Docker loads it, and sets FORWARD to DROP), traffic
  # across the bridge goes through the host's iptables: let the bench's own through.
  iptables -C FORWARD -i $BR -o $BR -j ACCEPT 2>/dev/null || iptables -I FORWARD -i $BR -o $BR -j ACCEPT
  for s in a b; do
    local n lan nat=hp2p-nat-$s cli=hp2p-cli-$s
    if [ $s = a ]; then n=10 lan=1; else n=20 lan=2; fi
    ip netns add $nat
    ip netns add $cli
    ip link add hp2p-w$s type veth peer name wan netns $nat
    ip link set hp2p-w$s master $BR up
    ip -n $nat link set lo up
    ip -n $nat addr add $PUB.$n/24 dev wan
    ip -n $nat link set wan up
    ip -n $nat link add lan type veth peer name eth0 netns $cli
    ip -n $nat addr add 10.0.$lan.1/24 dev lan
    ip -n $nat link set lan up
    ip -n $cli link set lo up
    ip -n $cli addr add 10.0.$lan.2/24 dev eth0
    ip -n $cli link set eth0 up
    ip -n $cli route add default via 10.0.$lan.1
    ip netns exec $nat sysctl -qw net.ipv4.ip_forward=1
    profile $s open
  done
}

down() {
  for s in a b; do
    ip netns del hp2p-cli-$s 2>/dev/null || true
    ip netns del hp2p-nat-$s 2>/dev/null || true
  done
  ip link del $BR 2>/dev/null || true
  while iptables -D FORWARD -i $BR -o $BR -j ACCEPT 2>/dev/null; do :; done
}

# A profile is what the client's network allows. The NAT itself is Linux
# conntrack: "open" (or "cone") keeps source ports (endpoint-independent mapping,
# port-restricted filtering); "full" is that, and lets any UDP arriving on the
# WAN through to the client (a full cone); "symmetric" randomises the port per
# destination; "udp-blocked" (or "no-udp") drops UDP.
profile() {
  local s=$1 p=$2 x="ip netns exec hp2p-nat-$1 iptables"
  $x -t nat -F
  $x -F FORWARD
  $x -F INPUT
  $x -P FORWARD ACCEPT
  # Like a home router, accept nothing unsolicited on the WAN side. Without this,
  # Linux answers a peer's early hole-punch packet itself and the conntrack entry
  # it makes forces our own outbound packet onto a new port, breaking punching.
  $x -A INPUT -i wan -m conntrack --ctstate NEW -j DROP
  ip netns exec hp2p-nat-$s conntrack -F 2>/dev/null || true
  case $p in
    open|cone)   $x -t nat -A POSTROUTING -o wan -j MASQUERADE ;;
    full)        $x -t nat -A POSTROUTING -o wan -j MASQUERADE
                 $x -t nat -A PREROUTING -i wan -p udp -j DNAT --to-destination "$(cli_ip $s)" ;;
    symmetric)   $x -t nat -A POSTROUTING -o wan -j MASQUERADE --random-fully ;;
    udp-blocked|no-udp) $x -t nat -A POSTROUTING -o wan -j MASQUERADE
                 $x -A FORWARD -i lan -p udp -j DROP ;;
    tcp-only)    $x -t nat -A POSTROUTING -o wan -j MASQUERADE   # stand-in for "only TCP 443"
                 $x -A FORWARD -i lan -p tcp --dport 8787 -j ACCEPT
                 $x -A FORWARD -i lan -j DROP ;;
    proxy-only)  $x -t nat -A POSTROUTING -o wan -j MASQUERADE   # everything must go via the proxy
                 $x -A FORWARD -i lan -p tcp -d $PUB.1 --dport 3128 -j ACCEPT
                 $x -A FORWARD -i lan -j DROP ;;
    *) echo "unknown profile $p" >&2; exit 2 ;;
  esac
}

cli_ip() { if [ "$1" = a ]; then echo 10.0.1.2; else echo 10.0.2.2; fi; }

# Cut the direct way between the two clients, and only that: each router drops
# UDP to and from the other's WAN address. Inserted ahead of the profile's rules
# and removed by "off", so the profile stays as it was.
cut() {
  local on=$1
  for s in a b; do
    local x="ip netns exec hp2p-nat-$s iptables" other
    if [ $s = a ]; then other=$PUB.20; else other=$PUB.10; fi
    while $x -D FORWARD -p udp -d $other -j DROP 2>/dev/null; do :; done
    while $x -D FORWARD -p udp -s $other -j DROP 2>/dev/null; do :; done
    if [ "$on" = on ]; then
      $x -I FORWARD 1 -p udp -d $other -j DROP
      $x -I FORWARD 1 -p udp -s $other -j DROP
    fi
  done
}

"$@"
