#!/usr/bin/env bash
# Emulated two-NAT network built from Linux network namespaces.
#
#   hy-rv  198.51.100.10/.11  rendezvous (official hysteria-realm-server) + 2 STUN responders
#     |
#   hy-wan (bridge, "the internet")
#     |                     |
#   hy-natA 198.51.100.2   hy-natB 198.51.100.3     iptables MASQUERADE, new inbound dropped
#     | 10.1.0.1            | 10.2.0.1
#   hy-a 10.1.0.2          hy-b 10.2.0.2            server side / client side
#
# Neither host can open any connection to the other: their addresses are
# private, the NATs do no port forwarding and drop unsolicited inbound
# packets. Only UDP hole punching through the NATs connects them.
#
# Usage: sudo scripts/netns-lab.sh up|down|status [symmetric]
# "symmetric" makes both NATs pick a random port per destination.
set -euo pipefail

NS=(hy-wan hy-rv hy-natA hy-natB hy-a hy-b hy-a2)

down() {
  for n in "${NS[@]}"; do ip netns del "$n" 2>/dev/null || true; done
}

nsx() { ip netns exec "$@"; }

link() { # link nsA ifA nsB ifB  (temporary names avoid clashes in the root namespace)
  local t1="hyt$RANDOM" t2="hyt$RANDOM"
  ip link add "$t1" type veth peer name "$t2"
  ip link set "$t1" netns "$1"
  ip link set "$t2" netns "$3"
  nsx "$1" ip link set "$t1" name "$2"
  nsx "$3" ip link set "$t2" name "$4"
  nsx "$1" ip link set "$2" up
  nsx "$3" ip link set "$4" up
}

nat() { # nat ns wanif lanif mode
  local ns=$1 wan=$2 lan=$3 mode=${4:-cone}
  nsx "$ns" sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
  # Keep a secondary address when the primary is removed (address change tests).
  nsx "$ns" sh -c "echo 1 > /proc/sys/net/ipv4/conf/$wan/promote_secondaries"
  if [ "$mode" = symmetric ]; then
    nsx "$ns" iptables -t nat -A POSTROUTING -o "$wan" -j MASQUERADE --random-fully
  else
    nsx "$ns" iptables -t nat -A POSTROUTING -o "$wan" -j MASQUERADE
  fi
  nsx "$ns" iptables -P FORWARD DROP
  nsx "$ns" iptables -A FORWARD -i "$lan" -o "$wan" -j ACCEPT
  nsx "$ns" iptables -A FORWARD -i "$wan" -o "$lan" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  # Nothing may reach the NAT box itself from the WAN side.
  nsx "$ns" iptables -A INPUT -i "$wan" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  nsx "$ns" iptables -A INPUT -i "$wan" -j DROP
}

up() {
  local mode=${1:-cone}
  down
  for n in "${NS[@]}"; do ip netns add "$n"; nsx "$n" ip link set lo up; done
  nsx hy-wan ip link add br0 type bridge
  nsx hy-wan ip link set br0 up
  for p in rv natA natB; do
    link hy-wan "w-$p" "hy-$p" wan0
    nsx hy-wan ip link set "w-$p" master br0
  done
  nsx hy-rv ip addr add 198.51.100.10/24 dev wan0
  nsx hy-rv ip addr add 198.51.100.11/24 dev wan0
  nsx hy-natA ip addr add 198.51.100.2/24 dev wan0
  nsx hy-natB ip addr add 198.51.100.3/24 dev wan0

  link hy-natA lan0 hy-a eth0
  nsx hy-natA ip addr add 10.1.0.1/24 dev lan0
  nsx hy-a ip addr add 10.1.0.2/24 dev eth0
  nsx hy-a ip route add default via 10.1.0.1
  # A second host behind natA, for the same-NAT test.
  link hy-natA lan1 hy-a2 eth0
  nsx hy-natA ip addr add 10.1.1.1/24 dev lan1
  nsx hy-a2 ip addr add 10.1.1.2/24 dev eth0
  nsx hy-a2 ip route add default via 10.1.1.1

  link hy-natB lan0 hy-b eth0
  nsx hy-natB ip addr add 10.2.0.1/24 dev lan0
  nsx hy-b ip addr add 10.2.0.2/24 dev eth0
  nsx hy-b ip route add default via 10.2.0.1

  nat hy-natA wan0 lan0 "$mode"
  # The two LANs behind natA can reach each other (a home router with two
  # LAN segments). natA does NOT hairpin: traffic from a LAN to natA's own
  # public address is not translated back inside.
  nsx hy-natA iptables -A FORWARD -i lan0 -o lan1 -j ACCEPT
  nsx hy-natA iptables -A FORWARD -i lan1 -o lan0 -j ACCEPT
  nsx hy-natA iptables -A FORWARD -i lan1 -o wan0 -j ACCEPT
  nsx hy-natA iptables -A FORWARD -i wan0 -o lan1 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  nat hy-natB wan0 lan0 "$mode"
  echo "lab up ($mode NAT)"
}

status() {
  for n in hy-a hy-b; do echo "== $n"; nsx "$n" ip -4 addr show | grep inet; done
  nsx hy-natA iptables -t nat -S POSTROUTING
}

case "${1:-}" in
  up) up "${2:-cone}" ;;
  down) down ;;
  status) status ;;
  *) echo "usage: $0 up [symmetric]|down|status"; exit 2 ;;
esac
