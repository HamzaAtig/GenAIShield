#!/bin/bash
# Second barrier, inside the lab machine: no access to the Mac nor to your local network.
# The first barrier is QEMU, out of reach from here.
set -euo pipefail
OUT=$(ip -o route get 10.0.2.2 | sed -n 's/.* dev \([^ ]*\).*/\1/p')
iptables -N LAB 2>/dev/null || iptables -F LAB
iptables -A LAB -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
iptables -A LAB -p udp -d 10.0.2.3 --dport 53 -j RETURN
iptables -A LAB -p tcp -d 10.0.2.3 --dport 53 -j RETURN
iptables -A LAB -p tcp -d 10.0.2.100 --dport "${1:-443}" -j RETURN
for net in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10; do
  iptables -A LAB -d "$net" -j REJECT
done
for chain in OUTPUT DOCKER-USER; do
  iptables -C "$chain" -o "$OUT" -j LAB 2>/dev/null || iptables -I "$chain" -o "$OUT" -j LAB
done
