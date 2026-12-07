#!/usr/bin/env bash
# Undo everything ap-up.sh did.
set -u
OUT=/home/user/Desktop/Now/free-time/dev/digital-cluster/capture
RUN=/run/jly168
exec >>"$OUT/ap.log" 2>&1
echo "=== $(date -Is) ap-down"

for p in tcpdump dnsmasq hostapd; do
    [ -f "$RUN/$p.pid" ] && kill "$(cat "$RUN/$p.pid")" 2>/dev/null
done
sleep 1
iptables -D INPUT -i ap0 -j ACCEPT 2>/dev/null
UPL=$(cat "$RUN/uplink" 2>/dev/null || echo wlan0); iptables -D FORWARD -i ap0 -o "$UPL" -j ACCEPT 2>/dev/null
iptables -D FORWARD -i "$UPL" -o ap0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null
iptables -t nat -D POSTROUTING -s 10.88.0.0/24 -o "$UPL" -j MASQUERADE 2>/dev/null
[ -f "$RUN/ip_forward.prev" ] && sysctl -qw net.ipv4.ip_forward="$(cat "$RUN/ip_forward.prev")"
iw dev ap0 del 2>/dev/null
chown -R user:user "$OUT"
rm -rf "$RUN"
echo "DOWN"
