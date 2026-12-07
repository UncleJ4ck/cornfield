#!/usr/bin/env bash
# JLY168 AP on ap0, NAT out through the USB tether. 10.88.0.0/24 avoids the
# dead Docker bridge that owns 10.77.0.0/24 and wins the route lookup.
set -u
OUT=/home/user/Desktop/Now/free-time/dev/digital-cluster/capture
RUN=/run/jly168
NET=10.88.0
mkdir -p "$OUT" "$RUN"
exec >>"$OUT/ap.log" 2>&1
echo "=== $(date -Is) ap-up"

[ "$(id -u)" -eq 0 ] || { echo "needs root"; exit 1; }
UP=$(ip route show default | awk '{print $5; exit}')
[ -n "$UP" ] || { echo "no default route, refusing"; exit 1; }
echo "uplink=$UP"
ip link show ap0 >/dev/null 2>&1 && { echo "ap0 exists, run ap-down.sh first"; exit 1; }

# wlan0 is free now, so the AP picks its own channel
CHAN=1
iw dev wlan0 interface add ap0 type __ap addr <ap-bssid> || { echo "iw add failed"; exit 1; }
nmcli dev set ap0 managed no 2>/dev/null
ip addr add $NET.1/24 dev ap0
ip link set ap0 up

cat >"$RUN/hostapd.conf" <<EOF
interface=ap0
driver=nl80211
ssid=JLY168
hw_mode=g
channel=$CHAN
ieee80211n=1
wmm_enabled=1
auth_algs=1
wpa=2
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
wpa_passphrase=12345678
ctrl_interface=$RUN/hostapd
EOF
hostapd -B -t -P "$RUN/hostapd.pid" -f "$OUT/hostapd.log" "$RUN/hostapd.conf" || { echo "hostapd failed"; exit 1; }

dnsmasq --conf-file=/dev/null --interface=ap0 --except-interface=lo --bind-interfaces \
    --listen-address=$NET.1 \
    --dhcp-range=$NET.50,$NET.150,255.255.255.0,12h \
    --dhcp-option=3,$NET.1 --dhcp-option=6,$NET.1 \
    --dhcp-leasefile="$RUN/leases" --no-resolv --server=1.1.1.1 --server=8.8.8.8 \
    --log-queries --log-dhcp --log-facility="$OUT/dnsmasq.log" \
    --pid-file="$RUN/dnsmasq.pid" || { echo "dnsmasq failed"; exit 1; }

sysctl -n net.ipv4.ip_forward >"$RUN/ip_forward.prev"
sysctl -qw net.ipv4.ip_forward=1
echo "$UP" >"$RUN/uplink"
iptables -I INPUT 1 -i ap0 -j ACCEPT
iptables -I FORWARD 1 -i ap0 -o "$UP" -j ACCEPT
iptables -I FORWARD 1 -i "$UP" -o ap0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
iptables -t nat -I POSTROUTING 1 -s $NET.0/24 -o "$UP" -j MASQUERADE

setsid nohup tcpdump -Z root -i ap0 -n -U -w "$OUT/cluster.pcap" >"$OUT/tcpdump.log" 2>&1 &
echo $! >"$RUN/tcpdump.pid"
sleep 2
chown -R user:user "$OUT"

ip route get $NET.103 | head -1
iw dev ap0 info | grep -E 'ssid|channel'
echo "READY net=$NET.0/24 uplink=$UP"
