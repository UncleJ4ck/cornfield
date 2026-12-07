#!/usr/bin/env bash
# Tear down the JLY168 AP and the OTA hijack, then put wlan0 back on the
# home network. Reverses everything this session changed on the laptop.
set -u
export PATH=/usr/bin:/usr/sbin:/bin:/sbin
[ "$(id -u)" -eq 0 ] || { echo "needs root"; exit 1; }
RUN=/run/jly168
CON="La_Fibre_dOrange_A1C4"

echo "=== 1. stop OTA server + DNS hijack ==="
[ -f "$RUN/otahttp.pid" ] && kill "$(cat "$RUN/otahttp.pid")" 2>/dev/null
for p in tcpdump dnsmasq hostapd; do
    [ -f "$RUN/$p.pid" ] && kill "$(cat "$RUN/$p.pid")" 2>/dev/null
done
sleep 1

echo "=== 2. remove NAT / forwarding rules ==="
UPL=$(cat "$RUN/uplink" 2>/dev/null || echo enp0s20f0u5i1)
iptables -D INPUT -i ap0 -j ACCEPT 2>/dev/null
iptables -D FORWARD -i ap0 -o "$UPL" -j ACCEPT 2>/dev/null
iptables -D FORWARD -i "$UPL" -o ap0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null
iptables -t nat -D POSTROUTING -s 10.88.0.0/24 -o "$UPL" -j MASQUERADE 2>/dev/null
iptables -t nat -D POSTROUTING -s 10.77.0.0/24 -o wlan0 -j MASQUERADE 2>/dev/null
[ -f "$RUN/ip_forward.prev" ] && sysctl -qw net.ipv4.ip_forward="$(cat "$RUN/ip_forward.prev")"

echo "=== 3. delete the ap0 virtual interface (frees the radio) ==="
iw dev ap0 del 2>/dev/null && echo "  ap0 removed" || echo "  ap0 already gone"

echo "=== 4. undo the 2.4GHz band lock I set earlier ==="
nmcli con modify "$CON" 802-11-wireless.band "" 2>/dev/null

echo "=== 5. reconnect wlan0 to the home network ==="
nmcli radio wifi on 2>/dev/null
nmcli dev set wlan0 managed yes 2>/dev/null
sleep 2
nmcli dev wifi rescan 2>/dev/null; sleep 5
# password supplied by the operator, passed via this file rather than argv history
nmcli dev wifi connect "$CON" password "$WIFI_PSK" ifname wlan0 2>&1 | tail -2

sleep 6
echo
echo "=== result ==="
nmcli -t -f DEVICE,TYPE,STATE,CONNECTION dev status | grep -E '^wlan0|^enp'
ip -4 addr show wlan0 | grep inet || echo "  no IPv4 on wlan0 yet"
ip route show default
echo "--- internet ---"
ping -c2 -W3 1.1.1.1 >/dev/null 2>&1 && echo "  OK" || echo "  no internet yet"
rm -rf "$RUN"
