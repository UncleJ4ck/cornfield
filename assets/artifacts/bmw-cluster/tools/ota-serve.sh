#!/usr/bin/env bash
# Serve our own firmware to the cluster by pointing api.sntron.cn at the laptop.
#   up   : hijack DNS + start the HTTP server
#   down : undo both, cluster goes back to the vendor
set -u
export PATH=/usr/bin:/usr/sbin:/bin:/sbin
[ "$(id -u)" -eq 0 ] || { echo "needs root"; exit 1; }

D=/home/user/Desktop/Now/free-time/dev/digital-cluster
OUT=$D/firmware/custom
RUN=/run/jly168
LOG=$D/capture/ota-serve.log
ACTION="${1:-up}"

if [ "$ACTION" = "down" ]; then
    [ -f "$RUN/otahttp.pid" ] && kill "$(cat "$RUN/otahttp.pid")" 2>/dev/null
    rm -f "$RUN/otahttp.pid" /etc/NetworkManager/dnsmasq-shared.d/sntron.conf
    # restart our dnsmasq without the hijack
    [ -f "$RUN/dnsmasq.pid" ] && kill "$(cat "$RUN/dnsmasq.pid")" 2>/dev/null
    sleep 1
    dnsmasq --conf-file=/dev/null --interface=ap0 --except-interface=lo --bind-interfaces \
        --listen-address=10.88.0.1 --dhcp-range=10.88.0.50,10.88.0.150,255.255.255.0,12h \
        --dhcp-option=3,10.88.0.1 --dhcp-option=6,10.88.0.1 \
        --dhcp-leasefile="$RUN/leases" --no-resolv --server=1.1.1.1 --server=8.8.8.8 \
        --log-queries --log-dhcp --log-facility="$D/capture/dnsmasq.log" \
        --pid-file="$RUN/dnsmasq.pid"
    echo "DOWN: vendor DNS restored, local server stopped"
    exit 0
fi

ZIP=$(ls -t "$OUT"/JLY_Dash-BMW-*.zip 2>/dev/null | head -1)
[ -n "$ZIP" ] || { echo "no custom package in $OUT"; exit 1; }
[ -f "$OUT/bmw.json" ] || { echo "no manifest"; exit 1; }
echo "serving: $(basename "$ZIP")"

# --- 1. DNS hijack: api.sntron.cn -> us ---
kill "$(cat "$RUN/dnsmasq.pid" 2>/dev/null)" 2>/dev/null; sleep 1
dnsmasq --conf-file=/dev/null --interface=ap0 --except-interface=lo --bind-interfaces \
    --listen-address=10.88.0.1 --dhcp-range=10.88.0.50,10.88.0.150,255.255.255.0,12h \
    --dhcp-option=3,10.88.0.1 --dhcp-option=6,10.88.0.1 \
    --dhcp-leasefile="$RUN/leases" --no-resolv --server=1.1.1.1 --server=8.8.8.8 \
    --address=/api.sntron.cn/10.88.0.1 \
    --address=/test.mosquitto.org/10.88.0.1 \
    --log-queries --log-dhcp --log-facility="$D/capture/dnsmasq.log" \
    --pid-file="$RUN/dnsmasq.pid" || { echo "dnsmasq failed"; exit 1; }
# The mosquitto line is NOT optional. Without it this script silently downgrades
# the setup every time it runs: it kills the dnsmasq that had both hijacks and
# starts one with only the OTA host, so the command channel goes back to the
# real broker. That cost a whole debug session, with the cluster visibly
# SYN-ing to 54.36.178.49:1883 while the local broker sat idle.
echo "  DNS: api.sntron.cn -> 10.88.0.1, test.mosquitto.org -> 10.88.0.1"

# --- 2. tiny HTTP server that mimics the vendor's two endpoints ---
cat > "$RUN/ota.py" <<PYEOF
import http.server, socketserver, os, sys
OUT = "$OUT"
ZIP = os.path.basename("$ZIP")

class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *a):
        sys.stderr.write("  [%s] %s\n" % (self.client_address[0], fmt % a))

    def do_GET(self):
        path = self.path.split("?")[0]
        if "/dashboard/custom/" in path:
            body = open(os.path.join(OUT, "bmw.json"), "rb").read()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=UTF-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif path.endswith(".zip"):
            f = os.path.join(OUT, os.path.basename(path))
            if not os.path.exists(f):
                self.send_error(404); return
            self.send_response(200)
            self.send_header("Content-Type", "application/zip")
            self.send_header("Content-Length", str(os.path.getsize(f)))
            self.end_headers()
            with open(f, "rb") as fh:
                while True:
                    c = fh.read(65536)
                    if not c: break
                    self.wfile.write(c)
        elif path == "/q":
            # Diagnostics from Global.qml. A 404 works for logging but makes
            # the device's XHR look like a failure, so answer 200 and keep the
            # query string, which is the whole payload.
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self.send_error(404)

socketserver.TCPServer.allow_reuse_address = True
with socketserver.ThreadingTCPServer(("10.88.0.1", 80), H) as s:
    s.serve_forever()
PYEOF

# Kill the previous server first. Without this, `up` rewrites ota.py, the new
# process fails to bind, and the OLD code keeps serving: an edit to this
# handler then looks like it did nothing, which cost a round of debugging when
# the /q endpoint kept answering 404.
[ -f "$RUN/otahttp.pid" ] && kill "$(cat "$RUN/otahttp.pid")" 2>/dev/null
pkill -f "$RUN/ota.py" 2>/dev/null
sleep 1

setsid nohup python3 -I "$RUN/ota.py" >>"$LOG" 2>&1 &
echo $! > "$RUN/otahttp.pid"
sleep 2

# --- 3. positive control: fetch our own endpoints the way the cluster will ---
echo "  manifest: $(curl -s --max-time 5 'http://10.88.0.1/dashboard/custom/JLY_Dash/NC/?vehicle=bmw' | tr -d '\n' | head -c 90)..."
echo "  zip head: $(curl -s --max-time 5 -o /dev/null -w 'http=%{http_code} size=%{size_download}' -r 0-1023 "http://10.88.0.1/download/t5q/JLY_Dash/bmw/NC/$(basename "$ZIP")")"
chown -R user:user "$D/capture" 2>/dev/null
echo "READY"
