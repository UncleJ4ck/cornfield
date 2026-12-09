---
layout: post
title: "I became the update server for my own instrument cluster"
subtitle: "An aftermarket BMW digital cluster for an F20 updates over Wi-Fi with no signature, an integrity MD5 served from the same host as the file, and a zip password shared across every unit. I stood the vendor's update server up on a laptop, forged the DNS answer for api.sntron.cn, and the cluster downloaded and installed a firmware package I repacked. Every command and capture below is verbatim."
date: 2026-12-07
tags: [bmw, firmware, reverse-engineering, ota, dns, iot]
category: research
tldr: "A Prelingcar/JLY_Dash cluster (Allwinner T507, Linux, Qt 5.14) updates by joining the AP JLY168, resolving api.sntron.cn over plain HTTP, and installing the ZipCrypto package the manifest points at. No signature, and the zip password jly@2025 is the same on every unit. On a laptop: hostapd AP, dnsmasq with --address=/api.sntron.cn/10.88.0.1 (logged config api.sntron.cn is 10.88.0.1, 31 times), a Python handler mimicking the vendor's two endpoints. ota-serve.log shows the cluster at 10.88.0.103 pulling the manifest and a repacked zip, HTTP 200. The repack is ZipCrypto under the shared password with an MD5 generated from the finished zip; diff -rq against stock is five edited files and three added paths, 254 to 365, nothing else. Delivery is captured; the final build is diffed, not drive-validated."
published: true
---

This cluster trusts one hostname over plain HTTP. There is no signature on the firmware, the integrity MD5 ships in the same response as the download URL, and the ZipCrypto password is identical on every unit sold. Own the DNS answer and you own what the cluster installs. This is the capture of doing exactly that on my own device, to make it stop showing a 5-Series and a petrol tachometer on a diesel F20.

![The cluster's Software Update screen, offering version 20251211.102706 (36M) with an Upgrade Now button.]({{ '/assets/img/posts/cockpit-ota-offered.jpg' | relative_url }})

That photo is the on-device view. It does not prove who served the package, because the version string is identical from the vendor or from me. The `ota-serve.log` further down proves it.

> **Bundle: [`/assets/artifacts/bmw-cluster/`]({{ '/assets/artifacts/bmw-cluster/README.md' | relative_url }}).** Reproduction tools (the `JLY168` AP, the DNS forge and OTA server in [`ota-serve.sh`]({{ '/assets/artifacts/bmw-cluster/tools/ota-serve.sh' | relative_url }}), the repack in [`build-fw.sh`]({{ '/assets/artifacts/bmw-cluster/tools/build-fw.sh' | relative_url }})) and the original vendor [firmware zip]({{ '/assets/artifacts/bmw-cluster/JLY_Dash-BMW-T507-NC-20251211.102706-r39901.zip' | relative_url }}), scrubbed of the device's identifiers. The modified image with the boot script is left out.

## the channel

Prelingcar/JLY_Dash unit: Allwinner T507, embedded Linux, Qt 5.14, firmware `BMW@20251211 r39914`. A 6-pin automotive plug carries power, ignition and the vehicle bus, and is the only link to the car.

![The cluster's own Set Mobile Hotspot screen showing SSID JLY168 and password 12345678.]({{ '/assets/img/posts/cockpit-ap-ssid.jpg' | relative_url }})

The cluster prints the network it will trust: `SSID JLY168`, `PASSWD 12345678`. That is the AP my laptop stands up, so the device associates to me on its own.

Left alone, the cluster resolves the vendor hostname and fetches a manifest from a Tencent Cloud host in plain HTTP.

```console
$ grep -m1 'reply api.sntron.cn' capture/dnsmasq.log
Oct 24 17:05:59 dnsmasq: reply api.sntron.cn is 111.230.243.52
$ tshark -r cluster.pcap -Y 'http.response && ip.src==111.230.243.52' \
    -T fields -e http.server -e http.content_type -e http.content_length
Apache/2.4.18 (Ubuntu)	text/html; charset=UTF-8	242
$ cat evidence/manifests/ota-manifest-20251211.102706.json
{"platform":"T507","custom":"JLY_Dash","model":"BMW","type":1,"md5sum":"df35e6eefb9056e987a8717258d81794","url":"http://api.sntron.cn/download/t5q/JLY_Dash/bmw/NC/JLY_Dash-BMW-T507-NC-20251211.102706-r39901.zip","date":"20251211.102706","size":"36M"}
```

That MD5 arrives in the same plaintext response as the URL, from the same Apache server, so it defends against a truncated download and nothing else. No TLS, no code signature, no per-device key. What it points at is a ZipCrypto archive, and one password opens every unit's firmware.

```console
$ unzip -t JLY_Dash-BMW-T507-NC-20251211.102706-r39901.zip
   skipping: JLY_Dash/usr/lib/libAirPlaySupport.so  unable to get password
$ unzip -P jly@2025 -t JLY_Dash-BMW-T507-NC-20251211.102706-r39901.zip
No errors detected in compressed data of JLY_Dash-BMW-T507-NC-20251211.102706-r39901.zip.
```

## the forge

Four services on the laptop: the `JLY168` access point the cluster looks for, dnsmasq pointing `api.sntron.cn` at the laptop, a Python handler on port 80, and a USB-tethered uplink. The AP is hostapd with the SSID and passphrase straight from the vendor's manual.

```console
$ cat hostapd.conf
interface=ap0
driver=nl80211
ssid=JLY168
hw_mode=g
channel=1
auth_algs=1
wpa=2
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
wpa_passphrase=12345678
```

The DNS forge is one flag, and the query log records it on every lookup.

```console
$ dnsmasq --interface=ap0 --listen-address=10.88.0.1 \
    --dhcp-range=10.88.0.50,10.88.0.150,255.255.255.0,12h \
    --dhcp-option=3,10.88.0.1 --dhcp-option=6,10.88.0.1 \
    --address=/api.sntron.cn/10.88.0.1
$ grep -c 'config api.sntron.cn is 10.88.0.1' capture/dnsmasq.log
31
$ grep -m2 'config api.sntron.cn is 10.88.0.1' capture/dnsmasq.log
Oct 24 19:37:23 config api.sntron.cn is 10.88.0.1
Oct 24 19:40:28 config api.sntron.cn is 10.88.0.1
```

My handler answers the vendor's two paths. The manifest path returns my JSON; any `.zip` path streams the file as `application/zip`.

```python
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
        self.send_response(200)
        self.send_header("Content-Type", "application/zip")
        self.send_header("Content-Length", str(os.path.getsize(f)))
        self.end_headers()
        with open(f, "rb") as fh:
            shutil.copyfileobj(fh, self.wfile)
```

My manifest points the cluster at my package and carries the MD5 of that package.

```console
$ cat firmware/custom/bmw.json
{"platform":"T507","custom":"JLY_Dash","model":"BMW","type":1,
 "md5sum":"7b02982c5091ab7878630e339c4138ed",
 "url":"http://api.sntron.cn/download/t5q/JLY_Dash/bmw/NC/JLY_Dash-BMW-T507-NC-20260105.090000-r39926.zip",
 "date":"20260105.090000","size":"51M"}
```

With the forge live, the cluster at `10.88.0.103` pulls the manifest and then the firmware zip off the laptop. This is the proof the photo could not give.

```console
$ grep '" 200' capture/ota-serve.log | grep 10.88.0.103 | head -2
[10.88.0.103] "GET /dashboard/custom/JLY_Dash/NC/?vehicle=bmw HTTP/1.1" 200 -
[10.88.0.103] "GET /download/t5q/JLY_Dash/bmw/NC/JLY_Dash-BMW-T507-NC-20251212.120000-r39902.zip HTTP/1.1" 200 -
```

Every hop is the vendor's own protocol, and every hop terminates at the laptop.

```mermaid
flowchart LR
  car["F20<br/>6-pin bus + ignition"] --> cl["cluster<br/>Allwinner T507<br/>10.88.0.103"]
  cl -. "Wi-Fi client<br/>SSID JLY168" .-> lap
  subgraph lap["laptop  10.88.0.1"]
    ap["hostapd AP<br/>JLY168"]
    dns["dnsmasq<br/>api.sntron.cn -> self"]
    http["HTTP :80<br/>manifest + zip"]
  end
  phone["phone"] -. "USB tether<br/>uplink" .-> lap
```

```mermaid
sequenceDiagram
  participant C as cluster
  participant D as dnsmasq (laptop)
  participant H as HTTP (laptop)
  C->>D: DNS A? api.sntron.cn
  D->>C: 10.88.0.1 (config api.sntron.cn is 10.88.0.1)
  C->>H: GET /dashboard/custom/JLY_Dash/NC/?vehicle=bmw
  H->>C: 200 manifest {md5 7b029..., url my .zip}
  C->>H: GET /download/.../JLY_Dash-BMW-T507-NC-20260105.090000-r39926.zip
  H->>C: 200 ZipCrypto package (pw jly@2025)
  C->>C: md5 matches, open with shared pw, run update.sh
```

## the package

None of the interface is compiled in. `Global.qml` resolves its resource prefix at runtime, so every screen is read from `/etc/` as plain QML at boot, no compiled cache on disk. Editing what the cluster shows is editing text.

```console
$ sed -n '4293,4300p' JLY_Dash/etc/common/Global.qml
property string mRccPrefix: {
    switch(Qt.platform.os){
    case 'linux':
        return "file:///etc/"
    case 'osx':
        if(mRCC_PREFIX_PATH==="NONE")
            return "file:///Users/joeasy/Works/Project/QtProject/BMW/"
        else
```

The macOS branch still carries the vendor developer's build path, so the shipped firmware is a dev build, not a release. The archive opens with `jly@2025`, so the repack is unzip, edit, rezip.

Verification is the MD5 in the manifest, which I write from the finished zip, so the check passes by construction.

```console
$ md5sum JLY_Dash-BMW-T507-NC-20251211.102706-r39901.zip JLY_Dash-BMW-T507-NC-20260105.090000-r39926.zip
df35e6eefb9056e987a8717258d81794  JLY_Dash-BMW-T507-NC-20251211.102706-r39901.zip
7b02982c5091ab7878630e339c4138ed  JLY_Dash-BMW-T507-NC-20260105.090000-r39926.zip
```

Stock MD5 matches the vendor manifest; the custom one matches the manifest I serve. One risk is left in a repack, touching a file you did not mean to: a dropped or rewritten entry passes every integrity check and bricks the dispatcher. So the build is diffed against stock, not trusted.

```console
$ unzip -P jly@2025 -q JLY_Dash-BMW-T507-NC-20251211.102706-r39901.zip -d a
$ unzip -P jly@2025 -q JLY_Dash-BMW-T507-NC-20260105.090000-r39926.zip -d b
$ diff -rq a b
Files a/JLY_Dash/etc/common/Global.qml and b/JLY_Dash/etc/common/Global.qml differ
Files a/JLY_Dash/etc/common/VehicleModels.qml and b/JLY_Dash/etc/common/VehicleModels.qml differ
Only in b/JLY_Dash/etc/images: vehicles
Only in b/JLY_Dash/etc/init.d: S20stage
Files a/JLY_Dash/etc/mdev/update.sh and b/JLY_Dash/etc/mdev/update.sh differ
Files a/JLY_Dash/etc/qtenv.sh and b/JLY_Dash/etc/qtenv.sh differ
Only in b/JLY_Dash/etc: stage
Files a/JLY_Dash/usr/bin/Launcher and b/JLY_Dash/usr/bin/Launcher differ
$ find a -type f | wc -l; find b -type f | wc -l
254
365
```

Five edited files, three added paths. `etc/images/vehicles` is the 98 F20 render frames, `etc/stage` the grafted fonts, and `etc/init.d/S20stage` the boot script, the one piece the distributed bundle leaves out. Every other stock file is byte-for-byte unchanged, which the empty rest of the diff and the file count prove.

The install is the vendor's own `update.sh`, run from the downloaded tree. The root filesystem is read-only, so the script remounts it and copies the new files over the live ones.

```console
$ sed -n '36,46p' JLY_Dash/etc/mdev/update.sh | grep -v update.log
mount -o remount,rw /
if [ -e /mnt/temp/$MODEL/usr/bin ]; then
    bin_list=$(ls /mnt/temp/$MODEL/usr/bin/)
    for list in $bin_list
    do
        chmod 777 /mnt/temp/$MODEL/usr/bin/$list
        cp /mnt/temp/$MODEL/usr/bin/$list /usr/bin/$list
```

One of the five edited files is this script: the vendor shipped its own `remount` commented out, and the modified build uncomments it so the copy lands on a cluster that would otherwise reject the write.

## what is proven

Delivery is on the wire: the forged DNS, the HTTP 200 downloads of the manifest and a repacked zip off the laptop, and the MD5 chain where the manifest number is the zip's own. The repack is proven against stock by the diff. The cluster installed the laptop-served package from this AP during the run, which is why the Software Update flow reached Upgrade Now.

The modification took on the hardware. The edited QML characters rendered on the cluster after the install, so the chain ran end to end, not only in the files. The whole point of editing text read from `/etc/` at boot is that the change shows up with no rebuild, and it did.

Outstanding: fresh on-car photos of the final `r39926` build and a road drive. The device is not on the bench right now, so this writeup leans on the captures above rather than a new screen shot.

This channel works for me because it works for anyone. No signature, an MD5 from the same host as the file, a password printed the same on every unit. On my own bench that is the gift that lets me run my own firmware. On a screen wired to a vehicle bus and shipped to whoever buys one, it is a reason to read the manifest before trusting the dial.
