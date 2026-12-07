---
layout: post
title: "I became the update server for my own instrument cluster"
subtitle: "An aftermarket BMW digital cluster for an F20 updates over Wi-Fi: it joins an access point, asks a vendor server for a firmware package over plain HTTP, and installs whatever comes back. There is no signature anywhere in that chain, and the zip password is the same on every unit. So instead of patching the device, I stood its update server up on a laptop, answered its DNS query with my own address, handed it a package I had repacked, and let it install my firmware through its own Software Update screen."
date: 2026-12-07
tags: [bmw, firmware, reverse-engineering, ota, dns, iot]
category: research
tldr: "A Prelingcar/JLY_Dash cluster (Allwinner T507, Linux, Qt 5.14) checks for updates by joining an AP named JLY168, resolving api.sntron.cn over plain HTTP, and installing the ZipCrypto package the manifest points at. Nothing is signed and the zip password (jly@2025) ships in every unit. I ran the whole server side on a laptop: hostapd AP, dnsmasq answering api.sntron.cn with the laptop IP, a Python HTTP server holding my manifest and zip. The UI is interpreted QML read from /etc at boot, so modifying it is editing files, then repacking the archive as ZipCrypto with the stock password and writing my own manifest with my own MD5. The cluster verified my MD5, opened the zip with the shared password, and installed it end to end. Delivery is proven on the device; the repacked package is gate-checked against the original; the final build is not yet fully drive-tested."
published: true
---

I bought a cheap aftermarket digital cluster to replace the dials in an F20, and it shows the wrong things. None of that is fixable from its menus. To change what the cluster displays I had to change the firmware, and to change the firmware I had to get the cluster to accept a package from me instead of from the vendor. It updates over Wi-Fi from a server it trusts. This post is only about how I became that server and how I got my own bytes into the archive it installs.

![The cluster showing its Software Update screen with a package dated 20251211.102706, 36M, and an Upgrade Now button. The package was served from a laptop, not the vendor.]({{ '/assets/img/posts/cockpit-ota-offered.jpg' | relative_url }})

That screenshot is the whole thing in one frame. The cluster is offering to install firmware `20251211.102706`, 36 MB, with an Upgrade Now button, and that package came off a laptop on the passenger seat, not a vendor server in China.

> **Bundle: [`/assets/artifacts/bmw-cluster/`]({{ '/assets/artifacts/bmw-cluster/README.md' | relative_url }}).** The reproduction tools (the `JLY168` AP, the DNS hijack and OTA server in [`ota-serve.sh`]({{ '/assets/artifacts/bmw-cluster/tools/ota-serve.sh' | relative_url }}), the repack in [`build-fw.sh`]({{ '/assets/artifacts/bmw-cluster/tools/build-fw.sh' | relative_url }})) and the original vendor [firmware zip]({{ '/assets/artifacts/bmw-cluster/JLY_Dash-BMW-T507-NC-20251211.102706-r39901.zip' | relative_url }}), scrubbed of the device's own identifiers. The modified image that carries the boot script is deliberately left out.

## what it trusts

This device is a Prelingcar/JLY_Dash unit: Allwinner T507, embedded Linux, Qt 5.14 on a 1920x720 panel, firmware `BMW@20251211 r39914`. It has a 6-pin automotive plug for power, ignition and the vehicle bus, and that plug is the only connection to the car.

![The 6-pin automotive harness seated in the back of the dash.]({{ '/assets/img/posts/cockpit-harness.jpg' | relative_url }})

On its Software Update screen the cluster joins a Wi-Fi access point named `JLY168` with passphrase `12345678`, then asks a vendor server for a manifest over plain HTTP:

```
GET http://api.sntron.cn/dashboard/custom/JLY_Dash/NC/?vehicle=bmw
```

and gets back JSON that names a firmware zip, its size, and an MD5:

```json
{
  "platform": "T507", "custom": "JLY_Dash", "model": "BMW",
  "md5sum": "df35e6eefb9056e987a8717258d81794",
  "url": "http://api.sntron.cn/download/.../JLY_Dash-BMW-T507-NC-20251211.102706-r39901.zip",
  "size": "36M"
}
```

There is no TLS and no code signature, and no per-device key. Its integrity check is an MD5 that the same server hands over in the same response, so it proves the download was not corrupted and nothing more. That zip is ZipCrypto with the password `jly@2025`, which is identical on every unit. The only thing that decides what this cluster installs is whatever answers at that hostname. So I made a laptop answer.

## intercepting the channel

Interception is four services on one machine. My laptop runs the `JLY168` access point the cluster is looking for, a DNS server that resolves `api.sntron.cn` to the laptop itself, and a plain HTTP server holding my manifest and my zip. Internet for the laptop comes from a phone over USB tethering, which only matters because the phone and the access point share one Wi-Fi radio on a single channel.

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

From the cluster's side nothing is out of place. It looks for `JLY168` and finds it. It resolves `api.sntron.cn` and gets an answer. It fetches the manifest and gets JSON in the shape it expects. Every hop is the vendor's own protocol, and every hop terminates at the laptop.

```mermaid
sequenceDiagram
  participant C as cluster
  participant D as dnsmasq (laptop)
  participant H as HTTP (laptop)
  C->>D: DNS A? api.sntron.cn
  D->>C: 10.88.0.1 (the laptop)
  C->>H: GET /dashboard/custom/JLY_Dash/NC/?vehicle=bmw
  H->>C: my manifest {url: my .zip, my md5}
  C->>H: GET the zip
  H->>C: my package (ZipCrypto, pw jly@2025)
  C->>C: md5 matches, open with shared pw, run update.sh
```

I did not have to guess whether this works. The cluster installed a laptop-served package end to end on the first real attempt, and the screenshot at the top is it offering the next one.

## modifying the package

Owning the channel is only half of it. The package also has to be mine, which means taking the vendor's firmware apart and putting it back together so the device still accepts it.

Two facts made the modification simple. First, the interface is not compiled in. `Global.qml` resolves its resource prefix at runtime to `file:///etc/`, so every screen the cluster draws is read from `/etc/` as plain QML source at boot, about 3.5 MB of it, with no compiled cache anywhere on the filesystem. Changing what the cluster shows is editing text files, not patching a 31 MB binary. Second, the archive format is openable. It is a standard ZipCrypto zip, and the password is the same `jly@2025` on every unit, so I can unpack the stock firmware, edit the files I want, and repack it.

A repack has to reproduce exactly what the device checks. I unzip the stock package, edit the handful of files, repack as ZipCrypto under `jly@2025`, compute the MD5 of the finished zip, and write that MD5 into my own manifest beside the URL that points back at my HTTP server. When the cluster downloads my zip, the MD5 matches because I generated the manifest from the zip, the password opens it because it is the shared one, and `update.sh` runs because the package is structurally a valid firmware. The device cannot tell my archive from the vendor's, because every property it tests is a property I reproduced.

My build is checked against the original rather than trusted. The repacked zip opens with the stock password, carries all 254 files, and differs from the firmware already on the device in exactly the files I edited plus the new render frames and nothing else, with each of those checks first made to fail against a clean stock build so none of them is a check that cannot fail.

## what is proven, and what is not

Delivery is proven on hardware: the cluster installed a laptop-served package through its own update flow, and the screenshot is it offering another one. The repacking is proven against the original zip by the file-level comparison above. What I have not done is a full drive with the final edited package installed, to confirm the display changes behave on the road rather than only in the files, so I am not claiming that part.

Why the interception works is the reason it should not. An over-the-air update that carries no signature, verifies itself with an MD5 from the same server that serves the file, and locks the archive with a password printed the same on every unit is not a channel a stranger cannot borrow. On my own bench, on my own cluster, that is exactly why I can feed it firmware I built. On a device that sits behind a windscreen and talks to a vehicle bus, it is a reason to read the manifest before trusting the dial.
