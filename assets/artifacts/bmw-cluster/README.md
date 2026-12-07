# bmw-cluster artifact bundle

Reproduction tooling and the original vendor firmware for the writeup
[I became the update server for my own instrument cluster](https://cornfield.sh/bmw-cluster-ota-hijack/).

All of it was run against a cluster I own, on an isolated access point with no
route to anything but the device. The device's own identifiers (MQTT UUID and
topic, the unit serial, the AP BSSID) and the host paths have been replaced with
placeholders like `<device-uuid>`. The modified firmware that carries the boot
script is deliberately not here; only the untouched vendor package is included.

## the original firmware

`JLY_Dash-BMW-T507-NC-20251211.102706-r39901.zip` is the stock package the
cluster fetched from `api.sntron.cn`, unchanged. It is a ZipCrypto archive; the
password `jly@2025` is the same on every unit. Unpacking it and repacking it is
the whole of the modification step.

## tools

Intercept the update channel:

- `ap-up.sh` / `ap-down.sh` bring the `JLY168` access point up and down on a
  spare Wi-Fi interface, with NAT out through a USB-tethered uplink.
- `ota-serve.sh up` points `api.sntron.cn` at the laptop with dnsmasq and serves
  the manifest and zip over plain HTTP; `down` puts the cluster back on the
  vendor.
- `restore-wifi.sh` returns the radio to normal use afterwards.

Modify and repack:

- `build-fw.sh` repacks the edited tree as a ZipCrypto package under the vendor
  password and writes the manifest MD5, so the device accepts it as its own.
- `diff-vs-stock.sh` lists exactly which files the custom package changes against
  the stock one, so nothing lands by accident.
- `fetch-f20-art.py`, `recolour-arcs.py`, `qrc-png.py` produce the F20 render
  frames that replace the stock 5-Series art.
- `font-graft.py`, `font-fix.py`, `add-celsius.py` graft the gauge digits and the
  Celsius glyph into the faces Qt actually picks.

Read the QML and the native plugin:

- `qml-bindings.py`, `check-qml.py`, `check-global.py`, `check-docs.py`,
  `check-fonts.py` validate the QML, the global config and the fonts before a
  build.
- `lever-map.py`, `compiled-callers.py` map the compiled QML binding tables and
  their callers.

Test without the car:

- `build-sim.py`, `sim-run.sh` run the interface against a simulated vehicle feed.

## reproduce

1. `sudo ./tools/ap-up.sh` to stand up `JLY168`.
2. `sudo ./tools/ota-serve.sh up` to hijack DNS and serve the manifest.
3. On the cluster, open Settings then Software Update. It joins the AP, resolves
   `api.sntron.cn` to the laptop, and offers the served package.
4. `sudo ./tools/ota-serve.sh down` and `sudo ./tools/ap-down.sh` to restore.
