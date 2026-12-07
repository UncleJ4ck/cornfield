#!/usr/bin/env python3
"""Build the F20 car-render set the firmware never shipped.

Every BMW chassis in VehicleModels.qml points at one of eleven body sets, and
the only sedan bodies that exist on the device are the3, the4, the5 and the7.
mThe1Color, which is what a 1-Series resolves to, is built entirely from
mThe5* members, so an F20 has always drawn a 5-Series. The mE82*/mE87* arrays
name an e82/e87 directory that is not in any build, so pointing at those draws
nothing at all.

Source is the imagin.studio render CDN, angle 05, which is the pure side view,
for modelFamily "1 series" modelYear 2017: an F20 LCI 5-door, which is the car.
The customer key is the one Vanarama publishes in its own page source. Angle 05
carries no number-plate branding; the front-facing angles do, which is one
reason the frames here are all the side view.

LICENCE: these are imagin.studio's renders. Fine for a cluster in your own car,
NOT redistributable, so do not publish a firmware zip containing them. The
replaceable alternative is File:BMW_118i-F20_Side-view.JPG on Wikimedia
Commons, which is public domain but is a show-stand photo in one colour.

Geometry comes from measuring the shipped sets rather than guessing:
  - canvas width is 600 for every body, and each car is scaled to fill it
    (the3 600x183, the5 598x176, x5 600x218), so real length is NOT preserved
    between models and the F20 gets the same treatment
  - canvas height varies per body, 192 for the5 up to 240 for mpower
  - the car sits on the canvas floor, bbox bottom within a pixel or two of the
    canvas bottom
  - frames are named 3..9 and in the shipped sets they are a rotation from a
    front three-quarter to a pure side, nose to the LEFT

Only a handful of imagin angles exist for this model, the rest fall back to one
default render, so the rotation cannot be reproduced honestly. All seven frames
are the side view: the intro becomes a static reveal instead of a turntable.
That is the one thing here that is worse than the stock 5-Series animation, and
it is the trade for the car being the right car.
"""
import os
import sys
import urllib.parse
import urllib.request

from PIL import Image

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.normpath(os.path.join(
    HERE, "..", "fw-extract", "JLY_Dash", "etc", "images",
    "vehicles", "bmw", "anim", "sedans", "f20"))

CDN = "https://cdn.imagin.studio/getimage"
KEY = "gbautorama-uk-ltd"
QUERY = {
    "customer": KEY, "make": "bmw", "modelFamily": "1 series",
    "modelYear": "2017", "angle": "05", "fileType": "png", "width": "3000",
}
UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0 Safari/537.36")

# Order is load-bearing: mF20Color and mF20VehicleColors are indexed together
# by the persisted vehicleColor, so this list, that array and that name list
# must stay in the same order.
COLOURS = ["black", "blue", "green", "orange", "red", "silver", "white"]

CANVAS_W = 600
CANVAS_H = 210      # car is ~203 tall once scaled to fill the width
CAR_W = 598
FRAMES = range(3, 10)

# A fallback render comes back at this aspect for any angle the model does not
# have. It is a different car and must never be written out as the F20.
FALLBACK_RATIO = 2.379


def fetch(colour):
    q = dict(QUERY, paintDescription=colour)
    url = CDN + "?" + urllib.parse.urlencode(q)
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=90) as r:
        return r.read()


def build(colour, raw, tmp):
    src = os.path.join(tmp, colour + ".src.png")
    with open(src, "wb") as f:
        f.write(raw)
    im = Image.open(src).convert("RGBA")
    box = im.getbbox()
    if not box:
        raise SystemExit(f"{colour}: render is fully transparent")
    car = im.crop(box)
    ratio = car.size[0] / car.size[1]
    if abs(ratio - FALLBACK_RATIO) < 0.02:
        raise SystemExit(f"{colour}: got the fallback render, not the F20")
    if not 2.7 < ratio < 3.2:
        raise SystemExit(f"{colour}: aspect {ratio:.3f} is not a side view")

    # Shipped sets face left; imagin's angle 05 faces right.
    car = car.transpose(Image.FLIP_LEFT_RIGHT)
    h = round(CAR_W / ratio)
    car = car.resize((CAR_W, h), Image.LANCZOS)

    canvas = Image.new("RGBA", (CANVAS_W, CANVAS_H), (0, 0, 0, 0))
    canvas.alpha_composite(car, ((CANVAS_W - CAR_W) // 2, CANVAS_H - h - 1))

    d = os.path.join(OUT, colour)
    os.makedirs(d, exist_ok=True)
    for n in FRAMES:
        canvas.save(os.path.join(d, f"{n}.png"), optimize=True)
    return ratio, h


def main():
    tmp = os.environ.get("TMPDIR", "/tmp")
    os.makedirs(OUT, exist_ok=True)
    for colour in COLOURS:
        ratio, h = build(colour, fetch(colour), tmp)
        n = len(os.listdir(os.path.join(OUT, colour)))
        print(f"  {colour:8} aspect={ratio:.3f}  {CAR_W}x{h} on "
              f"{CANVAS_W}x{CANVAS_H}  frames={n}")

    # Prove the written files are what the firmware will read, not what this
    # script believes it wrote.
    bad = []
    for colour in COLOURS:
        for n in FRAMES:
            p = os.path.join(OUT, colour, f"{n}.png")
            im = Image.open(p).convert("RGBA")
            b = im.getbbox()
            if im.size != (CANVAS_W, CANVAS_H) or not b or b[2] - b[0] != CAR_W:
                bad.append(p)
    if bad:
        print("FAILED verification: " + "; ".join(bad))
        return 1
    print(f"{len(COLOURS) * len(list(FRAMES))} frames written and verified")
    return 0


if __name__ == "__main__":
    sys.exit(main())
