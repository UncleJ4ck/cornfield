#!/usr/bin/env python3
"""Take the hot magenta out of the gauge arcs, in place, inside Launcher.

The cluster draws its gauge bezels from 28 PNGs at 635x620 that rcc stored
uncompressed in the binary. They come in four families: blue, red, red-orange
and magenta. `driverModeColor` in Global.qml names "pink" for drive modes 0, 1,
2 and 4, so the magenta set is what a car shows whenever it is not in one of
the modes the vendor coloured deliberately, which on this car is most of the
time.

Magenta is replaced with a deep violet rather than with blue: blue is already
the speed family, and collapsing the two would make two different drive modes
render identically. Violet reads as part of the same palette and still tells
them apart.

Only pixels that are actually in the magenta glow are touched. The chrome
bezel is desaturated and the halftone fill is dark, so both fall outside the
saturation gate and keep their shading. Alpha is never modified; these sit over
a lit background and touching it would show as a halo.

Every write is the same byte length as the original, because the resource
struct holds absolute offsets. qrc-png.py enforces that and refuses otherwise.

Usage: recolour-arcs.py <Launcher> [--out <patched>] [--dry-run]
"""
import colorsys
import io
import os
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

# Offsets of the six magenta arcs, from `qrc-png.py --list` plus the hue
# classification. Pinned by offset AND verified by hue before each write, so a
# rebuilt binary that moved them fails loudly instead of patching the wrong
# image.
MAGENTA = [0x017ea045, 0x0183eacb, 0x01871b86, 0x01911fea, 0x0195b198,
           0x019fb084]

SRC_HUE = (0.78, 0.95)      # magenta through pink
DST_HUE = 0.74              # deep violet


def load_tool():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "qrcpng", os.path.join(HERE, "qrc-png.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def recolour(png):
    from PIL import Image
    im = Image.open(io.BytesIO(png)).convert("RGBA")
    px = im.load()
    touched = 0
    for y in range(im.height):
        for x in range(im.width):
            r, g, b, a = px[x, y]
            if a == 0:
                continue
            h, s, v = colorsys.rgb_to_hsv(r / 255, g / 255, b / 255)
            if s < 0.30 or not (SRC_HUE[0] <= h <= SRC_HUE[1]):
                continue
            r, g, b = [int(c * 255)
                       for c in colorsys.hsv_to_rgb(DST_HUE, min(1.0, s * 1.05), v)]
            px[x, y] = (r, g, b, a)
            touched += 1
    return im, touched


def encode_within(im, limit):
    """Smallest encoding that fits, trying hardest compression first."""
    for lvl in (9, 8, 7, 6, 5, 4, 3, 2, 1):
        buf = io.BytesIO()
        im.save(buf, format="PNG", optimize=True, compress_level=lvl)
        if buf.tell() <= limit:
            return buf.getvalue()
    return None


def main():
    path = sys.argv[1]
    out = (sys.argv[sys.argv.index("--out") + 1]
           if "--out" in sys.argv else path)
    dry = "--dry-run" in sys.argv
    tool = load_tool()
    blob = open(path, "rb").read()
    index = {o: (o, sz, w, h) for o, sz, w, h in tool.find_pngs(blob)}

    done = 0
    for off in MAGENTA:
        if off not in index:
            print(f"  0x{off:08x} is not a resource PNG in this binary")
            return 1
        _, size, w, h = index[off]
        if (w, h) != (635, 620):
            print(f"  0x{off:08x} is {w}x{h}, not an arc; refusing")
            return 1
        im, touched = recolour(blob[off:off + size])
        if touched < 1000:
            print(f"  0x{off:08x} only {touched} magenta pixels; "
                  f"wrong image or already done, refusing")
            return 1
        enc = encode_within(im, size)
        if enc is None:
            print(f"  0x{off:08x} will not re-encode under {size} bytes")
            return 1
        fitted = tool.pad_to(enc, size)
        if fitted is None or len(fitted) != size:
            print(f"  0x{off:08x} could not be padded to exactly {size}")
            return 1
        print(f"  0x{off:08x}  {touched:7} px recoloured  "
              f"{len(enc)} -> {size} bytes")
        if not dry:
            blob = blob[:off] + fitted + blob[off + size:]
        done += 1

    if dry:
        print(f"dry run: {done} arcs would be patched")
        return 0
    before = os.path.getsize(path)
    with open(out, "wb") as f:
        f.write(blob)
    after = os.path.getsize(out)
    if before != after:
        print(f"refusing: length changed {before} -> {after}")
        return 1
    still = len(load_tool().find_pngs(open(out, "rb").read()))
    print(f"patched {done} arcs -> {out}  length {after} unchanged, "
          f"{still} resource PNGs still parse")
    return 0 if still == len(index) else 1


if __name__ == "__main__":
    sys.exit(main())
