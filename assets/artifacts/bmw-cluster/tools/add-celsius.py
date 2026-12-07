#!/usr/bin/env python3
"""Give a font a real U+2103 (celsius) glyph, built from its own degree and C.

The temperature readout renders as an empty box. U+00B0 is present and intact
in every font on this device, so the degree sign is not the problem; U+2103 is
present in NONE of them, stock or patched, which is exactly what a tofu box
means. Nothing was broken by the font work, the glyph was never there.

Rather than ship an outline nobody can check, the glyph is composed from the
target's own `degree` and `C`, so it inherits that face's weight and colour and
cannot look foreign next to the digits beside it.

Usage:
  add-celsius.py <font.ttf> [--out <font.ttf>]
  add-celsius.py <font.ttf> --self-test
"""
import sys

from fontTools.pens.recordingPen import DecomposingRecordingPen
from fontTools.pens.transformPen import TransformPen
from fontTools.pens.ttGlyphPen import TTGlyphPen
from fontTools.ttLib import TTFont

CELSIUS = 0x2103
GAP = 0.04          # em of air between the ring and the C


def build(font):
    """Add the glyph and map it. Returns the new advance, or None if impossible."""
    cmap = font.getBestCmap()
    if CELSIUS in cmap:
        return None
    deg, cee = cmap.get(0x00B0), cmap.get(0x0043)
    if not deg or not cee:
        return None

    gs = font.getGlyphSet()
    upem = font["head"].unitsPerEm
    dadv = font["hmtx"][deg][0]
    cadv = font["hmtx"][cee][0]
    shift = dadv + round(GAP * upem)

    pen = TTGlyphPen(None)
    rec = DecomposingRecordingPen(gs)
    gs[deg].draw(rec)
    rec.replay(pen)
    rec2 = DecomposingRecordingPen(gs)
    gs[cee].draw(rec2)
    rec2.replay(TransformPen(pen, (1, 0, 0, 1, shift, 0)))

    name = "uni2103"
    # Assigning into glyf appends to the glyph order itself. Adding it again by
    # hand makes the order one longer than the glyph dict, and maxp only asserts
    # on save, a long way from the mistake.
    font["glyf"][name] = pen.glyph()
    font["hmtx"][name] = (shift + cadv, font["hmtx"][deg][1])

    for table in font["cmap"].tables:
        # Format 0 is a 256-entry byte map and cannot hold U+2103 at all.
        if table.format != 0:
            table.cmap[CELSIUS] = name
    return shift + cadv


def main():
    a = sys.argv
    if len(a) < 2:
        print(__doc__)
        return 2
    path = a[1]
    font = TTFont(path)

    if "--self-test" in a:
        before = CELSIUS in font.getBestCmap()
        adv = build(font)
        ok = not before and adv is not None
        print("  U+2103 absent before: %s" % (not before))
        print("  glyph built, advance %s" % adv)
        g = font["glyf"]["uni2103"]
        g.expand(font["glyf"])
        print("  contours: %d (degree ring + C, so >1)" % g.numberOfContours)
        ok &= g.numberOfContours > 1
        ok &= CELSIUS in font.getBestCmap()
        print("  mapped in cmap: %s" % (CELSIUS in font.getBestCmap()))
        # Negative control: a second run must refuse, not stack a duplicate.
        again = build(font)
        print("  second run refused: %s" % (again is None))
        ok &= again is None
        print("SELF-TEST OK" if ok else "SELF-TEST FAILED")
        return 0 if ok else 1

    out = a[a.index("--out") + 1] if "--out" in a else path
    adv = build(font)
    if adv is None:
        print("  %s: no degree/C to compose, or already present" % path)
        return 1
    font.save(out)
    print("  %s: U+2103 added, advance %d" % (out, adv))
    return 0


if __name__ == "__main__":
    sys.exit(main())
