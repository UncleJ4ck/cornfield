#!/usr/bin/env python3
"""Graft one font's letterforms onto another, keeping the target's identity.

The cluster leaves `font.family` empty on 211 of its 292 family bindings, so
almost every label is painted in whatever Qt picks as the default out of
QT_QPA_FONTDIR. That face cannot be named from QML, which is why three builds
that renamed fonts changed nothing on screen. The only lever that reaches those
labels is the bytes of the file Qt actually loads.

Replacing the file outright is not an option: the default is also what paints
the menus, and the only faces with real coverage are arial (3361 cmap entries)
and impact (683). Pirulen has 227. So the glyphs are grafted codepoint by
codepoint instead, and everything the donor does not cover keeps the target's
own outlines. Arabic, Thai and CJK survive.

Two things make this more than a dict copy:

    upem differs (pirulen 1000, arial 2048), so contours and advances are
    scaled by the ratio or the text renders at half size

    donor glyphs may be composites referencing donor glyph ids, which mean
    nothing in the target, so they are decomposed before copying

The target's name, OS/2 and cmap tables are untouched, so the file still
identifies as Arial and anything that does name it keeps working.

Usage:
  font-graft.py --donor <ttf> --into <ttf> [--out <ttf>]
  font-graft.py --self-test --donor <ttf> --into <ttf>
"""
import sys

from fontTools.pens.recordingPen import DecomposingRecordingPen
from fontTools.pens.transformPen import TransformPen
from fontTools.pens.ttGlyphPen import TTGlyphPen
from fontTools.ttLib import TTFont


def graft(donor, target, condense=1.0, match_widths=False):
    """Copy donor outlines onto target glyphs, by codepoint. Returns the count.

    `condense` squeezes the result horizontally. Pirulen's caps are far wider
    than the lowercase face they replace, and the cluster lays its bottom row
    out at fixed positions compiled into the binary, so "730KM" grew past its
    slot and ran into the clock. The layout is not reachable from /etc, the
    glyph widths are, so the width is what gives.
    """
    scale = target["head"].unitsPerEm / donor["head"].unitsPerEm
    dmap, tmap = donor.getBestCmap(), target.getBestCmap()
    dglyphs, tglyf, thmtx = donor.getGlyphSet(), target["glyf"], target["hmtx"]

    # A target may point several codepoints at one glyph name. Without this,
    # the last donor glyph to land wins and the plain letter inherits an
    # accented outline: Konexy's 'A' came back 216 units tall because U+00C0
    # shares its glyph. First write wins, and the order is fixed so a rebuild
    # is reproducible.
    done, written = 0, set()
    for cp in sorted(dmap):
        dname = dmap[cp]
        tname = tmap.get(cp)
        if tname is None or tname in written:
            continue
        written.add(tname)

        # Per-glyph width matching. The cluster positions its text at fixed
        # coordinates compiled into the binary, which /etc cannot reach, so any
        # glyph wider than the one it replaces pushes text into its neighbour:
        # "730KM" ran into the clock, "TOTAL" into the odometer reading. Keeping
        # the target's own advance means the line occupies exactly the width the
        # layout was built for, and the only thing that changes is the shape.
        if match_widths:
            tadv = thmtx[tname][0]
            dadv = donor["hmtx"][dname][0] * scale
            condense = (tadv / dadv) if (tadv and dadv) else 1.0
        rec = DecomposingRecordingPen(dglyphs)
        dglyphs[dname].draw(rec)
        pen = TTGlyphPen(None)
        rec.replay(TransformPen(pen, (scale * condense, 0, 0, scale, 0, 0)))
        tglyf[tname] = pen.glyph()
        adv, lsb = donor["hmtx"][dname]
        if not match_widths:
            thmtx[tname] = (round(adv * scale * condense), round(lsb * scale * condense))
        done += 1
    return done


def bounds(font, name):
    """Bounding box of one glyph, by glyph name.

    A glyph the pen just built carries no xMin until it is recalculated, so a
    naive read raises AttributeError on exactly the glyphs this tool wrote.
    """
    if not isinstance(name, str):
        name = font.getBestCmap()[ord(name)]
    g = font["glyf"][name]
    g.expand(font["glyf"])
    if not g.numberOfContours:
        return None
    g.recalcBounds(font["glyf"])
    return (g.xMin, g.yMin, g.xMax, g.yMax)


def self_test(donor_path, target_path):
    donor, target = TTFont(donor_path), TTFont(target_path)
    before_n = len(target.getGlyphOrder())
    before_A = bounds(target, "A")
    # A codepoint the donor does not have. If this moves, the graft is leaking.
    control = next((cp for cp in target.getBestCmap()
                    if cp not in donor.getBestCmap() and cp > 0x370), None)
    cname = target.getBestCmap()[control]
    before_c = bounds(target, cname)

    n = graft(donor, target)
    ok = n > 50
    print("  grafted %d codepoints" % n)

    ok &= len(target.getGlyphOrder()) == before_n
    print("  glyph count unchanged: %s (%d)" % (
        len(target.getGlyphOrder()) == before_n, before_n))

    after_A = bounds(target, "A")
    ok &= after_A != before_A
    print("  'A' outline changed: %s  %s -> %s" % (after_A != before_A, before_A, after_A))

    after_c = bounds(target, cname)
    ok &= after_c == before_c
    print("  U+%04X (not in donor) untouched: %s" % (control, after_c == before_c))

    # The scale must land the donor's cap height in the target's em, not the
    # donor's. Off-by-upem is the failure this catches and it looks fine in a
    # glyph dump.
    scale = target["head"].unitsPerEm / donor["head"].unitsPerEm
    dA = bounds(donor, "A")
    want = round(dA[3] * scale)
    ok &= abs(after_A[3] - want) <= 2
    print("  'A' scaled to target em: %s (want ~%d, got %d)" % (
        abs(after_A[3] - want) <= 2, want, after_A[3]))

    ok &= target["name"].getDebugName(1) == TTFont(target_path)["name"].getDebugName(1)
    print("  family name preserved: %r" % target["name"].getDebugName(1))

    print("SELF-TEST OK" if ok else "SELF-TEST FAILED")
    return 0 if ok else 1


def main():
    a = sys.argv
    if "--donor" not in a or "--into" not in a:
        print(__doc__)
        return 2
    donor_path = a[a.index("--donor") + 1]
    target_path = a[a.index("--into") + 1]
    if "--self-test" in a:
        return self_test(donor_path, target_path)

    out = a[a.index("--out") + 1] if "--out" in a else target_path
    cond = float(a[a.index("--condense") + 1]) if "--condense" in a else 1.0
    mw = "--match-widths" in a
    donor, target = TTFont(donor_path), TTFont(target_path)
    fam = target["name"].getDebugName(1)
    n = graft(donor, target, cond, mw)
    target.save(out)
    print("  %s: grafted %d codepoints from %s, family still %r" % (
        out, n, donor["name"].getDebugName(1), fam))
    return 0 if n > 50 else 1


if __name__ == "__main__":
    sys.exit(main())
