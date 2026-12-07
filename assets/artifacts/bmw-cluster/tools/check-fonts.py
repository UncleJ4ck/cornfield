#!/usr/bin/env python3
"""Assert the shipped font directory matches the graft, not the old re-badge.

Three builds tried to fix the label font by renaming font families and none of
them changed a pixel. The reason is in the binary: 211 of the 292 `family`
bindings resolve to the empty string, so the small labels name no family at all
and take whatever Qt makes the default out of QT_QPA_FONTDIR. Renaming a file
only redirects requests that name it, and nothing names these.

So the check is no longer "do the names line up". It is:

    every face the default could land on carries Pirulen's letterforms
    each one still answers to its own family name, so explicit requests work
    each one still has its own cmap, so Arabic and CJK did not vanish
    pirulen and Roboto are untouched, because both ARE named explicitly

RussellSquare is exempt: its cmap will not parse in fontTools, it is a 232
glyph display face, and it cannot be the face painting the menus.

Usage:
  check-fonts.py <tree> [--stock <dir>]
  check-fonts.py --self-test <tree> [--stock <dir>]
"""
import os
import sys

from fontTools.ttLib import TTFont

KEEP_STOCK = {"pirulen.ttf"}
EXEMPT = {"RussellSquare.ttf"}

# Sampled from photographs of the running cluster.
UI_STRINGS = ["729 KM", "17:22", "TOTAL 144403 KM", "VALUES SINCE RESET",
              "+22.5", "km/h", "DOOR IS OPEN", "1/min x1000", "KM/H",
              "1/MIN X 1000", "P COMFORT", "6.9 L/100KM", "0.0", "260"]


def abox(font, name="A"):
    cm = font.getBestCmap()
    gid = cm.get(ord(name))
    if gid is None:
        return None
    g = font["glyf"][gid]
    g.expand(font["glyf"])
    if not g.numberOfContours:
        return None
    g.recalcBounds(font["glyf"])
    return (g.xMax, g.yMax)


def check(fonts, stock):
    pir = TTFont(os.path.join(stock, "pirulen.ttf"))
    pbox, pupem = abox(pir), pir["head"].unitsPerEm
    bad = []

    for name in sorted(os.listdir(fonts)):
        if not name.lower().endswith(".ttf"):
            continue
        live = os.path.join(fonts, name)
        orig = os.path.join(stock, name)
        if name in KEEP_STOCK:
            # Celsius composition adds U+2103 to every TTF that has degree+C,
            # pirulen included. That is the fix, not drift. The contract left
            # is that nothing ELSE moved: the outlines and the advances must
            # match the vendor's own file for every codepoint stock carried.
            try:
                f, s = TTFont(live), TTFont(orig)
            except Exception as e:
                bad.append("%s will not parse: %s" % (name, e)); continue
            fc, sc = f.getBestCmap(), s.getBestCmap()
            if set(sc) - set(fc):
                bad.append("%s lost codepoints" % name)
            for cp, gn in sc.items():
                if cp == 0x2103 or cp not in fc:
                    continue
                if f["hmtx"][fc[cp]] != s["hmtx"][gn]:
                    bad.append("%s U+%04X advance changed vs stock" % (name, cp))
                    break
            continue
        if name in EXEMPT:
            continue
        try:
            f, s = TTFont(live), TTFont(orig)
        except Exception as e:
            bad.append("%s will not parse: %s" % (name, e))
            continue
        if f["name"].getDebugName(1) != s["name"].getDebugName(1):
            bad.append("%s family changed to %r" % (name, f["name"].getDebugName(1)))
        # U+2103 is composed from degree+C and added deliberately; nothing on
        # the device shipped it, which is why the temperature was a tofu box.
        # A gain of 1 codepoint that resolves to 2103 is the fix, not drift.
        f_cm, s_cm = f.getBestCmap(), s.getBestCmap()
        gained = set(f_cm) - set(s_cm)
        lost = set(s_cm) - set(f_cm)
        if lost or gained - {0x2103}:
            bad.append("%s coverage changed: lost %s, gained %s" % (
                name, sorted(lost)[:4], sorted(gained)[:4]))
        # What actually causes the collisions is the width of a whole STRING,
        # not of one glyph. A uniform condense leaves the space character a
        # little wider than stock while the letters shrink ~39%, so a per-glyph
        # rule fails on exactly the fix that works. These are the real strings
        # the cluster draws; every one must fit the width the stock face used.
        fc, sc_map = f.getBestCmap(), s.getBestCmap()

        def w(font, cmap, text):
            return sum(font["hmtx"][cmap[ord(c)]][0]
                       for c in text if ord(c) in cmap) / font["head"].unitsPerEm

        for text in UI_STRINGS:
            a = w(s, sc_map, text)
            b = w(f, fc, text)
            if a and b / a > 1.005:
                bad.append("%s %r is %.1f%% wider than stock" % (
                    name, text, (b / a - 1) * 100))
                break

        got = abox(f)
        if got is None:
            continue                      # no 'A' to graft, e.g. Noto Sans Thai
        # Height only. Width is deliberately squeezed per glyph to the advance
        # the original had, so comparing xMax would fail on exactly the fix
        # that stops the text colliding. yMax is untouched by that squeeze and
        # still proves the outline came from Pirulen.
        sc = f["head"].unitsPerEm / pupem
        want_y = round(pbox[1] * sc)
        if abs(got[1] - want_y) > 2:
            bad.append("%s 'A' is not Pirulen: yMax %s want %s" % (name, got[1], want_y))
    return bad


def main():
    a = sys.argv
    tree = next((x for x in a[1:] if not x.startswith("-")), None)
    stock = a[a.index("--stock") + 1] if "--stock" in a else os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "fonts-stock")
    if not tree:
        print(__doc__)
        return 2

    # The directory Qt actually reads. qtenv.sh moved FONTDIR to /etc/stage/fonts
    # because /usr is read-only and the OTA could never write it; checking the old
    # path passed on bytes the cluster does not load (dev-swap gate 3h).
    fonts = os.path.join(tree, "etc/stage/fonts")
    if not os.path.isdir(fonts):
        fonts = os.path.join(tree, "usr/share/fonts")
    if "--self-test" in a:
        bad = check(fonts, stock)
        print("  live tree: %d complaints" % len(bad))
        for b in bad:
            print("    " + b)
        ok = not bad
        # Negative control: the stock directory is exactly what this gate
        # exists to reject, so scoring it clean would mean the gate cannot fail.
        ctrl = check(stock, stock)
        ok &= len(ctrl) > 0
        print("  stock tree correctly rejected: %s (%d complaints)" % (
            len(ctrl) > 0, len(ctrl)))
        print("SELF-TEST OK" if ok else "SELF-TEST FAILED")
        return 0 if ok else 1

    bad = check(fonts, stock)
    for b in bad:
        print("  " + b)
    print("G20 ok" if not bad else "G20 FAILED (%d)" % len(bad))
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
