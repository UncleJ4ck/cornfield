#!/usr/bin/env python3
"""Give both speed readouts one face, and make that face an automotive one.

The compiled UI asks for two families and they are not the same font. Read out
of the UTF-16LE identifier table in usr/bin/Launcher:

  "Pirulen"  x9  six are `GlowText { id: mSpeedId }`, the big speedometer
                 digits on each cluster face, plus the tpms and tyre-angle
                 labels and one theme-list entry
  "Roboto"   x1  the `ItemInfo` unit under common/text carrying mSpeedId and
                 mUnitId, which is the small set-speed readout by the limiter

Both requests live inside compiled V4 bytecode, so neither can be edited
without patching the 31 MB binary. What can be edited is what they resolve to:
Qt indexes the font directory by the family name in each file's name table, so
re-badging a file redirects every request for that family.

Eurostile Bold Extended already ships, nothing asks for it by name, and it is
the face this kind of cluster is actually set in.

Two things here are not decoration. The backups go OUTSIDE the package tree,
because build-fw.sh zips the tree wholesale and only excludes *.orig, so a
sibling .stock would ship as a stray file. And the weight is forced to regular:
the source is a Bold face, and left as Bold it registers as the bold member of
a family whose regular member does not exist, which invites Qt to synthesise an
emboldened face over an already-heavy one.
"""
import os
import shutil
import sys

from fontTools.ttLib import TTFont

HERE = os.path.dirname(os.path.abspath(__file__))
PKG = os.path.normpath(os.path.join(
    HERE, "..", "fw-extract", "JLY_Dash", "usr", "share", "fonts"))
BACKUP = os.path.join(HERE, "fonts-stock")
SRC = os.path.join(PKG, "EurostileLTW01-BoldEx2.ttf")

# family -> (file to overwrite, nameID 4, nameID 6)
TARGETS = {
    "Roboto":  ("Roboto-Regular.ttf", "Roboto Regular", "Roboto-Regular"),
    "Pirulen": ("pirulen.ttf", "Pirulen Regular", "Pirulen-Regular"),
}

# Latin-1 printable is what the shipped language list renders. Latin Extended-A
# is absent from Pirulen too, so requiring it would reject a face that is
# already no worse than the one it replaces.
NEEDED = list(range(0x20, 0x7F)) + list(range(0xA0, 0x100))


def advance(font, text):
    cmap, hmtx, upm = font.getBestCmap(), font["hmtx"], font["head"].unitsPerEm
    return sum(hmtx[cmap[ord(c)]][0] for c in text if ord(c) in cmap) / upm


def main():
    src = TTFont(SRC)
    missing = [c for c in NEEDED if c not in src.getBestCmap()]
    if missing:
        print("source face is missing glyphs the cluster renders: " +
              " ".join(f"U+{c:04X}" for c in missing[:16]))
        return 1
    print(f"source {os.path.basename(SRC)}: Latin-1 complete")
    os.makedirs(BACKUP, exist_ok=True)

    for family, (fname, full, ps) in TARGETS.items():
        dst = os.path.join(PKG, fname)
        keep = os.path.join(BACKUP, fname)
        if not os.path.exists(keep):
            shutil.copy2(dst, keep)
        # Always measure against the pristine copy, so a second run reports the
        # same widths as the first instead of comparing the result to itself.
        was = TTFont(keep)
        for sample in ("188", "km/h", "Average consumption"):
            a, b = advance(was, sample), advance(src, sample)
            print(f"  {family:8} {sample!r:22} {a:5.2f}em -> {b:5.2f}em  x{b/a:.2f}")

        f = TTFont(SRC)
        for rec in f["name"].names:
            if rec.nameID in (1, 16):
                rec.string = family
            elif rec.nameID == 4:
                rec.string = full
            elif rec.nameID == 6:
                rec.string = ps
            elif rec.nameID in (2, 17):
                rec.string = "Regular"
        f["OS/2"].usWeightClass = 400
        f["OS/2"].fsSelection = (f["OS/2"].fsSelection & ~0x21) | 0x40
        f["head"].macStyle &= ~0x01
        f.save(dst)

        chk = TTFont(dst)
        assert chk["name"].getDebugName(1) == family, f"{fname} kept its old family"
        assert chk["name"].getDebugName(2) == "Regular", f"{fname} is still a styled face"
        assert chk["OS/2"].usWeightClass == 400, f"{fname} is still bold-weighted"
        print(f"  {family:8} -> {fname}  family={family!r} weight=400")

    print("both speed readouts now resolve to the same face")
    return 0


if __name__ == "__main__":
    sys.exit(main())
