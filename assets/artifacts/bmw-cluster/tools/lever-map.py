#!/usr/bin/env python3
"""List the on-disk identifiers the compiled UI reads, ranked by how many units read them.

`compiled-callers.py` answers this one name at a time and shells out to
`strings` per name, which is fine for three names and useless for nine hundred.
This does one pass over the binary and one over the QML tree.

The method is the same and the reasoning behind it has not changed: Launcher
embeds the same QML tree as a qrc fallback, V4 stores identifiers UTF-16LE and
deduplicates them per compilation unit, so for an identifier

    units_in_launcher - qml_files_naming_it = units that are not an on-disk file

and a positive result means the compiled UI reads a name that lives in a file
we can edit. Those are the only levers into the 616 compiled units that do not
require patching the binary.

ASCII `strings` returns zero for every identifier including ones known to be
present, so the UTF-16LE decode is not optional; reading its silence as absence
is how this was nearly abandoned.

Usage: lever-map.py <extracted JLY_Dash dir> [--min N] [--self-test]
"""
import os
import re
import sys


IDENT = re.compile(rb"[A-Za-z0-9_]\x00")

# Launcher carries one extra copy of every on-disk identifier beyond the files
# that name it. Measured, not assumed: 16 pure-data constants that only their
# own file mentions all score exactly +1. Subtracting it puts the floor at 0.
# The count still carries about +/-2 of noise against compiled-callers.py, so
# treat it as a ranking, and confirm any single name with that tool.
BASELINE = 1


def count_name(blob, name):
    """Occurrences of `name` as a WHOLE UTF-16LE identifier in the binary.

    Counted by exact byte search rather than by decoding the blob, because a
    decode only sees one byte alignment and silently halves the result, and
    scanning both alignments then double-counts strings whose bytes happen to
    decode either way. The boundary check is what makes it a whole-identifier
    match: without it `mF48_60LTank` also matches inside `mF48_60LTankSpare`.
    """
    pat = name.encode("utf-16-le")
    n, i = 0, blob.find(pat)
    while i != -1:
        before = blob[i - 2:i]
        after = blob[i + len(pat):i + len(pat) + 2]
        if not IDENT.fullmatch(before) and not IDENT.fullmatch(after):
            n += 1
        i = blob.find(pat, i + 2)
    return n


def disk_identifiers(common):
    """Declared properties and functions, and which files name each identifier."""
    declared, named = set(), {}
    files = [f for f in sorted(os.listdir(common)) if f.endswith(".qml")]
    for f in files:
        raw = open(os.path.join(common, f), encoding="utf-8", errors="replace").read()
        live = "\n".join(l for l in raw.splitlines()
                         if not l.lstrip().startswith("//"))
        declared |= set(re.findall(
            r"property\s+(?:color|string|int|real|bool|var|alias)\s+([A-Za-z_]\w*)",
            live))
        declared |= set(re.findall(r"function\s+([A-Za-z_]\w*)\s*\(", live))
        for t in set(re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,63}", live)):
            named.setdefault(t, set()).add(f)
    return declared, named


def self_test(root):
    """Prove the instrument returns a positive before trusting a negative.

    Controls, and why these four.

    POSITIVE: vehicleSpeedDuration and fontColor. Both are declared in
    Global.qml, neither is referenced by any other on-disk file, and both are
    confirmed by hand: the duration literal is the needle animation and
    fontColor is Global.qml:2491. If the compiled UI did not read them they
    would score like pure data.

    NEGATIVE: mE60Black and mF48_60LTank. Pure data constants used only inside
    the file that declares them. Measured across 16 such names the raw delta
    is +1 every time, which is the baseline this subtracts.

    setFuelTank is NOT used as a control here. The 0168 photo proves the menu
    holds tank values, not which QML function writes them, so treating it as a
    known positive was an inference wearing a control's clothes.
    """
    blob = open(os.path.join(root, "usr/bin/Launcher"), "rb").read()
    declared, named = disk_identifiers(os.path.join(root, "etc/common"))
    ok = True
    for name, want in (("vehicleSpeedDuration", True), ("fontColor", True),
                       ("mF48_60LTank", False), ("mE60Black", False)):
        n = count_name(blob, name) - len(named.get(name, ())) - BASELINE
        got = n > 0
        print(f"  {name:20} compiled-only={n:3}  expect={'yes' if want else 'no':3}"
              f"  {'ok' if got == want else 'FAIL'}")
        ok &= got == want
    print("SELF-TEST OK" if ok else "SELF-TEST FAILED")
    return 0 if ok else 1


def main():
    root = sys.argv[1].rstrip("/")
    if "--self-test" in sys.argv:
        return self_test(root)
    floor = 1
    if "--min" in sys.argv:
        floor = int(sys.argv[sys.argv.index("--min") + 1])

    blob = open(os.path.join(root, "usr/bin/Launcher"), "rb").read()
    declared, named = disk_identifiers(os.path.join(root, "etc/common"))

    rows = []
    for name in declared:
        n = count_name(blob, name) - len(named.get(name, ())) - BASELINE
        if n >= floor:
            rows.append((n, name))
    rows.sort(reverse=True)

    print(f"on-disk declarations: {len(declared)}")
    print(f"read by the compiled UI (>= {floor} units): {len(rows)}\n")
    print(f"{'units':>6}  identifier")
    for n, name in rows:
        print(f"{n:6}  {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
