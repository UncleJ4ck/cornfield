#!/usr/bin/env python3
"""Decide whether the COMPILED UI calls a QML identifier, not just the on-disk QML.

Most of this cluster's views are precompiled V4 units inside the 31 MB Launcher,
so "no caller in etc/" never meant "dead". It meant "I cannot see the caller".
This closes that gap.

How it works. Launcher embeds the same QML tree as a qrc fallback (mRccPrefix
returns a qrc path off linux), and V4 stores identifiers as UTF-16LE, deduped
once per compilation unit. So:

    units_in_launcher - units_on_disk = callers that exist only in compiled QML

Comments are not compiled, so the on-disk side must ignore comment-only files or
the delta goes negative. That negative is exactly how this bug was caught.

Run against the STOCK tree, since the Launcher in the payload is the stock one
and local edits would be counted on one side only.

Usage: compiled-callers.py <stock JLY_Dash dir> [identifier ...]
       compiled-callers.py <stock JLY_Dash dir> --self-test
"""
import glob
import re
import subprocess
import sys

root = sys.argv[1].rstrip("/")
args = sys.argv[2:]


def live_files(ident):
    """On-disk QML files referencing ident outside a comment line."""
    pat = re.compile(r"\b%s\b" % re.escape(ident))
    hits = []
    for f in glob.glob(root + "/etc/**/*.qml", recursive=True):
        for line in open(f, encoding="utf-8", errors="replace"):
            s = line.lstrip()
            if s.startswith("//"):
                continue
            # a trailing comment still compiles the code before it
            code = line.split("//")[0] if '"' not in line else line
            if pat.search(code):
                hits.append(f)
                break
    return hits


_cache = None


def launcher_units(ident):
    global _cache
    if _cache is None:
        out = subprocess.run(["strings", "-a", "-e", "l", root + "/usr/bin/Launcher"],
                             capture_output=True, text=True, errors="replace").stdout
        _cache = {}
        for line in out.split("\n"):
            _cache[line] = _cache.get(line, 0) + 1
    return _cache.get(ident, 0)


def report(ident):
    d = live_files(ident)
    b = launcher_units(ident)
    extra = b - len(d)
    verdict = ("COMPILED CALLER x%d" % extra) if extra > 0 else (
        "no compiled caller" if extra == 0 else "UNDERCOUNT (check %d disk files)" % len(d))
    print("  %-22s disk=%-2d launcher=%-2d  %s" % (ident, len(d), b, verdict))
    return extra


if "--self-test" in args:
    # The instrument must return a positive on something known present, or its
    # negatives are manufactured. setFuelTank is the control: the 0168 Fuel Tank
    # menu demonstrably writes the MCU (photographed on the device showing
    # Main 27 L / Sub 33 L), and no on-disk QML calls it in the stock tree.
    print("positive control: setFuelTank must show a compiled caller")
    ok_pos = report("setFuelTank") > 0
    print("negative control: mF48_60LTank is a pure data constant, must show none")
    ok_neg = report("mF48_60LTank") == 0
    print("negative control: vehicleModelCmd is on-disk only, must show none")
    ok_neg2 = report("vehicleModelCmd") == 0
    print()
    if ok_pos and ok_neg and ok_neg2:
        print("SELF-TEST OK")
        sys.exit(0)
    print("SELF-TEST FAILED")
    sys.exit(1)

for ident in args:
    report(ident)
