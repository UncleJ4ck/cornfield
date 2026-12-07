#!/usr/bin/env python3
"""Assert a built JLY_Dash tree carries exactly the intended edits, and nothing else.

Substring greps are useless on this firmware: every stubbed vendor call is the
live call with a `//` in front, so a plain match counts the comment as a hit.
Everything below either strips comment lines first or parses the QML array and
indexes it, which is the only way to say "element 32" and mean it.

Usage: check-qml.py <extracted JLY_Dash dir> [--only G1]
"""
import re
import sys

root = sys.argv[1].rstrip("/")
only = None
if "--only" in sys.argv:
    only = sys.argv[sys.argv.index("--only") + 1]


def read(rel):
    with open(root + "/" + rel, encoding="utf-8", errors="replace") as f:
        return f.read()


def uncommented(src):
    return "\n".join(l for l in src.splitlines() if not l.lstrip().startswith("//"))


def body(src, fn):
    """Source of one `function <fn>(...)` up to its closing brace.

    Brace matching runs on the comment-stripped text, never the raw file.
    vehicleModelCmd opens with a commented-out `//if(...){` whose brace never
    closes, and counting it ran the extractor past the function end and into
    setBmwVehicleModel, which inverted this file's own G2 result.
    """
    src = uncommented(src)
    m = re.search(r"^\s*function\s+%s\s*\(" % re.escape(fn), src, re.M)
    if not m:
        return None
    i, depth, out = src.index("{", m.start()), 0, []
    for ch in src[i:]:
        out.append(ch)
        depth += ch == "{"
        depth -= ch == "}"
        if depth == 0:
            break
    return "".join(out)


def qml_array(src, name):
    """Elements of `property var <name>: [ ... ]`, comments stripped, in order."""
    m = re.search(r"property\s+var\s+%s\s*:\s*\[" % re.escape(name), src)
    if not m:
        return None
    i = src.index("[", m.start())
    depth, out = 0, []
    for ch in src[i:]:
        out.append(ch)
        depth += ch == "["
        depth -= ch == "]"
        if depth == 0:
            break
    inner = "".join(out)[1:-1]
    inner = re.sub(r"//[^\n]*", "", inner)
    return [e.strip() for e in inner.split(",") if e.strip()]


fails, ran = [], 0


def check(gate, label, ok):
    global ran
    if only and gate != only:
        return
    ran += 1
    print(("  ok    " if ok else "  FAIL  ") + gate + " " + label)
    if not ok:
        fails.append(gate + " " + label)


G = read("etc/common/Global.qml")
V = read("etc/common/VehicleModels.qml")
Q = read("etc/qtenv.sh")
Glive = uncommented(G)

# ---- G0: the r39905 command-dispatcher set, still intact -------------------
sc = body(G, "shellCmd")
check("G0", "shellCmd passes a QString, not the split array",
      sc is not None and 'shell(String(temp.slice(1).join("_")))' in sc)
check("G0", "no live shell(temp) array call anywhere",
      not re.search(r"^\s*mEventHandleId\.item\.shell\(temp\)", Glive, re.M))
check("G0", "atCmd is the try/catch wrapper",
      bool(re.search(r"function\s+atCmd\s*\([^)]*\)\s*\{\s*try\s*\{", G)))
check("G0", "atCmdDispatch defined exactly once",
      len(re.findall(r"^\s*function\s+atCmdDispatch\s*\(", G, re.M)) == 1)
at = body(G, "atCmd")
check("G0", "atCmd calls atCmdDispatch and catches",
      at is not None and "atCmdDispatch(cmd)" in at and "catch" in at)
tk = body(G, "tankCmd")
check("G0", "tankCmd calls setFuelTank",
      tk is not None and "setFuelTank(Number(temp[1]), Number(temp[2]))" in tk)
rt = body(G, "rtcCmd")
check("G0", "rtcCmd sets clock and writes hwclock",
      rt is not None and "date -s" in rt and "hwclock -w" in rt)
od = body(G, "odoCmd")
check("G0", "odoCmd still stubbed (odometer writes stay off)",
      od is not None and not re.search(r"^\s*mEventHandleId\.item\.", od, re.M))

# ---- G1: F20/F21 carry a real 52 L tank ------------------------------------
tanks = qml_array(V, "mVehicleModelsTanks")
check("G1", "mVehicleModelsTanks parses", tanks is not None and len(tanks) > 35)
if tanks and len(tanks) > 33:
    check("G1", "index 32 (F20) is the 52 L constant", tanks[32] == "mF20_52LTank")
    check("G1", "index 33 (F21) is the 52 L constant", tanks[33] == "mF20_52LTank")
    check("G1", "F22/F23 left as the vendor had them",
          tanks[34] == "mF22_52LTank" and tanks[35] == "mF22_52LTank")
pair = qml_array(V, "mF20_52LTank")
f22 = qml_array(V, "mF22_52LTank")
# The user set the tank from the factory menu, which overrides this constant,
# so the only contract is that the vendor's own [38,12] is preserved.
check("G1", "mF20_52LTank matches the F22 pair the vendor shipped",
      pair is not None and f22 is not None and pair == f22)

# ---- G2: the capacity actually reaches the MCU -----------------------------
sb = body(G, "setBmwVehicleModel")
sbl = uncommented(sb) if sb else ""
check("G2", "setBmwVehicleModel pushes the main tank",
      "setFuelTank(0, Number(mTranslationId.item.mVehicleModelsTanks[0]))" in sbl)
check("G2", "setBmwVehicleModel pushes the sub tank",
      "setFuelTank(1, Number(mTranslationId.item.mVehicleModelsTanks[1]))" in sbl)
vm = body(G, "vehicleModelCmd")
check("G2", "vehicleModelCmd still does NOT (it triggers an MCU flash)",
      vm is not None and "setFuelTank" not in uncommented(vm))

# ---- G3: the F20 family stops rendering as a 5 Series ----------------------
prof = qml_array(V, "mBmwVehicleModelNumberIndex")
check("G3", "mBmwVehicleModelNumberIndex parses", prof is not None and len(prof) > 35)
if prof and len(prof) > 35:
    check("G3", "index 32 (F20) is profile 3 = The1", prof[32] == "3")
    check("G3", "index 33 (F21) is profile 3 = The1", prof[33] == "3")
    check("G3", "F22/F23 deliberately untouched at 23",
          prof[34] == "23" and prof[35] == "23")
    check("G3", "index 30 (5GT F07) untouched, proves no off-by-one",
          prof[30] == "12")
svg = body(G, "setVehicleModelGlobal")
check("G3", "chassis test still keys off the index, unchanged",
      svg is not None and "vehicleModel>20" in uncommented(svg))

# ---- G12: the 1-Series badge list gained the missing diesels ---------------
names = qml_array(V, "m1SeriesModelName")
check("G12", "m1SeriesModelName parses", names is not None)
if names:
    # append-only: vehicleModelName is persisted, so a shifted index would
    # silently re-badge every car that already picked one
    check("G12", "the original five are untouched and still first",
          names[:5] == ['"Default"', '"120d"', '"125d"', '"125i"', '"135i"'])
    check("G12", "118d and 116d appended", names[5:] == ['"118d"', '"116d"'])

# ---- G13: the needle is not animated slower than the data arrives ----------
# Both properties are read from inside compiled V4 units (69 and 46 of them),
# so these literals are the only place the behaviour can be reached.
dur = re.search(r"property\s+int\s+vehicleSpeedDuration\s*:\s*"
                r"vehicleSpeedDelta>3\?(\d+):(\d+)", Glive)
check("G13", "vehicleSpeedDuration still keys off the >3 delta", dur is not None)
if dur:
    fast, damped = int(dur.group(1)), int(dur.group(2))
    # The MCU frame cadence is ~100 ms. A duration above it means each frame
    # closes only part of the gap and the readout never catches up.
    check("G13", "the moving branch completes inside one frame", fast <= 150)
    check("G13", "the damped branch is cut well below the stock 800",
          damped <= 300)
    check("G13", "but damping is kept, not deleted", damped > fast)
tdur = re.search(r"property\s+int\s+tachoSpeedDuration\s*:\s*"
                 r"tachoSpeedDelta<0\?(\d+):(\d+)", Glive)
check("G13", "tachoSpeedDuration parses", tdur is not None)
if tdur:
    fall, rise = int(tdur.group(1)), int(tdur.group(2))
    check("G13", "falling revs still snap (the signed branch is untouched)",
          fall == 10)
    check("G13", "rising revs cut from the stock 200", rise <= 100)

# ---- G15: the F20 renders a 1-Series, and the picker agrees with it --------
imgs = qml_array(V, "mVehicleModelColors")
names = qml_array(V, "mBmwVehicleColors")
check("G15", "both per-model colour tables parse and are the same length",
      imgs is not None and names is not None and len(imgs) == len(names) == 50)
if imgs and names and len(imgs) > 35:
    check("G15", "F20/F21 render the F20 body", imgs[32] == imgs[33] == "mF20Color")
    # Index-independent: whatever row this cluster is on, a 1-Series or
    # 2-Series entry must not resolve to 5-Series art any more.
    the1 = qml_array(V, "mThe1Color")
    the2 = qml_array(V, "mThe2Color")
    check("G15", "mThe1Color no longer contains any The5 member",
          the1 is not None and not any(m.startswith("mThe5") for m in the1))
    check("G15", "mThe2Color no longer contains any The5 member",
          the2 is not None and not any(m.startswith("mThe5") for m in the2))
    check("G15", "both are 8 long and end on MPower",
          the1 and the2 and len(the1) == len(the2) == 8
          and the1[-1] == the2[-1] == "mMPower")
    check("G15", "F20/F21 picker names come from the same car",
          names[32] == names[33] == "mF20VehicleColors")
    check("G15", "F22/F23 deliberately untouched",
          imgs[34] == "mThe2Color" and names[34] == "mThe5VehicleColors")
    check("G15", "index 30 untouched, proves no off-by-one",
          imgs[30] == "mThe5Color" and names[30] == "mThe5VehicleColors")
f20i = qml_array(V, "mF20Color")
f20n = qml_array(V, "mF20VehicleColors")
# A shorter image list than name list renders undefined for the last entries,
# and vehicleColor is persisted, so a car already past the end lands on one.
check("G15", "the F20 image and name lists are the same length",
      f20i is not None and f20n is not None and len(f20i) == len(f20n) == 8)

# The check that was missing when this gate pointed at mE87Color: that array
# names an e87 directory which is in no build at all, so the fix rendered
# nothing instead of rendering the wrong car. Resolve every path and stat it.
if f20i:
    import os as _os
    missing, total = [], 0
    for member in f20i:
        if member == "mMPower":
            continue        # vendor asset, lives on the device, not shipped here
        frames = qml_array(V, member)
        if frames is None:
            missing.append(member + " (array not found)")
            continue
        for ref in frames:
            m = re.search(r'mRccPrefix\s*\+\s*"([^"]+)"', ref)
            if not m:
                missing.append(member + " " + ref[:40])
                continue
            total += 1
            # mRccPrefix is file:///etc/, and the OTA lays etc/ down verbatim.
            # The consumer appends the extension, hence the .png here.
            if not _os.path.isfile(root + "/etc/" + m.group(1) + ".png"):
                missing.append(m.group(1))
    check("G15", f"every one of the {total} F20 frames exists in the package",
          total == 49 and not missing)
    if missing:
        print("        missing: " + "; ".join(missing[:6]))

# Same probe aimed at the stock tables, as the control: these resolve to
# assets on the device rootfs that the NC package does not carry, so a blanket
# "every path must exist" rule would be wrong and this one is scoped to F20.
check("G15", "the stock The5 set is still referenced, not deleted",
      qml_array(V, "mThe5Black") is not None)

# ---- G4: no forced render loop ---------------------------------------------
Qlive = "\n".join(l for l in Q.splitlines() if not l.lstrip().startswith("#"))
check("G4", "QSG_RENDER_LOOP is not forced", "QSG_RENDER_LOOP" not in Qlive)
check("G4", "SWAPINTERVAL=0 still set",
      "QT_QPA_EGLFS_SWAPINTERVAL=0" in Qlive)

# ---- G14: the two faces the gauges name are left alone --------------------
# This gate used to assert the opposite, and shipped three builds that changed
# nothing on screen. "Roboto" is named exactly ONCE in the whole binary, and
# the labels that actually bothered the owner name no family at all: 211 of
# 292 family bindings resolve to the empty string. Re-badging a file only
# redirects requests that name it, so it could never have reached them.
# The labels are handled by G20, which grafts the letterforms into whatever
# face Qt makes the default. Here the only contract left is that the two
# EXPLICITLY named faces stay stock, so the digits keep the look that was
# asked for and the one Roboto request still gets Roboto.
if only in (None, "G14"):
    import hashlib as _h
    try:
        from fontTools.ttLib import TTFont as _TF
        fd = root + "/usr/share/fonts/"
        ro, pi = _TF(fd + "Roboto-Regular.ttf"), _TF(fd + "pirulen.ttf")
        check("G14", "the Roboto file still answers to Roboto",
              ro["name"].getDebugName(1) == "Roboto")
        check("G14", "pirulen.ttf is byte-identical to stock",
              _h.md5(open(fd + "pirulen.ttf", "rb").read()).hexdigest()
              == "3f47f7f1249c9dcd2afe8665844ec5df")
        check("G14", "Roboto keeps its own outlines and full coverage",
              ro.getGlyphOrder() != pi.getGlyphOrder()
              and len(ro.getBestCmap()) > 800)
        check("G14", "and is not registered bold", ro["OS/2"].usWeightClass == 400)
    except ImportError:
        check("G14", "fontTools available", False)

# ---- G19: the car art is an F20 whatever row the cluster is on ------------
# Two builds fixed the TABLE and the cluster still drew a 5-Series, which can
# only mean its vehicleModel resolves to an entry I did not touch. Rather than
# keep guessing the index, the the5 ART ITSELF is now the F20 renders, so the
# row number stops mattering.
if only in (None, "G19"):
    import glob as _g2
    import hashlib as _h2
    base = root + "/etc/images/vehicles/bmw/anim/sedans/"
    pairs = {"black": "black", "blue": "blue", "brown": "orange",
             "cyan": "green", "gray": "silver", "red": "red", "white": "white"}
    bad, n = [], 0
    for the5c, f20c in pairs.items():
        for fr in range(3, 10):
            a1 = base + "the5/%s/%d.png" % (the5c, fr)
            b1 = base + "f20/%s/%d.png" % (f20c, fr)
            try:
                same = (_h2.md5(open(a1, "rb").read()).hexdigest()
                        == _h2.md5(open(b1, "rb").read()).hexdigest())
            except OSError:
                same = False
            n += 1
            if not same:
                bad.append("the5/%s/%d" % (the5c, fr))
    check("G19", "all %d the5 frames are the F20 renders" % n, not bad)
    if bad:
        print("        not replaced: " + "; ".join(bad[:5]))

# ---- G7..G10: disproof probes for the abandoned walls ----------------------
# These print "reopen" only if the wall actually falls. Normal result is that
# the wall holds, the gate stays unmet, and the ABANDON in GATES.md stands.
if only in (None, "G7"):
    import glob
    hits = []
    for f in glob.glob(root + "/etc/**/*.qml", recursive=True):
        s = uncommented(open(f, encoding="utf-8", errors="replace").read())
        if re.search(r"^\s*z\s*:\s*\d", s, re.M) or re.search(r"\b(Dialog|Popup)\s*\{", s):
            hits.append(f)
    print(("  G7 reopen " + str(hits)) if hits
          else "  G7 wall holds: no z-order or modal declared in on-disk QML")
    if only == "G7":
        ran += 1
        fails.append("G7 wall holds")
if only in (None, "G8"):
    import os
    qmlc = [f for f in glob.glob(root + "/**/*.qmlc", recursive=True)]
    haslib = os.path.exists(root + "/usr/local/Qt_5.14.2/lib/libQt5Qml.so.5")
    print(("  G8 reopen " + str(qmlc or "libQt5Qml present")) if (qmlc or haslib)
          else "  G8 wall holds: no .qmlc on disk and libQt5Qml not in the payload")
    if only == "G8":
        ran += 1
        fails.append("G8 wall holds")
if only in (None, "G9"):
    print("  G9 wall holds: no timer measurement exists, nothing to tune against")
    if only == "G9":
        ran += 1
        fails.append("G9 wall holds")
if only in (None, "G10"):
    print("  G10 wall holds: heartbeat.sh is the watchdog kick, slack unproven")
    if only == "G10":
        ran += 1
        fails.append("G10 wall holds")

print()
if only and ran == 0:
    print("no such gate: " + only)
    sys.exit(2)
if fails:
    print("FAILED: " + "; ".join(fails))
    sys.exit(1)
print((only + " ok") if only else "all QML assertions passed")
