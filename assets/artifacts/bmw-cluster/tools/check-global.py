#!/usr/bin/env python3
"""Assert the Global.qml inside a built package carries exactly the intended edits.

Substring greps are useless here: every stubbed vendor call is the live call with
a `//` in front, so a plain match counts comments as hits. Everything below strips
comment lines first, then matches whole statements.
"""
import re
import sys

src = open(sys.argv[1], encoding="utf-8", errors="replace").read()
lines = src.splitlines()
live = [l for l in lines if not l.lstrip().startswith("//")]
live_text = "\n".join(live)


def body(fn):
    """Source of one `function <fn>(...)` up to its closing brace, comments kept."""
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


fails = []


def check(label, ok):
    print(("  ok    " if ok else "  FAIL  ") + label)
    if not ok:
        fails.append(label)


# the fix itself
sc = body("shellCmd")
check("shellCmd exists", sc is not None)
if sc:
    check("shellCmd passes a QString, not the split array",
          'shell(String(temp.slice(1).join("_")))' in sc)
    check("shellCmd no longer hands shell() the array",
          not re.search(r"^\s*mEventHandleId\.item\.shell\(temp\)", sc, re.M))

# no LIVE array call survives anywhere
check("no live shell(temp) array call anywhere",
      not re.search(r"^\s*mEventHandleId\.item\.shell\(temp\)", live_text, re.M))

# dispatcher containment
check("atCmd is the try/catch wrapper",
      bool(re.search(r"function\s+atCmd\s*\([^)]*\)\s*\{\s*try\s*\{", src)))
check("atCmdDispatch defined exactly once",
      len(re.findall(r"^\s*function\s+atCmdDispatch\s*\(", src, re.M)) == 1)
at = body("atCmd")
check("atCmd calls atCmdDispatch", at is not None and "atCmdDispatch(cmd)" in at)
check("atCmd catches", at is not None and "catch" in at)

# tank goes to the MCU, not to a shell
tk = body("tankCmd")
check("tankCmd calls setFuelTank",
      tk is not None and "setFuelTank(Number(temp[1]), Number(temp[2]))" in tk)

# rtc persists
rt = body("rtcCmd")
check("rtcCmd sets clock and writes hwclock",
      rt is not None and "date -s" in rt and "hwclock -w" in rt)

# odometer deliberately NOT enabled
od = body("odoCmd")
check("odoCmd still stubbed (odometer writes stay off)",
      od is not None and not re.search(r"^\s*mEventHandleId\.item\.", od, re.M))

print()
if fails:
    print("FAILED: " + "; ".join(fails))
    sys.exit(1)
print("all Global.qml assertions passed")
