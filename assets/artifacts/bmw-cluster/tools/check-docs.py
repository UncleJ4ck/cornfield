#!/usr/bin/env python3
"""Assert the shipping docs carry the claims the gate ledger says they carry.

A finding written up without its arithmetic and without the one observation
that would kill it is a story, not a finding. This is the gate that stops the
664 km section degrading into "the car is wrong" next time someone edits it.

Usage: check-docs.py [findings.md] [ready.md]
"""
import re
import sys

base = "/home/user/Desktop/Now/free-time/dev/digital-cluster/"
findings = sys.argv[1] if len(sys.argv) > 1 else base + "FINDINGS.md"
ready = sys.argv[2] if len(sys.argv) > 2 else base + "READY.md"

F = open(findings, encoding="utf-8").read()
fails = []


def check(label, ok):
    print(("  ok    " if ok else "  FAIL  ") + label)
    if not ok:
        fails.append(label)


# the pair encoding has to be shown as evidence, not asserted
pairs = [("mF01_74LTank", "43, 31", "74"), ("mF25_69LTank", "45, 24", "69"),
         ("mF15_85LTank", "44, 41", "85"), ("mF30_56LTank", "40, 16", "56"),
         ("mF48_60LTank", "27, 33", "60")]
check("tank pair encoding shown against all five labelled constants",
      all(n in F and p in F for n, p, _ in pairs))
check("the pairs actually sum to the capacity each name claims",
      all(sum(int(x) for x in p.split(",")) == int(s) for _, p, s in pairs))

# the load-bearing defect, with its evidence
check("every commented vendor setFuelTank call site is cited by line",
      all(("Global.qml:" + n) in F for n in ("4502", "4503", "4521", "4522")))
# prose wraps, so collapse whitespace before matching a sentence
Fflat = re.sub(r"\s+", " ", F)
check("states that no build has ever sent a tank size",
      re.search(r"no build of this firmware.*?has ever told the MCU", Fflat) is not None)

# the arithmetic, and the honesty about it
check("ratio arithmetic present (0.738 observed vs 0.731 predicted)",
      "0.738" in F and "0.731" in F)
check("arithmetic is marked as hypothesis, not mechanism",
      "it is not proof" in F or "is not proof" in F)

# the disproof clause
check("disproof clause names the exact reversible command",
      "AT+TANK_0_38" in F and "AT+TANK_1_14" in F)
check("disproof admits the reading may move the wrong way",
      "will lower the reading" in F)

# the retraction
check("TASKS.md Task 2 reasoning is explicitly corrected",
      "Correction to TASKS.md Task 2" in F and "Global.qml:1640" in F)

# Round 4's arithmetic was refuted on the device. The retraction has to stay
# attached to the claim, or the next reader inherits a dead theory as fact.
check("the 38 L arithmetic is retracted, not quietly edited",
      "Retraction 1: the MCU believes 60 L, not 38 L" in F)
check("the overstated 'never sent' claim is narrowed",
      "Retraction 2" in F and "model-selection" in Fflat)
check("the unit-setting false alarm is recorded as a near miss",
      "Retraction 3: the unit settings are NOT broken" in F)

# the confirmed experiment: prediction registered BEFORE the measurement
check("DTE linearity carries a pre-registered prediction and the measurement",
      "617.9" in F and "626 km" in F and "1.31" in F)
check("the compiled-caller instrument documents its positive control",
      "compiled-callers.py" in F and "manufactured" in F)

# house style, both shipping docs
DASHES = "—–―−﹘﹣－"
for path in (findings, ready):
    txt = open(path, encoding="utf-8").read()
    bad = [c for c in DASHES if c in txt]
    check("no dash-family punctuation in " + path.rsplit("/", 1)[-1], not bad)

print()
if fails:
    print("FAILED: " + "; ".join(fails))
    sys.exit(1)
print("DOCS OK")
