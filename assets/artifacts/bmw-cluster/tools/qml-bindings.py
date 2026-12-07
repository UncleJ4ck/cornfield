#!/usr/bin/env python3
"""Read, and locate for patching, the constant bindings inside the compiled UI.

The 616 V4 units in Launcher carry no QML source, which is why the layout
cannot be recompiled. It can still be READ: the unit format is documented by
its own layout and was mapped here field by field against known values.

  unit header   magic 'qv4cdata', version 0x25, qtVersion 0x50e02 (5.14.2)
                +0x70 stringTableSize   +0x74 offsetToStringTable
                +0xf4 offsetToQmlUnit
  string table  u32 offsets -> QArrayData header (24 bytes), then UTF-16LE
  qml unit      +0 nImports +4 offsetToImports +8 nObjects +12 offsetToObjects
  object        +0 inheritedTypeNameIndex  +4 idNameIndex
  binding       24 bytes: +0 propertyNameIndex, +4 flags|type<<16,
                +8 value (8 bytes), +0x10 location, +0x14 valueLocation

Validated on unit 0 (bmw.qml): 6 imports and 18 objects, both matching the
file, object[0] decoding as ApplicationWindow/window, and width/height/color
coming back as Type_Script while visible comes back as Type_Boolean true.

Why this matters: a Type_Number binding's value is eight bytes at a known
offset, so changing a size, a margin or a z-order is a fixed-width write that
moves nothing. Same rule as the PNG patcher, for the same reason: the tables
hold absolute offsets, so nothing may change length.

Usage:
  qml-bindings.py <Launcher> --self-test
  qml-bindings.py <Launcher> --find <property> [<property>...]
"""
import struct
import sys

MAGIC = b"qv4cdata"

# Constants are stored as QV4 NaN-boxed Values, not as plain doubles. Decoding
# is XOR with this mask; a tag of 0xFFFF8000 afterwards means Int32 in the low
# word, anything else is the double. Without the XOR every value reads as a
# denormal near zero, which is what made a Grid's `columns` come back as -3.5
# and nearly cost a wrong patch.
NAN_MASK = 0xFFFC000000000000
INT_TAG = 0xFFFF8000
TYPES = {0: "Invalid", 1: "Boolean", 2: "Number", 3: "String", 4: "Null",
         5: "Translation", 6: "TranslationById", 7: "Script", 8: "Object",
         9: "AttachedProperty", 10: "GroupProperty"}


class Unit:
    def __init__(self, blob, base):
        self.b, self.base = blob, base
        self.size = self.u(0x18)
        self.nstr, self.ostr = self.u(0x70), self.u(0x74)
        self.q = self.u(0xF4)

    def u(self, o):
        return struct.unpack_from("<I", self.b, self.base + o)[0]

    def s(self, i):
        if i >= self.nstr:
            return None
        o = self.u(self.ostr + 4 * i)
        n = struct.unpack_from("<i", self.b, self.base + o + 4)[0]
        if not 0 <= n < 8192:
            return None
        start = self.base + o + 24
        return self.b[start:start + n * 2].decode("utf-16-le", "replace")

    def sane(self):
        return (0 < self.size < 8 << 20 and 0 < self.nstr < 20000
                and 0 < self.q < self.size)

    def line(self, a):
        """Source line of the binding at `a`."""
        return self.u(a + 0x10) & 0xFFFF

    def constant(self, i):
        """Constant `i` as a float, or None if the index is out of range."""
        nc, oc = self.u(0xA8), self.u(0xAC)
        if i >= nc:
            return None
        raw = struct.unpack_from("<Q", self.b, self.base + oc + 8 * i)[0]
        v = raw ^ NAN_MASK
        if (v >> 32) == INT_TAG:
            return float(struct.unpack("<i", struct.pack("<I", v & 0xFFFFFFFF))[0])
        return struct.unpack("<d", struct.pack("<Q", v))[0]

    def runs(self):
        """Binding arrays, found as contiguous runs of valid 24-byte records.

        Scanning at a 4-byte stride instead finds phantoms: a stray word pair
        can look like a name and a type, and those false records resolve to
        nonsense. A real array is several in a row, so requiring a run of three
        is what separates them.
        """
        out, a = [], self.q
        while a < self.size - 24:
            if self.record(a):
                n, b = 0, a
                while b < self.size - 24 and self.record(b):
                    n, b = n + 1, b + 24
                if n >= 1:
                    out.append((a, n))
                    a = b
                    continue
            a += 4
        return out

    def record(self, a):
        """One binding at `a`, as (name, type, value), or None.

        Every field is range-checked against the unit's own tables, which is
        what lets a single record be trusted. The earlier version only checked
        the name and the type and leaned on a run of three to suppress the
        phantoms that got through; that threshold then silently dropped every
        binding array shorter than three and lost real layout constants.
        Measured against QML source: Debug.qml's numbers only came back once
        the threshold went to two, and Verification.qml's only at one.
        """
        nm = self.u(a)
        if nm == 0 or nm >= self.nstr:
            return None
        w = self.u(a + 4)
        t = w >> 16
        if t == 0 or t not in TYPES or (w & 0xFFFF) > 0xFF:
            return None
        s = self.s(nm)
        if not s or not (s[0].isalpha() or s[0] == "_"):
            return None
        # A QML property name cannot contain a space. The string table is full
        # of "expression for <name>" debug labels, and without this a stray
        # word pair pointing at one reads as a binding: four different objects
        # came back with a property called "expression for mX3Vehicles".
        if not all(c.isalnum() or c == "_" or c == "." for c in s):
            return None
        v = self.u(a + 8)
        # The value is an index, and which table it indexes depends on the
        # type. An out-of-range index is the tell for a phantom record.
        if t == 2 and v >= self.u(0xA8):          # Number -> constant table
            return None
        if t == 3 and v >= self.nstr:             # String -> string table
            return None
        if t in (1,) and v > 1:                   # Boolean
            return None
        # Location packs the COLUMN in the high half and the LINE in the low
        # half, the opposite of the obvious guess. Confirmed against source:
        # the lines decoded for Debug.qml are 14, 15, 23, 24, 33, 38, 39, 42,
        # which are exactly where its numeric bindings sit in the file.
        loc = self.u(a + 0x10)
        if (loc & 0xFFFF) > 20000 or (loc >> 16) > 2000:
            return None
        return (s, t, v)

    def objects(self):
        n, off = self.u(self.q + 8), self.u(self.q + 12)
        if not 0 < n < 20000:
            return []
        return [self.q + self.u(self.q + off + 4 * i) for i in range(n)]

    def bindings(self):
        """Every binding record, found by scanning for a valid name+type pair.

        The object struct's own table offsets were not reliably mappable
        across versions, and a scan that validates both fields costs nothing
        and cannot wander outside the unit.
        """
        out = []
        for a in range(self.q, self.size - 24, 4):
            name = self.u(a)
            if name == 0 or name >= self.nstr:
                continue
            word = self.u(a + 4)
            t = word >> 16
            # Type_Invalid is the padding/zero case and matches everywhere, so
            # accepting it turns this scan into a string search.
            if t == 0 or t not in TYPES or (word & 0xFFFF) > 0xFF:
                continue
            nm = self.s(name)
            if not nm or not nm[0].isalpha():
                continue
            out.append((a, nm, t, self.base + a + 8))
        return out


def units(blob):
    i = blob.find(MAGIC)
    while i != -1:
        u = Unit(blob, i)
        if u.sane():
            yield u
        i = blob.find(MAGIC, i + 1)


def self_test(blob):
    us = list(units(blob))
    print(f"  units parsed: {len(us)}")
    ok = len(us) > 600
    u = us[0]
    nimp, nobj = u.u(u.q), u.u(u.q + 8)
    print(f"  unit0 imports={nimp} objects={nobj}  (bmw.qml has 6 and 18)")
    ok &= (nimp, nobj) == (6, 18)
    o = u.objects()[0]
    t, i = u.s(u.u(o)), u.s(u.u(o + 4))
    print(f"  unit0 object[0] = {t!r} id {i!r}")
    ok &= (t, i) == ("ApplicationWindow", "window")
    got = {}
    for a, n in u.runs():
        for k in range(n):
            nm, ty, _ = u.record(a + 24 * k)
            got.setdefault(nm, set()).add(TYPES[ty])
    for nm, want in (("width", "Script"), ("height", "Script"),
                     ("visible", "Boolean"), ("color", "Script")):
        have = got.get(nm, set())
        print(f"  unit0 binding {nm:8} -> {sorted(have)}  (expect {want})")
        ok &= want in have
    # Negative: a name that is not a property must not come back as a binding.
    print(f"  'QtQuick' is not reported as a binding: {'QtQuick' not in got}")
    ok &= "QtQuick" not in got

    # GROUND TRUTH, not plausibility. Every constant in a unit decodes to a
    # believable layout number whatever index you pick, so "these look sane"
    # proves nothing about the index mapping. etc/common/Debug.qml ships as
    # source AND as a compiled unit, so its numbers and the lines they sit on
    # are known independently of anything this tool does.
    TRUTH = [(14, "width", 200.0), (15, "height", 30.0), (23, "height", 30.0),
             (24, "radius", 5.0), (33, "pixelSize", 28.0), (38, "width", 200.0),
             (39, "height", 30.0), (42, "pixelSize", 28.0)]
    probe = Unit(blob, 0x00031530)
    rows = []
    for a, n in probe.runs():
        for k in range(n):
            nm, ty, v = probe.record(a + 24 * k)
            if TYPES[ty] == "Number":
                val = probe.constant(v)
                if val is not None:
                    rows.append((probe.line(a + 24 * k), nm, val))
    rows.sort()
    print(f"  Debug.qml unit decoded {len(rows)} numeric bindings")
    print(f"  expected from source   {len(TRUTH)}")
    ok &= rows == sorted(TRUTH)
    if rows != sorted(TRUTH):
        print(f"    decoded: {rows}")
        print(f"    source : {sorted(TRUTH)}")
    print("SELF-TEST OK" if ok else "SELF-TEST FAILED")
    return 0 if ok else 1


def main():
    blob = open(sys.argv[1], "rb").read()
    if "--self-test" in sys.argv:
        return self_test(blob)
    if "--find" in sys.argv:
        wanted = set(sys.argv[sys.argv.index("--find") + 1:])
        rows = []
        for u in units(blob):
            nc, oc = u.u(0xA8), u.u(0xAC)
            for a, n in u.runs():
                for k in range(n):
                    nm, ty, v = u.record(a + 24 * k)
                    if nm not in wanted or TYPES[ty] != "Number":
                        continue
                    val = u.constant(v)
                    if val is None:
                        continue
                    # Address of the CONSTANT, which is what a patch writes.
                    rows.append((u.base, nm, val, u.base + oc + 8 * v, v))
        for base, nm, val, addr, idx in rows:
            print(f"  unit@0x{base:08x} {nm:22} = {val:<12.6g} "
                  f"const[{idx}] @0x{addr:08x}")
        print(f"{len(rows)} constant bindings")
        return 0
    if "--set" in sys.argv:
        i = sys.argv.index("--set")
        addr = int(sys.argv[i + 1], 0)
        new = float(sys.argv[i + 2])
        out = (sys.argv[sys.argv.index("--out") + 1]
               if "--out" in sys.argv else sys.argv[1] + ".patched")
        # Find the owning unit so the constant can be read back the same way
        # the engine will read it, and so a stray address is refused.
        owner = None
        for u in units(blob):
            nc, oc = u.u(0xA8), u.u(0xAC)
            lo = u.base + oc
            if lo <= addr < lo + 8 * nc and (addr - lo) % 8 == 0:
                owner = (u, (addr - lo) // 8)
                break
        if owner is None:
            print(f"0x{addr:08x} is not a constant slot in any unit")
            return 1
        u, idx = owner
        before = u.constant(idx)
        # How many bindings in this unit share the slot. Patching a shared
        # constant changes every one of them, which is almost never intended.
        shared = 0
        for a, n in u.runs():
            for k in range(n):
                r = u.record(a + 24 * k)
                if r and TYPES[r[1]] == "Number" and r[2] == idx:
                    shared += 1
        print(f"  const[{idx}] of unit@0x{u.base:08x} = {before}")
        print(f"  bindings sharing this slot: {shared}")
        if shared != 1:
            print("  refusing: patch a slot used by exactly one binding, "
                  "or every user of it moves")
            return 1
        enc = struct.unpack("<Q", struct.pack("<d", new))[0] ^ NAN_MASK
        patched = (blob[:addr] + struct.pack("<Q", enc) + blob[addr + 8:])
        if len(patched) != len(blob):
            print("  refusing: length changed")
            return 1
        with open(out, "wb") as f:
            f.write(patched)
        back = Unit(open(out, "rb").read(), u.base).constant(idx)
        print(f"  wrote {new} -> reads back {back}  "
              f"{'ok' if back == new else 'MISMATCH'}")
        return 0 if back == new else 1

    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
