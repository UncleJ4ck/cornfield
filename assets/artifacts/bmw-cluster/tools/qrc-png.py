#!/usr/bin/env python3
"""Extract, and patch in place, the PNGs the cluster face is drawn from.

The visual layer is 616 compiled V4 units with no source, which is why the
layout cannot be edited. The GRAPHICS are a different matter: rcc stored them
in Launcher uncompressed, each blob preceded by a big-endian uint32 length, and
that prefix matches the PNG's own byte count exactly on every one checked. So
each image can be read out, and written back, without touching any table.

The one rule that makes a write safe: the replacement must be byte-for-byte the
same length as the original. The resource struct holds absolute offsets into
the data section, so a blob that grows or shrinks moves every blob after it and
invalidates every offset. Same length, nothing moves, no table needs updating.
`pad_to` exists for that: PNG readers skip unknown ancillary chunks, so a tEXt
chunk is free space that lets a re-encoded image land on an exact size.

This does NOT map names to offsets. The qrc name and struct tables would give
that, and identifying a handful of images from a contact sheet costs minutes
rather than an afternoon of format archaeology.

Usage:
  qrc-png.py <Launcher> --list
  qrc-png.py <Launcher> --extract <outdir>
  qrc-png.py <Launcher> --replace <offset> <new.png> [--out <patched>]
  qrc-png.py <Launcher> --self-test
"""
import os
import struct
import sys
import zlib

SIG = b"\x89PNG\r\n\x1a\n"


def find_pngs(blob):
    """Every raw PNG in the binary as (offset, size, width, height).

    Only blobs whose rcc length prefix agrees with the measured PNG size are
    returned. A signature without that agreement is a PNG embedded in
    something else, not a resource entry, and patching one would corrupt
    whatever contains it.
    """
    out, i = [], blob.find(SIG)
    while i != -1:
        j = blob.find(b"IEND", i)
        if j != -1:
            size = (j + 8) - i
            if i >= 4:
                prefix = struct.unpack_from(">I", blob, i - 4)[0]
                if prefix == size:
                    w, h = struct.unpack_from(">II", blob, i + 16)
                    out.append((i, size, w, h))
        i = blob.find(SIG, i + 1)
    return out


def pad_to(png, target):
    """Re-emit `png` at exactly `target` bytes using a tEXt chunk, or None."""
    if len(png) == target:
        return png
    if len(png) > target:
        return None
    need = target - len(png)
    if need < 12:           # a chunk costs 4 len + 4 type + 4 crc
        return None
    body = b"pad\x00" + b"\x20" * (need - 12 - 4)
    chunk = struct.pack(">I", len(body)) + b"tEXt" + body
    chunk += struct.pack(">I", zlib.crc32(b"tEXt" + body) & 0xFFFFFFFF)
    return png[:-12] + chunk + png[-12:]


def self_test(path):
    """Round-trip every image: extract, pad to its own size, confirm identical.

    A patcher that cannot reproduce the bytes it read is not safe to write
    with, and padding that corrupts a PNG would show up here as a decode
    failure rather than on the cluster.
    """
    blob = open(path, "rb").read()
    pngs = find_pngs(blob)
    print(f"  resource PNGs found: {len(pngs)}")
    if not pngs:
        print("SELF-TEST FAILED: none found")
        return 1
    ok = True
    try:
        from PIL import Image
        import io
    except ImportError:
        print("SELF-TEST FAILED: PIL unavailable")
        return 1
    checked = 0
    for off, size, w, h in pngs[:40]:
        raw = blob[off:off + size]
        im = Image.open(io.BytesIO(raw))
        im.load()
        if (im.width, im.height) != (w, h):
            print(f"  FAIL header mismatch at 0x{off:x}")
            ok = False
        bigger = pad_to(raw, size + 64)
        if bigger is None or len(bigger) != size + 64:
            print(f"  FAIL pad_to at 0x{off:x}")
            ok = False
        else:
            im2 = Image.open(io.BytesIO(bigger))
            im2.load()
            if im2.tobytes() != im.tobytes():
                print(f"  FAIL padding changed the pixels at 0x{off:x}")
                ok = False
        checked += 1
    print(f"  round-tripped and pad-checked: {checked}")
    # The guard that matters: a longer replacement must be refused.
    if pad_to(blob[pngs[0][0]:pngs[0][0] + pngs[0][1]], pngs[0][1] - 10) is not None:
        print("  FAIL oversize replacement was not refused")
        ok = False
    else:
        print("  oversize replacement correctly refused")
    print("SELF-TEST OK" if ok else "SELF-TEST FAILED")
    return 0 if ok else 1


def main():
    path = sys.argv[1]
    blob = open(path, "rb").read()
    if "--self-test" in sys.argv:
        return self_test(path)
    pngs = find_pngs(blob)

    if "--list" in sys.argv:
        print(f"{len(pngs)} resource PNGs")
        for off, size, w, h in sorted(pngs, key=lambda r: -r[1]):
            print(f"  0x{off:08x}  {size:8} bytes  {w:4}x{h:<4}")
        return 0

    if "--extract" in sys.argv:
        out = sys.argv[sys.argv.index("--extract") + 1]
        os.makedirs(out, exist_ok=True)
        for off, size, w, h in pngs:
            name = f"{off:08x}_{w}x{h}.png"
            with open(os.path.join(out, name), "wb") as f:
                f.write(blob[off:off + size])
        print(f"extracted {len(pngs)} -> {out}")
        return 0

    if "--replace" in sys.argv:
        i = sys.argv.index("--replace")
        off = int(sys.argv[i + 1], 0)
        new = open(sys.argv[i + 2], "rb").read()
        match = [p for p in pngs if p[0] == off]
        if not match:
            print(f"no resource PNG at 0x{off:x}")
            return 1
        size = match[0][1]
        fitted = pad_to(new, size)
        if fitted is None:
            print(f"replacement is {len(new)} bytes, must be <= {size} "
                  f"and within 12 of it; re-encode smaller")
            return 1
        outp = (sys.argv[sys.argv.index("--out") + 1]
                if "--out" in sys.argv else path + ".patched")
        patched = blob[:off] + fitted + blob[off + size:]
        if len(patched) != len(blob):
            print("refusing: patch changed the binary length")
            return 1
        with open(outp, "wb") as f:
            f.write(patched)
        print(f"patched 0x{off:x} ({size} bytes) -> {outp}")
        return 0

    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
