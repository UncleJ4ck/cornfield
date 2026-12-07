#!/usr/bin/env bash
# Repack the modified tree as a ZipCrypto package the cluster will accept.
# Same password and layout as the vendor's own build.
set -eu
# resolve before the cd below, or the checker lookup lands in $OUT
HERE=$(cd "$(dirname "$0")" && pwd)
D=$(cd "$HERE/.." && pwd)
SRC=$D/fw-extract
OUT=$D/firmware/custom
PW='jly@2025'
# date must sort ABOVE the vendor's 20251211.102706 or the device sees no update
STAMP=20260105.090000
REV=r39926
NAME="JLY_Dash-BMW-T507-NC-${STAMP}-${REV}.zip"

mkdir -p "$OUT"
rm -f "$OUT/$NAME"

# Harness session locks keep reappearing under the tree whenever cwd is inside
# it. They must never reach the device, so drop them here as well as excluding.
find "$SRC" -name '.claude' -type d -prune -exec rm -rf {} + 2>/dev/null || true

cd "$SRC"
zip -q -r -P "$PW" "$OUT/$NAME" JLY_Dash -x '*.orig' -x '*/.claude*'

cd "$OUT"
SIZE=$(stat -c %s "$NAME")
MD5=$(md5sum "$NAME" | cut -d' ' -f1)
MB=$(( (SIZE + 1048576 - 1) / 1048576 ))

cat > bmw.json <<JSON
{
        "platform":     "T507",
        "custom":       "JLY_Dash",
        "model":        "BMW",
        "type":         1,
        "md5sum":       "${MD5}",
        "url":          "http://api.sntron.cn/download/t5q/JLY_Dash/bmw/NC/${NAME}",
        "mcu":          "",
        "mcu_ver":      "",
        "date":         "${STAMP}",
        "size":         "${MB}M"
}
JSON

echo "package : $NAME"
echo "size    : $SIZE bytes (${MB}M)"
echo "md5     : $MD5"

echo
echo "--- integrity: opens with the stock password? ---"
unzip -P "$PW" -t "$NAME" >/dev/null 2>&1 && echo "  ok    opens" || { echo "  FAIL  bad archive"; exit 1; }

echo "--- file count vs source (dirs excluded both sides) ---"
# The shellcmd filenames contain spaces, so any field-splitting count off
# `unzip -l` is wrong rather than merely imprecise. Read the central directory.
zf=$(python3 -c "import sys,zipfile;print(sum(1 for i in zipfile.ZipFile(sys.argv[1]).infolist() if not i.is_dir()))" "$NAME")
df=$(find "$SRC/JLY_Dash" -type f | wc -l)
echo "  in zip : $zf"
echo "  on disk: $df"
[ "$zf" -eq "$df" ] || { echo "  FAIL  zip and tree disagree"; exit 1; }

# Assert on the repacked bytes, not on the working tree: a zip that dropped or
# mangled a QML file passes every check above and still bricks the dispatcher.
echo
echo "--- post-repack assertions on the EXTRACTED tree ---"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
unzip -P "$PW" -qq -o "$NAME" -d "$WORK"
fail=0
python3 "$HERE/check-qml.py" "$WORK/JLY_Dash" || fail=1

echo
echo "--- QML still parses after the round-trip ---"
for f in etc/common/Global.qml etc/common/VehicleModels.qml; do
    if qmllint-qt5 "$WORK/JLY_Dash/$f" >/dev/null 2>&1; then
        echo "  ok    qmllint $f"
    else
        echo "  FAIL  qmllint rejected $f"; fail=1
    fi
done

echo
[ "$fail" = 0 ] || { echo "BUILD REJECTED"; exit 1; }
cat bmw.json
echo
echo "BUILD OK"
