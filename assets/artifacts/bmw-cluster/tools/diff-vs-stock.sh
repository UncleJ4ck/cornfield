#!/usr/bin/env bash
# Prove the built package differs from the firmware now on the cluster in
# exactly the files we meant to touch. A repack that quietly drops or rewrites
# something else passes every integrity check and still bricks the dispatcher.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
D=$(cd "$HERE/.." && pwd)
PW='jly@2025'
STOCK=$D/firmware/archive/JLY_Dash-BMW-T507-NC-20251211.102706-r39901.zip
NEW=$(ls -1t "$D"/firmware/custom/JLY_Dash-BMW-T507-NC-*-r39913.zip 2>/dev/null | head -1)

[ -n "$NEW" ] || { echo "  FAIL  no r39913 package built yet"; exit 1; }

W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
mkdir -p "$W/a" "$W/b"
unzip -P "$PW" -qq -o "$STOCK" -d "$W/a"
unzip -P "$PW" -qq -o "$NEW"   -d "$W/b"

# Expected set, one path per line. The two font files are the whole of the
# readout fix: the families are requested from compiled bytecode, so the only
# reachable lever is what those requests resolve to on disk.
cat > "$W/expected" <<'EOF'
JLY_Dash/etc/common/Global.qml
JLY_Dash/etc/common/VehicleModels.qml
JLY_Dash/etc/qtenv.sh
JLY_Dash/usr/share/fonts/Roboto-Regular.ttf
JLY_Dash/usr/bin/Launcher
EOF

( cd "$W" && diff -rq a b 2>/dev/null \
  | sed -n 's/^Files a\/\(.*\) and b\/.* differ$/\1/p' | sort ) > "$W/changed"
# The F20 render set is the one intentional ADDITION: the firmware shipped no
# 1-Series body at all, so these 49 frames are new files rather than edits.
# Anything else appearing or vanishing is still a hard failure.
( cd "$W" && diff -rq a b 2>/dev/null | grep '^Only in' || true ) \
  | { grep -vx 'Only in b/JLY_Dash/etc/images: vehicles' || true; } > "$W/onlyin"

added=$( cd "$W/b" && find JLY_Dash/etc/images/vehicles/bmw/anim -type f | wc -l )
if [ "$added" -ne 98 ]; then
    echo "  FAIL  expected 98 vehicle frames (49 f20 + 49 the5 overwrites), found $added"
    exit 1
fi
echo "added: 98 vehicle frames (f20 set + the5 replaced with F20 art)"

sort "$W/expected" -o "$W/expected"

echo "changed vs stock r39901:"
sed 's/^/  /' "$W/changed"

if [ -s "$W/onlyin" ]; then
    echo "  FAIL  package adds or removes files:"
    sed 's/^/    /' "$W/onlyin"
    exit 1
fi

if ! diff -q "$W/expected" "$W/changed" >/dev/null; then
    echo "  FAIL  changed set is not the intended set"
    diff "$W/expected" "$W/changed" | sed 's/^/    /'
    exit 1
fi

echo "DIFF AS EXPECTED"
