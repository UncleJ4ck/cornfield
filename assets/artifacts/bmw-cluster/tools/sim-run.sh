#!/usr/bin/env bash
# Launch the cluster simulator on this desktop.
#
# qmlscene hangs on this machine (both Qt5 and Qt6); `qml` is the runtime that
# works. Qt also swallows every console.log unless told stderr is a console,
# which is why that export is not optional: without it a failing harness looks
# identical to a silent one.
set -eu
D=$(cd "$(dirname "$0")/.." && pwd)
export QT_ASSUME_STDERR_HAS_CONSOLE=1
python3 "$D/tools/build-sim.py" >/dev/null
exec qml -I "$D/sim/stubs" "$D/sim/sim.qml" "$@"
