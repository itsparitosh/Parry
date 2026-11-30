#!/bin/bash
# run_demo.sh -- the whole bulletin board once, on one machine.
# Both servers run in the background here; to see them in two terminals,
# run the same commands by hand (README.md, "Phase by phase").
#
#   bash Script/run_demo.sh            D has 2^16 entries, SETUPDB 2^10 locations
#   NW=20 NS=12 bash Script/run_demo.sh
set -e
# Work in the parry folder (the one with the Makefile), so that ./parry and results/ are
# found however this script is started; the script itself is in the Script/ subfolder.
here=$(cd "$(dirname "$0")" && pwd)
if [ -f "$here/../Makefile" ] && [ -d "$here/../bb" ]; then cd "$here/.."
elif [ -f "$here/Makefile" ] && [ -d "$here/bb" ]; then cd "$here"; fi
NW=${NW:-16}          # D has 2^NW entries
NS=${NS:-10}          # SETUPDB has 2^NS locations
WRITERS=${WRITERS:-8}
COVER=${COVER:-4}
DIR=${DIR:-run}
make -s parry parry_client

both() {   # runs one phase on both servers and prints S0's report
    ./parry p0 "$@" --dir "$DIR" > "$DIR/last_s0.txt" 2>&1 &
    local pid=$!
    ./parry p1 "$@" --dir "$DIR" > "$DIR/last_s1.txt" 2>&1 || { cat "$DIR/last_s1.txt"; exit 1; }
    wait $pid || { cat "$DIR/last_s0.txt"; exit 1; }
    grep -v "listening\|connecting" "$DIR/last_s0.txt"
}

rm -rf "$DIR"
mkdir -p "$DIR"
cp mpc-prf/params.txt "$DIR/"
echo "### init (keys, PRF key, keys in E)"
both init --nw "$NW" --ns "$NS"
echo; echo "### writers register (Riposte-style DPF keys)"
./parry_client setup-requests --dir "$DIR" --writers "$WRITERS" --cover "$COVER"
echo; echo "### preprocessing (offline)"
both prep --indices "$WRITERS" --writes $((WRITERS + 7)) --dpfs $((WRITERS + 7))
echo; echo "### setup phase"
both setup
./parry_client setup-finish --dir "$DIR"
echo; echo "### write epoch 0: all writers, 3 cover, 2 forged and 1 malformed request"
./parry_client write-requests --dir "$DIR" --cover 3 --bad 2 --malformed 1 --text "hello"
both write
./parry_client check --dir "$DIR"
