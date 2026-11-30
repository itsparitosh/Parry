#!/bin/bash
# phase_tests.sh -- tests with the real server binaries
#
# For every case, one server is started with --cheat <point> and we check
# that the OTHER (honest) server blames it, with the right server number.
# The last cases show what is NOT caught: the DPF generation and the write's
# correction word are only semi-honest (as in Remise), so a server that corrupts
# them breaks the board without being blamed. See README.md.
set -u
cd "$(dirname "$0")/.."
B=./parry
C=./parry_client
T=test_run
rm -rf $T
mkdir -p $T
PORT=9400
pass=0
fail=0

# run2 <dir> <cmd> <cheating server: 0|1|-> <point> [extra args...]
run2() {
    local dir=$1 cmd=$2 cs=$3 pt=$4
    shift 4
    local a0=() a1=()
    [ "$cs" = 0 ] && a0=(--cheat "$pt")
    [ "$cs" = 1 ] && a1=(--cheat "$pt")
    PORT=$((PORT + 1))
    $B p0 "$cmd" --dir "$dir" --port $PORT "${a0[@]}" "$@" > "$dir/out0.txt" 2>&1 &
    local pid=$!
    $B p1 "$cmd" --dir "$dir" --port $PORT "${a1[@]}" "$@" > "$dir/out1.txt" 2>&1
    wait $pid
}

ok()  { echo "  PASS  $1"; pass=$((pass + 1)); }
bad() { echo "  FAIL  $1"; fail=$((fail + 1)); sed 's/^/        /' "$2/out0.txt" "$2/out1.txt" | tail -8; }

# expect_blame <name> <dir> <cheater>: the honest server's output names the cheater
expect_blame() {
    local name=$1 dir=$2 cs=$3 honest=$((1 - $3))
    if grep -q "BLAME S$cs" "$dir/out$honest.txt"; then ok "$name -> honest S$honest blames S$cs"; else bad "$name" "$dir"; fi
}

copy() { rm -rf "$2"; cp -r "$1" "$2"; }

echo "== baseline (small sizes: D 2^8 entries, SETUPDB 2^5 locations) =="
mkdir -p $T/base
cp mpc-prf/params.txt $T/base/
run2 $T/base init - - --nw 8 --ns 5 || { echo "init failed"; cat $T/base/out0.txt; exit 1; }
$C setup-requests --dir $T/base --writers 4 --cover 2 > /dev/null
copy $T/base $T/base_init

echo "== init: a bad proof is blamed =="
for case in "1 init.fac" "0 board.ek"; do
    set -- $case
    d=$T/init_$2
    mkdir -p $d && cp mpc-prf/params.txt $d/
    run2 $d init "$1" "$2" --nw 8 --ns 5
    expect_blame "init, $2 by S$1" $d $1
done

run2 $T/base prep - - --indices 6 --writes 16 --dpfs 16 || { echo "prep failed"; cat $T/base/out0.txt; exit 1; }
copy $T/base $T/base_prep
run2 $T/base setup - - || { echo "setup failed"; cat $T/base/out0.txt; exit 1; }
$C setup-finish --dir $T/base > /dev/null
$C write-requests --dir $T/base --cover 2 --bad 1 --malformed 1 > /dev/null
copy $T/base $T/base_setup
run2 $T/base write - -
if $C check --dir $T/base | grep -q "CHECK OK"; then ok "honest run: setup + write (incl. forged and malformed requests) + check"; else bad "honest run" $T/base; fi
# a second epoch on the same board
$C write-requests --dir $T/base --cover 1 --bad 1 --text "second" > /dev/null
run2 $T/base write - -
if $C check --dir $T/base | grep -q "CHECK OK"; then ok "honest run: a second write epoch"; else bad "second epoch" $T/base; fi

echo "== preprocessing: cheating is caught and blamed =="
i=0
for case in "0 triple.psi" "1 mta.E" "0 mta.big" "0 mta.nu" "1 mta.Ep" "0 mta.dec" "1 mask.pow" "0 zeta.pok"; do
    set -- $case
    i=$((i + 1))
    d=$T/prep$i
    copy $T/base_init $d
    run2 $d prep "$1" "$2" --indices 1 --writes 1
    expect_blame "prep, $2 by S$1" $d $1
done

echo "== setup: cheating is caught and blamed =="
for case in "0 setup.prf.mul" "1 setup.db.swap" "0 setup.assign"; do
    set -- $case
    d=$T/setup_$2
    copy $T/base_prep $d
    run2 $d setup "$1" "$2"
    expect_blame "setup, $2 by S$1" $d $1
done
# a wrong share sent to a writer: the servers cannot see it, the writer's complaint blames the server
d=$T/setup_deliver
copy $T/base_prep $d
run2 $d setup 1 setup.deliver
if $C setup-finish --dir $d | grep -q "complaint upheld: BLAME S1"; then ok "setup, wrong share by S1 -> the writer's complaint blames S1"; else bad "setup.deliver" $d; fi

echo "== write: cheating is caught and blamed =="
for case in "1 write.complain" "0 .r1" "1 .r2" "0 .r3" "1 .r4" "0 .w0" "1 .w0" "0 bb.publish.swap"; do
    set -- $case
    d=$T/write_$2_$1
    copy $T/base_setup $d
    run2 $d write "$1" "$2"
    expect_blame "write, $2 by S$1" $d $1
done
# a cancelled epoch is used up: its requests, sent again, are all dropped; new requests work
d=$T/write_.w0_0
run2 $d write - -
if grep -q " 0 accepted, 0 rejected, [0-9]* dropped" $d/out0.txt; then ok "write: the requests of a cancelled epoch, replayed, are all dropped"; else bad "replay after cancel" $d; fi
$C write-requests --dir $d --cover 1 > /dev/null
run2 $d write - -
if $C check --dir $d | grep -q "CHECK OK"; then ok "write: after a cancelled epoch the writers move on to the next one"; else bad "epoch after cancel" $d; fi
d=$T/write_silent
copy $T/base_setup $d
run2 $d write 1 silent --deadline 3
expect_blame "write, S1 sends nothing (deadline 3 s)" $d 1

echo "== the experiment, run like Remise: ./parry p0 <log_nitems> <leafsize> <auth_frac> <num_requests> =="
d=$T/bench
mkdir -p $d && cp mpc-prf/params.txt $d/
for args in "8 2 0.7 4 --check" "8 8 1.0 3 --check --batch"; do
    PORT=$((PORT + 1))
    $B p0 $args --dir $d --port $PORT > $d/out0.txt 2>&1 &
    pid=$!
    $B p1 $args --dir $d --port $PORT > $d/out1.txt 2>&1
    wait $pid
    if grep -q "CHECK OK" $d/out0.txt && grep -q "Average audit latency" $d/out0.txt && grep -q "^Goodput" $d/out1.txt; then
        ok "experiment $args: Remise's summary printed, D is right"
    else
        bad "experiment $args" $d
    fi
done

echo "== DPFs made online (--dpf-mode online, as Remise's on-the-fly DPFs) =="
d=$T/online
copy $T/base_init $d
run2 $d prep - - --indices 6 --writes 10 --dpfs 10 --dpf-mode online
run2 $d setup - -
$C setup-finish --dir $d > /dev/null
$C write-requests --dir $d --cover 2 --bad 1 --malformed 1 > /dev/null
run2 $d write - -
if $C check --dir $d | grep -q "CHECK OK" && grep -q "eval: make the DPFs" $d/out0.txt; then ok "online DPFs: setup + write + check"; else bad "online DPFs" $d; fi
d=$T/mode_mismatch
copy $T/base_init $d
PORT=$((PORT + 1))
$B p0 prep --dir $d --port $PORT --indices 1 --writes 1 --dpfs 1 --dpf-mode pre > $d/out0.txt 2>&1 &
pid=$!
$B p1 prep --dir $d --port $PORT --indices 1 --writes 1 --dpfs 1 --dpf-mode online > $d/out1.txt 2>&1
wait $pid
if grep -q "different options" $d/out0.txt && grep -q "different options" $d/out1.txt; then ok "prep: different --dpf-mode on the two servers is refused"; else bad "dpf-mode mismatch" $d; fi

echo "== known limitations: the DPF and the correction word are semi-honest (as in Remise) =="
# a corrupted DPF, made in preprocessing (the default) and online
d=$T/dpf_cheat_pre
copy $T/base_init $d
run2 $d prep 1 dpf.cw --indices 6 --writes 10 --dpfs 10
run2 $d setup - -
$C setup-finish --dir $d > /dev/null
$C write-requests --dir $d --cover 2 --bad 1 > /dev/null
run2 $d write - -
if $C check --dir $d | grep -q "CHECK FAILED"; then
    echo "  NOTE  a server that corrupts the DPF generation (preprocessing) is NOT blamed; the board is wrong (expected)"
else
    echo "  NOTE  the corrupted DPF went unnoticed by the check as well (unexpected)"; fail=$((fail + 1))
fi
d=$T/dpf_cheat_online
copy $T/base_init $d
run2 $d prep - - --indices 6 --writes 10 --dpfs 10 --dpf-mode online
run2 $d setup - -
$C setup-finish --dir $d > /dev/null
$C write-requests --dir $d --cover 2 --bad 1 > /dev/null
run2 $d write 1 dpf.cw
if $C check --dir $d | grep -q "CHECK FAILED"; then
    echo "  NOTE  a server that corrupts the DPF generation (online) is NOT blamed; the board is wrong (expected)"
else
    echo "  NOTE  the corrupted DPF went unnoticed by the check as well (unexpected)"; fail=$((fail + 1))
fi
d=$T/cw_cheat
copy $T/base_setup $d
run2 $d write 0 write.cw
if $C check --dir $d | grep -q "CHECK FAILED"; then
    echo "  NOTE  a server that sends a wrong fcw (w1) is NOT blamed; one written entry is wrong (expected)"
else
    echo "  NOTE  the wrong fcw went unnoticed by the check as well (unexpected)"; fail=$((fail + 1))
fi

echo
echo "phase tests: $pass passed, $fail failed"
[ $fail = 0 ]
