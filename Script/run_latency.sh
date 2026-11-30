#!/usr/bin/env bash
#
# run_latency.sh: Parry and Parry semi-honest under network delay. For each delay (10, 30
# and 60 ms by default) it sets the network with
#     sudo Script/netem.sh <delay> 1000
# and runs one sweep for Parry and one for Parry semi-honest: auth_frac 0.5, DPFs made
# online (--dpf-mode online: reported as eval), sizes 2^16 ... 2^30, 3 trials. 6 files:
#
#   results_lat10ms/summary_auth_frac_0.5.csv   results_lat10ms/summary_semi_honest_auth_frac_0.5.csv
#   results_lat30ms/summary_auth_frac_0.5.csv   results_lat30ms/summary_semi_honest_auth_frac_0.5.csv
#   results_lat60ms/summary_auth_frac_0.5.csv   results_lat60ms/summary_semi_honest_auth_frac_0.5.csv
#
# At the end, after an error and after Ctrl-C, the network is set back with
#     sudo Script/netem.sh 0 1000
# If setting a delay fails, the script stops (it never measures with the wrong delay).
#
# Usage (from the parry folder, after make):
#   Script/run_latency.sh [trials] [log_sizes...]
#   Script/run_latency.sh                         # 3 trials, sizes 16 18 20 22 24 26 28 30
#   Script/run_latency.sh 3 16 18 20 22 24 26 28  # without 2^30
#
# Each sweep is one run of Script/run_sweep.sh, with the same columns and checks; LEAFSIZE=2, REQUESTS=10, BATCH=1, CORES=1.
# Can be changed: DELAYS="10 30 60", BANDWIDTH=1000, AUTH_FRAC=0.5,
# NETEM=Script/netem.sh. An older result file is kept as .prev.

set -uo pipefail

# Work in the parry folder (the one with the Makefile), so that ./parry and results/ are
# found however this script is started; the script itself is in the Script/ subfolder.
here=$(cd "$(dirname "$0")" && pwd)
if [ -f "$here/../Makefile" ] && [ -d "$here/../bb" ]; then cd "$here/.."
elif [ -f "$here/Makefile" ] && [ -d "$here/bb" ]; then cd "$here"; fi

TRIALS=${1:-3}
if [ "$#" -ge 1 ]; then shift; fi
SIZES=("$@")
DELAYS=${DELAYS:-"10 30 60"}
BANDWIDTH=${BANDWIDTH:-1000}
AUTH_FRAC=${AUTH_FRAC:-0.5}
NETEM=${NETEM:-$here/netem.sh}
SUDO=${SUDO-sudo -n}     # -n: never wait for a password (fail instead)
EXTRA=${EXTRA:-}

case " $EXTRA " in *" --semi-honest "*|*" --dpf-mode "*)
    echo "error: do not put --semi-honest or --dpf-mode in EXTRA; run_latency.sh sets them" >&2; exit 1 ;;
esac
if ! [[ "$TRIALS" =~ ^[0-9]+$ ]] || [ "$TRIALS" -lt 1 ]; then echo "error: trials must be a positive integer" >&2; exit 1; fi
for d in $DELAYS; do
    if ! [[ "$d" =~ ^[0-9]+$ ]]; then echo "error: delays must be whole numbers of ms (got '$d')" >&2; exit 1; fi
done
if [ ! -x "${PARRY_BIN:-./parry}" ]; then echo "error: ${PARRY_BIN:-./parry} not found; run make first (in the parry folder)" >&2; exit 1; fi
if [ ! -e "$NETEM" ]; then echo "error: $NETEM not found" >&2; exit 1; fi
EXTRA="${EXTRA:+$EXTRA }--dpf-mode online"

SWEEP="$here/run_sweep.sh"   # each sweep is one run of run_sweep.sh

set_net() {   # set_net <delay> <bandwidth>
    echo "run_latency.sh: network: $SUDO $NETEM $1 $2"
    $SUDO "$NETEM" "$1" "$2"
}
RESET_DONE=0
reset_net() {
    [ "$RESET_DONE" = 1 ] && return
    RESET_DONE=1
    if set_net 0 "$BANDWIDTH"; then echo "run_latency.sh: network set back (0 ms, $BANDWIDTH)"
    else echo "run_latency.sh: WARNING: could not set the network back; run: sudo $NETEM 0 $BANDWIDTH" >&2; fi
}
stop() { echo; echo "run_latency.sh: stopped" >&2; reset_net; exit 130; }
trap stop INT TERM
trap reset_net EXIT

echo "run_latency.sh: delays {$DELAYS} ms, bandwidth $BANDWIDTH; auth_frac $AUTH_FRAC; DPF online; Parry and Parry semi-honest; $TRIALS trial(s), sizes: ${SIZES[*]:-16 18 20 22 24 26 28 30}"
echo "run_latency.sh: started $(date '+%Y-%m-%d %H:%M:%S')"
declare -a NAMES RCS
for d in $DELAYS; do
    out="results_lat${d}ms"
    echo
    echo "================ delay $d ms ($(date '+%H:%M:%S')) ================"
    if ! set_net "$d" "$BANDWIDTH"; then
        echo "run_latency.sh: setting the delay to $d ms FAILED; stopping (nothing measured with a wrong delay)" >&2
        NAMES+=("delay $d ms: network not set"); RCS+=(98)
        break
    fi
    RESET_DONE=0
    sleep 2
    for mode in 0 1; do
        if [ "$mode" = 1 ]; then name="Parry semi-honest, delay $d ms"; file="$out/summary_semi_honest_auth_frac_${AUTH_FRAC}.csv"
        else name="Parry, delay $d ms"; file="$out/summary_auth_frac_${AUTH_FRAC}.csv"; fi
        echo
        echo "################ $name  ($(date '+%H:%M:%S')) ################"
        SEMI_HONEST=$mode OUTDIR="$out" EXTRA="$EXTRA" bash "$SWEEP" "$AUTH_FRAC" "$TRIALS" ${SIZES[@]+"${SIZES[@]}"}
        rc=$?
        if [ "$rc" -ge 128 ]; then stop; fi
        if [ "$rc" -eq 0 ] && [ ! -s "$file" ]; then rc=99; fi
        NAMES+=("$name -> $file"); RCS+=("$rc")
    done
done
reset_net

echo
echo "================ run_latency.sh: summary ($(date '+%Y-%m-%d %H:%M:%S')) ================"
bad=0
for i in "${!NAMES[@]}"; do
    case "${RCS[$i]}" in
        0)  s="ok" ;;
        1)  s="FINISHED, BUT SOME TRIALS FAILED OR WERE SKIPPED (see its output above)"; bad=1 ;;
        2)  s="CHECK FAILED: do not use (see its output above)"; bad=1 ;;
        98) s="NOT RUN"; bad=1 ;;
        99) s="NO RESULT FILE"; bad=1 ;;
        *)  s="ERROR (exit ${RCS[$i]}; see its output above)"; bad=1 ;;
    esac
    printf '  %-62s %s\n' "${NAMES[$i]}" "$s"
done
exit "$bad"
