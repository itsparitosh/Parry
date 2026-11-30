#!/usr/bin/env bash
#
# run_all.sh: the full set of sweeps in one go: auth_frac 0.3, 0.6 and 0.9, each for
# Parry (accountable) and Parry semi-honest (--semi-honest), so 6 sweeps and 6 files:
#
#   results/summary_auth_frac_0.3.csv     results/summary_semi_honest_auth_frac_0.3.csv
#   results/summary_auth_frac_0.6.csv     results/summary_semi_honest_auth_frac_0.6.csv
#   results/summary_auth_frac_0.9.csv     results/summary_semi_honest_auth_frac_0.9.csv
#
# The DPFs are made ONLINE by default (--dpf-mode online: the write packages are made after
# the audit and reported as eval); DPF=pre makes them offline (preprocessed write packages).
# Each mode has its own default folder: results_dpf_online/ (online), results/ (pre).
#
# Usage (from the parry folder, after make):
#   Script/run_all.sh [trials] [log_sizes...]
#   Script/run_all.sh 3 16 18 20 22 24 26 28          # DPF online  -> results_dpf_online/
#   DPF=pre Script/run_all.sh 3 16 18 20 22 24 26 28  # DPF offline -> results/
#   Script/run_all.sh                                 # 3 trials, sizes 16 18 20 22 24 26 28 30
#
# Each sweep is one run of Script/run_sweep.sh, with the same columns (offline and online per request without
# the one-time setup of a writer), checks and settings: LEAFSIZE=2,
# REQUESTS=10, BATCH=1, CORES=1 (change with environment variables as for run_sweep.sh,
# e.g. CORES=4 Script/run_all.sh). FRACS="0.3 0.6 0.9" can be changed the same way.
# A sweep that fails does not stop the others; at the end a table shows each sweep's
# result, and the script exits with an error if any sweep did not finish cleanly.
# An older result file of the same name is kept as .prev (as in run_sweep.sh).
# A long run: start it with  nohup Script/run_all.sh > run_all.log 2>&1 &  (or in tmux/screen).

set -uo pipefail

# Work in the parry folder (the one with the Makefile), so that ./parry and results/ are
# found however this script is started; the script itself is in the Script/ subfolder.
here=$(cd "$(dirname "$0")" && pwd)
if [ -f "$here/../Makefile" ] && [ -d "$here/../bb" ]; then cd "$here/.."
elif [ -f "$here/Makefile" ] && [ -d "$here/bb" ]; then cd "$here"; fi

TRIALS=${1:-3}
if [ "$#" -ge 1 ]; then shift; fi
SIZES=("$@")
FRACS=${FRACS:-"0.3 0.6 0.9"}
DPF=${DPF:-online}
case "$DPF" in
    online) OUTDIR=${OUTDIR:-results_dpf_online} ;;
    pre)    OUTDIR=${OUTDIR:-results} ;;
    *)      echo "error: DPF must be online (default) or pre" >&2; exit 1 ;;
esac
EXTRA=${EXTRA:-}

case " $EXTRA " in *" --semi-honest "*)
    echo "error: do not put --semi-honest in EXTRA; run_all.sh runs both modes itself" >&2; exit 1 ;;
esac
case " $EXTRA " in *" --dpf-mode "*)
    echo "error: do not put --dpf-mode in EXTRA; use DPF=online (default) or DPF=pre" >&2; exit 1 ;;
esac
EXTRA="${EXTRA:+$EXTRA }--dpf-mode $DPF"
if ! [[ "$TRIALS" =~ ^[0-9]+$ ]] || [ "$TRIALS" -lt 1 ]; then echo "error: trials must be a positive integer" >&2; exit 1; fi
if [ ! -x "${PARRY_BIN:-./parry}" ]; then echo "error: ${PARRY_BIN:-./parry} not found; run make first (in the parry folder)" >&2; exit 1; fi

SWEEP="$here/run_sweep.sh"   # each sweep is one run of run_sweep.sh

stop() { echo; echo "run_all.sh: stopped" >&2; exit 130; }
trap stop INT TERM

echo "run_all.sh: DPF $DPF ($( [ "$DPF" = online ] && echo "made after the audit, reported as eval" || echo "made offline, preprocessed")); auth_frac {$FRACS} x {Parry, Parry semi-honest}, $TRIALS trial(s), sizes: ${SIZES[*]:-16 18 20 22 24 26 28 30}"
echo "run_all.sh: results in $OUTDIR/; started $(date '+%Y-%m-%d %H:%M:%S')"
declare -a NAMES RCS
for f in $FRACS; do
    for mode in 0 1; do
        if [ "$mode" = 1 ]; then name="Parry semi-honest, auth_frac $f"; file="$OUTDIR/summary_semi_honest_auth_frac_${f}.csv"
        else name="Parry, auth_frac $f"; file="$OUTDIR/summary_auth_frac_${f}.csv"; fi
        echo
        echo "################ $name  ($(date '+%H:%M:%S')) ################"
        SEMI_HONEST=$mode OUTDIR="$OUTDIR" EXTRA="$EXTRA" bash "$SWEEP" "$f" "$TRIALS" ${SIZES[@]+"${SIZES[@]}"}
        rc=$?
        if [ "$rc" -ge 128 ]; then stop; fi
        if [ "$rc" -eq 0 ] && [ ! -s "$file" ]; then rc=99; fi   # finished but no file: should not happen
        NAMES+=("$name -> $file"); RCS+=("$rc")
    done
done

echo
echo "================ run_all.sh: summary ($(date '+%Y-%m-%d %H:%M:%S')) ================"
bad=0
for i in "${!NAMES[@]}"; do
    case "${RCS[$i]}" in
        0)  s="ok" ;;
        1)  s="FINISHED, BUT SOME TRIALS FAILED OR WERE SKIPPED (see its output above)"; bad=1 ;;
        2)  s="CHECK FAILED: do not use (see its output above)"; bad=1 ;;
        99) s="NO RESULT FILE"; bad=1 ;;
        *)  s="ERROR (exit ${RCS[$i]}; see its output above)"; bad=1 ;;
    esac
    printf '  %-70s %s\n' "${NAMES[$i]}" "$s"
done
exit "$bad"
