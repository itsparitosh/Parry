#!/usr/bin/env bash
#
# run_sweep.sh: Parry over several database sizes, several trials each, with the
# offline and online cost per request and Remise's summary numbers, as CSV.
#
# Usage:
#   Script/run_sweep.sh <auth_frac> [trials] [log_sizes...]
#   Script/run_sweep.sh 0.5                     # 3 trials, sizes 16 18 20 22 24 26 28 30
#   Script/run_sweep.sh 0.5 5 20 24 27          # 5 trials, sizes 2^20, 2^24, 2^27
#
# Each run is the same as
#   ./parry p0 <n> <LEAFSIZE> <auth_frac> <REQUESTS> <BATCH> --cores <CORES> --dpf-mode online   (and p1)
# The DPFs are made ONLINE by default (reported as eval); DPF=pre Script/run_sweep.sh 0.5 makes
# them offline. Defaults: LEAFSIZE=2 (32-byte entries), REQUESTS=10, BATCH=1, CORES=1. Change
# them with environment variables, e.g. CORES=4 Script/run_sweep.sh 0.5. EXTRA="..." adds options
# to both servers. PORT (default 9200), PARRY_BIN (default ./parry),
# OUTDIR (default results). FORCE=1 runs a size even if the memory check fails.
# SEMI_HONEST=1 runs Parry's semi-honest mode (--semi-honest: both servers trusted, no
# commitments, proofs, signatures or checks); its results go to a file of their own,
# OUTDIR/summary_semi_honest_auth_frac_<auth_frac>.csv, and every run's output is checked
# for the mode it really ran in.
#
# Packages are made exactly as the run needs: one authorization package per request,
# one write package and one setup package per authorized request (for auth_frac 0.5
# and 10 requests this is the same as --writes 10 --indices 5).
#
# Output: one file, OUTDIR/summary_auth_frac_<auth_frac>.csv, one row per size: the
# mean over the trials that finished, and for offline_ms, online_ms, throughput,
# goodput and eval_ms also the sample standard deviation (column <name>_std). An older file of the same name is kept as .prev. The servers' logs go to a
# temporary folder that is deleted when every run finished and every check passed;
# otherwise the script keeps it and prints where it is.
#
# Every value is the average of the two servers' outputs (S0 and S1); under network
# delay the servers are out of step, which shifts one server's split between audit, eval and
# write; the average is the time of each step.
# Columns, all per request (q requests, a of them allowed writes), WITHOUT the one-time
# setup of a writer (no setup package offline, no setup phase online), as in Remise, whose
# timing has no setup:
#   offline_ms   (q x authorization package + a x write package) / q        (OFFLINE PHASE rows;
#                with --dpf-mode online no write package is made offline: 0)
#   offline_kb   the same, in KB (10^3 bytes)
#   online_ms    (q x audit + a x write) / q, from "Average audit latency" and "Average write
#                latency" (no eval)
#   online_kb    (audit + write bandwidth) / q, in KB, from Remise's summary (no eval)
#   audit_ms, write_ms       "Average audit latency", "Average write latency"
#   audit_bw_bytes, write_bw_bytes   "Audit bandwidth", "Write bandwidth" (whole run)
#   throughput, goodput      "Throughput" (requests/s), "Goodput" (allowed writes/s): requests
#                            (allowed writes) / time of the write epochs; setup is before that
#                            time, so it was never part of these two; eval is taken out of it
#   eval_ms      (a x "Average eval latency") / q: the write packages made online, after the
#                audit (--dpf-mode online: OTs, c, mu and the DPF), per request as Remise's
#                eval; 0 in the default mode (write packages made offline)
#   eval_bw_bytes  "Eval bandwidth" (whole run); 0 in the default mode
#
# For good data: use a quiet machine (nothing else running), the same settings for all
# sizes, and at least 3 trials. Memory: each server holds 2^n * 16 * LEAFSIZE bytes of
# D, and both run here (2^28: 2 x 8 GiB; 2^30: 2 x 32 GiB, with LEAFSIZE 2).

set -euo pipefail

# Work in the parry folder (the one with the Makefile), so that ./parry and results/ are
# found however this script is started; the script itself is in the Script/ subfolder.
here=$(cd "$(dirname "$0")" && pwd)
if [ -f "$here/../Makefile" ] && [ -d "$here/../bb" ]; then cd "$here/.."
elif [ -f "$here/Makefile" ] && [ -d "$here/bb" ]; then cd "$here"; fi

if [ "$#" -lt 1 ]; then
    sed -n '3,12p' "$0" >&2
    exit 1
fi

AUTH_FRAC=$1
TRIALS=${2:-3}
shift $(( $# >= 2 ? 2 : 1 ))
SIZES=("$@")
[ "${#SIZES[@]}" -eq 0 ] && SIZES=(16 18 20 22 24 26 28 30)

LEAFSIZE=${LEAFSIZE:-2}
REQUESTS=${REQUESTS:-10}
BATCH=${BATCH:-1}
CORES=${CORES:-1}
EXTRA=${EXTRA:-}
# The DPFs are made ONLINE by default (--dpf-mode online: write packages made after the audit,
# reported as eval); DPF=pre makes them offline. --dpf-mode given in EXTRA is used as it is.
DPF=${DPF:-online}
case "$DPF" in online|pre) ;; *) echo "error: DPF must be online (default) or pre" >&2; exit 1 ;; esac
case " $EXTRA " in
    *" --dpf-mode online "*) DPF=online ;;
    *" --dpf-mode pre "*)    DPF=pre ;;
    *" --dpf-mode "*)        echo "error: --dpf-mode must be online or pre" >&2; exit 1 ;;
    *)                       EXTRA="${EXTRA:+$EXTRA }--dpf-mode $DPF" ;;
esac
PORT=${PORT:-9200}
BIN=${PARRY_BIN:-./parry}
OUTDIR=${OUTDIR:-results}
FORCE=${FORCE:-0}
SEMI_HONEST=${SEMI_HONEST:-0}
case " $EXTRA " in *" --semi-honest "*) SEMI_HONEST=1 ;; esac
if [ "$SEMI_HONEST" = "1" ]; then
    case " $EXTRA " in *" --semi-honest "*) ;; *) EXTRA="${EXTRA:+$EXTRA }--semi-honest" ;; esac
    MODE_TAG="semi_honest_"; MODE_LINE="mode: SEMI-HONEST"
elif [ "$SEMI_HONEST" = "0" ]; then
    MODE_TAG=""; MODE_LINE="mode: accountable"
else
    echo "error: SEMI_HONEST must be 0 or 1" >&2; exit 1
fi

# ---- checks ----
if [ ! -x "$BIN" ]; then echo "error: $BIN not found; run make first" >&2; exit 1; fi
if ! command -v python3 >/dev/null 2>&1; then echo "error: python3 is needed for the statistics" >&2; exit 1; fi
if ! awk -v x="$AUTH_FRAC" 'BEGIN { exit !(x ~ /^[0-9]*\.?[0-9]+$/ && x >= 0 && x <= 1) }'; then
    echo "error: auth_frac must be a number between 0 and 1" >&2; exit 1
fi
if ! [[ "$TRIALS" =~ ^[0-9]+$ ]] || [ "$TRIALS" -lt 1 ]; then echo "error: trials must be a positive integer" >&2; exit 1; fi
for n in "${SIZES[@]}"; do
    if ! [[ "$n" =~ ^[0-9]+$ ]] || [ "$n" -lt 1 ] || [ "$n" -gt 32 ]; then
        echo "error: log size '$n' must be between 1 and 32" >&2; exit 1
    fi
done

mkdir -p "$OUTDIR"
SUMMARY="$OUTDIR/summary_${MODE_TAG}auth_frac_${AUTH_FRAC}.csv"
DIR=$(mktemp -d "${TMPDIR:-/tmp}/parry_sweep.XXXXXX")
mkdir -p "$DIR/logs"
RUNS="$DIR/runs.csv"
CPU=$(grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2- | sed 's/^ //' || true)
echo "sizes: ${SIZES[*]}; trials: $TRIALS; auth_frac $AUTH_FRAC, requests $REQUESTS, entries of $((16 * LEAFSIZE)) bytes, batch $BATCH, cores $CORES${EXTRA:+, $EXTRA}"
echo "cpu: ${CPU:-unknown}"

COLS="log_size,trial,status,auth_frac,requests,authorized_requests,\
offline_per_request_ms,offline_per_request_kb,online_per_request_ms,online_per_request_kb,\
write_pkg_ms,write_pkg_kb,setup_pkg_ms,setup_pkg_kb,auth_pkg_ms,auth_pkg_kb,\
setup_ms,setup_kb,check_ms,check_kb,build_dpf_ms,build_dpf_kb,write_ms,write_kb,\
avg_audit_ms,avg_eval_ms,avg_write_ms,avg_update_ms,avg_write_round_ms,\
audit_bw_bytes,eval_bw_bytes,write_bw_bytes,total_bw_bytes,\
throughput,goodput,online_throughput,online_goodput"
echo "$COLS" > "$RUNS"

P0_PID=""
cleanup() { if [ -n "$P0_PID" ] && kill -0 "$P0_PID" 2>/dev/null; then kill "$P0_PID" 2>/dev/null || true; wait "$P0_PID" 2>/dev/null || true; fi; }
trap cleanup EXIT
trap 'cleanup; echo "stopped" >&2; exit 130' INT TERM   # Ctrl-C stops the whole sweep

wait_for_listen() {
    for ((i = 0; i < 300; i++)); do
        if command -v ss >/dev/null 2>&1; then
            ss -ltn 2>/dev/null | grep -q ":$PORT[[:space:]]" && return 0
        else
            sleep 1; return 0
        fi
        kill -0 "$P0_PID" 2>/dev/null || return 1
        sleep 0.1
    done
    return 1
}

# Value after "label :" in Remise's summary (exact label).
summary_value() {
    awk -F':' -v lbl="$1" '{ k = $1; sub(/^[ \t]+/, "", k); sub(/[ \t]+$/, "", k);
        if (k == lbl && NF >= 2 && match($2, /-?[0-9]+(\.[0-9]+)?([eE][+-]?[0-9]+)?/)) v = substr($2, RSTART, RLENGTH) }
        END { print v }' "$2"
}
# "time data" of a row of the short report, in the given section (OFFLINE / ONLINE).
report_row() {
    awk -v sec="$1" -v lbl="$2" '
        /^OFFLINE PHASE/ { s = "OFFLINE"; next }
        /^EVAL PHASE/    { s = "EVAL"; next }
        /^ONLINE PHASE/  { s = "ONLINE"; next }
        /^RESULT/        { s = "" }
        s == sec { line = $0; sub(/^[ \t]+/, "", line);
                   if (index(line, lbl) == 1 && !found) { print $(NF-1), $NF; found = 1 } }' "$3"
}

mem_ok() {   # enough free memory for both servers' shares of D (plus about 2 GB)
    local n=$1
    local avail_kb
    avail_kb=$(awk '/^MemAvailable:/ { print $2 }' /proc/meminfo 2>/dev/null || true)
    [ -z "$avail_kb" ] && return 0
    local need_kb=$(( (2 * (1 << n) * 16 * LEAFSIZE) / 1024 + 2 * 1024 * 1024 ))
    if [ "$avail_kb" -lt "$need_kb" ]; then
        echo "warning: 2^$n needs about $(( need_kb / 1024 / 1024 )) GB, only $(( avail_kb / 1024 / 1024 )) GB free" >&2
        return 1
    fi
    return 0
}

ARGS_COMMON() { echo "$1 $LEAFSIZE $AUTH_FRAC $REQUESTS $BATCH --cores $CORES --port $PORT $EXTRA"; }

# The values of one server's output, as "ok|authorized,<9 report rows: time,data>,<13 summary
# values>" ("missing|..." if a value is not there).
extract_values() {
    local L=$1 st=ok vals="" v sec lbl
    for spec in "OFFLINE|Total per request" "ONLINE|Total per request" \
                "OFFLINE|Write package" "OFFLINE|Setup package" "OFFLINE|Authorization package" \
                "ONLINE|Setup " "ONLINE|Authorization check" "EVAL|Build the DPF" "ONLINE|Write "; do
        sec=${spec%%|*}; lbl=${spec#*|}
        v=$(report_row "$sec" "$lbl" "$L" 2>/dev/null || true)
        if [ -z "$v" ]; then
            # "Build the DPF" (EVAL PHASE) is printed only with --dpf-mode online: 0 otherwise
            if [ "$lbl" = "Build the DPF" ]; then v="0 0"; else v=" "; st=missing; fi
        fi
        vals="$vals,$(echo "$v" | awk '{ print $1 "," $2 }')"
    done
    local sumv=""
    for lbl in "Authorized requests" "Average audit latency" "Average eval latency" "Average write latency" \
               "Average update latency (local)" "Average write-round latency" "Audit bandwidth" "Eval bandwidth" \
               "Write bandwidth" "Total bandwidth" "Throughput" "Goodput" "Online throughput" "Online goodput"; do
        v=$(summary_value "$lbl" "$L" 2>/dev/null || true)
        [ -z "$v" ] && st=missing
        sumv="$sumv,$v"
    done
    echo "$st|$(echo "$sumv" | cut -d, -f2)$vals,$(echo "$sumv" | cut -d, -f3-)"
}

for n in "${SIZES[@]}"; do
    if ! mem_ok "$n" && [ "$FORCE" != "1" ]; then
        echo "skipping 2^$n (not enough memory; FORCE=1 to run anyway)" >&2
        for ((t = 1; t <= TRIALS; t++)); do echo "$n,$t,skipped_memory,$AUTH_FRAC,$REQUESTS$(printf ',%.0s' $(seq 1 32))" >> "$RUNS"; done
        continue
    fi
    for ((t = 1; t <= TRIALS; t++)); do
        echo "=== 2^$n, trial $t / $TRIALS ==="
        L0="$DIR/logs/n${n}_t${t}_p0.log"; L1="$DIR/logs/n${n}_t${t}_p1.log"
        # shellcheck disable=SC2046
        "$BIN" p0 $(ARGS_COMMON "$n") > "$L0" 2>&1 &
        P0_PID=$!
        status=ok
        if ! wait_for_listen; then status=failed_start; fi
        if [ "$status" = ok ]; then
            set +e
            # shellcheck disable=SC2046
            "$BIN" p1 $(ARGS_COMMON "$n") > "$L1" 2>&1
            rc1=$?
            wait "$P0_PID"; rc0=$?
            set -e
            if [ "$rc0" -ne 0 ] || [ "$rc1" -ne 0 ]; then status="failed_rc_${rc0}_${rc1}"; fi
            # the run must have used the mode this sweep is for (both servers)
            if [ "$status" = ok ] && { ! grep -q "$MODE_LINE" "$L0" || ! grep -q "$MODE_LINE" "$L1"; }; then status=wrong_mode; fi
            # and the DPF mode (the EVAL PHASE section is printed only when the DPFs are made online)
            if [ "$status" = ok ]; then
                for L in "$L0" "$L1"; do
                    if [ "$DPF" = online ] && ! grep -q "^EVAL PHASE" "$L"; then status=wrong_dpf_mode; fi
                    if [ "$DPF" = pre ] && grep -q "^EVAL PHASE" "$L"; then status=wrong_dpf_mode; fi
                done
            fi
        else
            cleanup
        fi
        P0_PID=""

        # Every value is the AVERAGE OF THE TWO SERVERS' OUTPUTS. Each server times its own
        # steps; under network delay the servers are out of step by up to a delay, so one
        # server's split between audit, eval and write is shifted (the other's the other
        # way); their average is the time of the step. (Byte counts are the same on both.)
        row="$n,$t"
        fr0=$(extract_values "$L0"); fr1=$(extract_values "$L1")
        if [ "${fr0%%|*}" != ok ] || [ "${fr1%%|*}" != ok ]; then status=${status/ok/missing_values}; fi
        fr0=${fr0#*|}; fr1=${fr1#*|}
        if [ "$status" = ok ] && [ "$(echo "$fr0" | cut -d, -f1)" != "$(echo "$fr1" | cut -d, -f1)" ]; then status=servers_disagree; fi
        avg=$(awk -F, -v a="$fr0" -v b="$fr1" 'BEGIN {
                  n = split(a, x, ","); m = split(b, y, ",");
                  if (n != m) { print "MISMATCH"; exit }
                  out = "";
                  for (i = 1; i <= n; i++) {
                      v = (x[i] == "" || y[i] == "" || x[i] == " " || y[i] == " ") ? "" : sprintf("%.10g", (x[i] + y[i]) / 2);
                      out = out (i > 1 ? "," : "") v }
                  print out }')
        if [ "$avg" = MISMATCH ]; then status=${status/ok/missing_values}; avg=$fr0; fi
        echo "$row,$status,$AUTH_FRAC,$REQUESTS,$avg" >> "$RUNS"
        echo "    $status: $(echo "$avg" | awk -F, -v q="$REQUESTS" '{
                  a = $1;   # authorized; then 9 report rows (time, data); then Remise summary values
                  if (q > 0 && $1 != "" && $10 != "" && $6 != "" && $20 != "" && $22 != "")
                      printf "offline %.1f ms, online %.2f ms per request (without setup; average of S0 and S1)", (q * $10 + a * $6) / q, (q * $20 + a * $22) / q;
                  if ($16 > 0 && q > 0) printf ", eval %.2f ms per request", a * $21 / q }')"
    done
done

# ---- statistics ----
set +e
python3 - "$RUNS" "$SUMMARY" "$LEAFSIZE" "$BATCH" "$CORES" "$EXTRA" "$CPU" <<'PY'
import csv, math, os, sys
runs, out, leaf, batch, cores, extra, cpu = sys.argv[1:8]
rows = list(csv.DictReader(open(runs)))
# columns: (name in the file, value from the runs, with a std column?)
# Per request, without the one-time setup of a writer (q requests, a allowed writes):
def offline_ms(r): return (q_(r) * float(r["auth_pkg_ms"]) + a_(r) * float(r["write_pkg_ms"])) / q_(r)
def offline_kb(r): return (q_(r) * float(r["auth_pkg_kb"]) + a_(r) * float(r["write_pkg_kb"])) / q_(r)
def online_ms(r):  return (q_(r) * float(r["avg_audit_ms"]) + a_(r) * float(r["avg_write_ms"])) / q_(r)
def online_kb(r):  return (float(r["audit_bw_bytes"]) + float(r["write_bw_bytes"])) / q_(r) / 1000
# eval: the write packages made online (--dpf-mode online), per request; 0 when none were
# (default mode: the EVAL PHASE section is not printed, build_dpf_ms is 0)
def eval_ms(r):    return a_(r) * float(r["avg_eval_ms"]) / q_(r) if float(r["build_dpf_ms"]) > 0 else 0.0
def eval_bw(r):    return float(r["eval_bw_bytes"]) if float(r["build_dpf_ms"]) > 0 else 0.0
def q_(r): return float(r["requests"])
def a_(r): return float(r["authorized_requests"])
# columns: (name in the file, value from a run, with a std column?)
cols = [("offline_ms", offline_ms, True), ("offline_kb", offline_kb, False),
        ("online_ms", online_ms, True), ("online_kb", online_kb, False),
        ("audit_ms", "avg_audit_ms", False), ("write_ms", "avg_write_ms", False),
        ("audit_bw_bytes", "audit_bw_bytes", False), ("write_bw_bytes", "write_bw_bytes", False),
        ("throughput", "throughput", True), ("goodput", "goodput", True),
        ("eval_ms", eval_ms, True), ("eval_bw_bytes", eval_bw, False)]
sizes = sorted({int(r["log_size"]) for r in rows})
problems = []
if os.path.exists(out):
    os.replace(out, out + ".prev")
with open(out, "w", newline="") as f:
    w = csv.writer(f)
    head = ["log_size"]
    for name, _, sd in cols: head += [name] + ([name + "_std"] if sd else [])
    w.writerow(head)
    for n in sizes:
        rs = [r for r in rows if int(r["log_size"]) == n]
        ok = [r for r in rs if r["status"] == "ok"]
        if not ok: continue
        line = [n]
        # check the totals against their parts (catches a parsing mistake)
        for r in ok:
            try:
                q = float(r["requests"]); a = float(r["authorized_requests"])
                off = (q * float(r["auth_pkg_ms"]) + a * (float(r["write_pkg_ms"]) + float(r["setup_pkg_ms"]))) / q
                on = (q * float(r["check_ms"]) + a * (float(r["setup_ms"]) + float(r["write_ms"]))) / q   # no eval
                for name, mine, printed in (("offline", off, float(r["offline_per_request_ms"])),
                                            ("online", on, float(r["online_per_request_ms"]))):
                    if abs(mine - printed) > max(0.2, 0.005 * printed):
                        problems.append(f"2^{n} trial {r['trial']}: {name} total {printed} but its parts give {mine:.1f}")
                if abs(float(r["check_ms"]) - float(r["avg_audit_ms"])) > 0.06 or abs(float(r["write_ms"]) - float(r["avg_write_ms"])) > 0.06 \
                   or (float(r["build_dpf_ms"]) > 0 and abs(float(r["build_dpf_ms"]) - float(r["avg_eval_ms"])) > 0.06):
                    problems.append(f"2^{n} trial {r['trial']}: the short report and the summary disagree")
            except ValueError:
                problems.append(f"2^{n} trial {r['trial']}: a value is not a number")
        for name, key, want_sd in cols:
            xs = []
            for r in ok:
                try: xs.append(key(r) if callable(key) else float(r[key]))
                except (ValueError, ZeroDivisionError): pass
            mean = sum(xs) / len(xs) if xs else float("nan")
            sd = math.sqrt(sum((x - mean) ** 2 for x in xs) / (len(xs) - 1)) if len(xs) > 1 else 0.0
            line.append(f"{mean:.6g}")
            if want_sd: line.append(f"{sd:.3g}")
        w.writerow(line)
print(f"results: {out}")
bad = 0
for n in sizes:
    rs = [r for r in rows if int(r["log_size"]) == n]
    nb = [r["status"] for r in rs if r["status"] != "ok"]
    if nb:
        bad += len(nb)
        print(f"  2^{n}: {len(nb)} of {len(rs)} trials not used ({', '.join(sorted(set(nb)))})")
if problems:
    print("CHECK FAILED, do not use these rows before looking at the logs:")
    for p in problems: print("  " + p)
    sys.exit(2)
nok = sum(1 for r in rows if r["status"] == "ok")
print(f"check: every total matches its parts ({nok} finished trials)" if nok else "no trial finished")
sys.exit(1 if bad else 0)
PY
rc=$?
set -e
if [ "$rc" -eq 0 ]; then
    rm -rf "$DIR"
else
    echo "the servers' logs are kept in $DIR" >&2
    exit "$rc"
fi
