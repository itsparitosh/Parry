# Parry: Constant-Cost Authorization Checks for Anonymous Broadcast Systems

## 1. Overview

This repository contains the C++20 implementation and benchmarking code for **Parry**,
a two-server anonymous bulletin board that extends Remise with accountability.

A writer first obtains an index i\* and a write proof WP = F_k(i\*) (setup phase).
Each write request is then **audited**: the two servers recompute F_k(i\*) on secret
shares and compare it with WP, without touching the database. An accepted request is
**written** into the XOR-shared board D with a DPF. Parry runs in two modes: in
semi-honest mode the servers follow the protocol; in malicious mode every server
message is also committed, proven and signed, so a server that cheats is blamed from
signed evidence (identifiable abort and public accountability).

One binary, `parry`, runs one server; it is started twice, as `p0` and `p1`.

| Mode | Paper name | Option |
| --- | --- | --- |
| malicious | **Parry** | (default) |
| semi-honest | **Parry-SH** | `--semi-honest`: the same protocol without commitments, proofs, signatures and public log |

---

## 2. What the experiments measure

Every request goes through two phases, each part timed separately:

| Phase | Part | What it is | Paid by |
| --- | --- | --- | --- |
| **preprocessing** | authorization package | Paillier MtA (with its proofs in malicious mode) | every request |
| | DPF (`eval`) | the DPF of the write, made jointly by the two servers | authorized requests |
| **online** | audit | Step 1 and the authorization check (5 rounds) | every request |
| | write | one round (shift and final correction word) and one pass over D | authorized requests |

The DPF does not depend on the request. In our runs it is made after the audit, only
for accepted requests, and counted with the preprocessing.

The scripts report, per request and averaged over all requests:

- **online** = audit + write, the "with preprocessed DPFs" setting of Remise;
- **total** = preprocessing + online;
- **throughput / goodput** = requests / authorized requests per second, over the
  online work only (Remise's "online throughput").

Conventions, as in Remise:

- **Entry size (bytes) = 16 × `leafsize`**, so `leafsize = 2` gives 32-byte entries.
- **`auth_frac`** is the probability that a request is authorized; the others are
  forged and rejected. The paper's "*f*% unauthorized traffic" is
  `auth_frac = 1 − f/100` (e.g. 30% unauthorized → `0.7`). Requests are drawn with
  Remise's generator and seed, so the same arguments give the same requests in both
  systems.

---

## 3. Repository structure

```text
parry/
├── src/
│   ├── parry.cpp        # one server: the experiment and the phase-by-phase commands
│   ├── bench.h          # the experiment: preprocessing, audit, write, timing, summary
│   └── client.cpp       # parry_client: the writers (registration, requests, check)
├── bb/                  # the bulletin board: OT, DPF, packages, requests, setup, write, update of D
├── mpc-prf/             # the MPC-PRF: commitments, sharing, Paillier MtA, proofs, network, signed log
├── remise/              # files taken unchanged from Remise (AES, PRG, types, DPF tree)
├── tests/
│   ├── test_bb.cpp      # unit tests (make test)
│   └── phase_tests.sh   # the real programs, honest and with one cheating server (make phase-test)
├── Script/              # experiment scripts (§9)
└── Makefile
```

---

## 4. Dependencies

Tested on 64-bit Linux (Ubuntu 24.04), x86-64.

- A CPU with **AES-NI**.
- **g++** with C++20, **make**, **python3** (for the scripts).
- **GMP** (`libgmp-dev`), **OpenSSL** (`libssl-dev`), **libsodium** (`libsodium-dev`).
- **iproute2** (`tc`) and root access, only for the network-delay experiments.

Memory: both servers run on one machine and each holds 2^n × 32 bytes of D, so 2^26
needs about 6 GB free, 2^28 about 18 GB and 2^30 about 66 GB. The paper's platform:
two Intel Xeon Gold 6430 CPUs, 251 GiB RAM, 64-bit Linux.

---

## 5. Building

```bash
cd parry
make deps      # only if libsodium is not installed (builds it into mpc-prf/deps/)
make           # builds parry, parry_client and test_bb
```

---

## 6. Quick check (about 10 minutes)

```bash
make test                                       # unit tests: 57 passed, 0 failed
bash Script/run_demo.sh                         # every phase once; last line: CHECK OK
Script/run_sweep.sh 0.5 1 16 20                 # Parry, 2^16 and 2^20, 1 trial
SEMI_HONEST=1 Script/run_sweep.sh 0.5 1 16 20   # the same for Parry-SH
```

The two sweeps write `results/summary_auth_frac_0.5.csv` and
`results/summary_semi_honest_auth_frac_0.5.csv` (columns in §9.1).

---

## 7. Network emulation

```bash
sudo Script/netem.sh 30 1000   # delay every message by 30 ms, cap 1000 Mbit/s
sudo Script/netem.sh 0 1000    # no delay
```

Every message between the servers is delayed once, so a round costs one delay and a
round trip two. `Script/run_latency.sh` sets and resets the delay itself.

---

## 8. Running a single experiment

```
./parry <p0|p1> <log_nitems> <leafsize> <auth_frac> <num_requests> [batch_size] [options]
```

| Argument | Meaning |
| --- | --- |
| `p0` / `p1` | the server: `p0` listens on port 9200, `p1` connects to it |
| `log_nitems` | D has 2^`log_nitems` entries |
| `leafsize` | entry size = 16 × `leafsize` bytes |
| `auth_frac` | probability that a request is authorized, in [0, 1] |
| `num_requests` | number of write requests |
| `batch_size` | requests per epoch; default `64` (as Remise); `1` = one request per epoch |

| Option | Default | Meaning |
| --- | --- | --- |
| `--semi-honest` | off | run Parry-SH |
| `--cores C` | all cores | cores used by this server |
| `--detail` | off | print the cost of every package and step |
| `--writes W`, `--dpfs K`, `--indices A` | as needed | number of authorization, write and setup packages to preprocess |

Example, as in our runs: Parry-SH, 2^20 entries of 32 bytes, half of the requests
authorized, 10 requests, one per epoch, one core per server:

```bash
# terminal 1
./parry p0 20 2 0.5 10 1 --cores 1 --dpf-mode online --semi-honest
# terminal 2
./parry p1 20 2 0.5 10 1 --cores 1 --dpf-mode online --semi-honest
```

`--dpf-mode online` makes the DPF after the audit, as in all our runs. The first run
creates the servers' keys (about a minute) and caches them in `run/bench/`. Each
server prints its preprocessing and online costs, then Remise's "Experiment Summary"
(latencies, bandwidth, throughput, goodput).

---

## 9. Reproducing the results

All experiments use one core per server, 32-byte entries, 10 requests, one request per
epoch and 3 trials, and are run from the `parry` folder. Timings depend on the machine;
byte counts do not. The largest sizes (2^28 and 2^30) take most of the time.

| Script | Purpose |
| --- | --- |
| `Script/run_sweep.sh` | one sweep over database sizes (§9.1) |
| `Script/run_latency.sh` | sweeps at 10, 30 and 60 ms for Parry and Parry-SH (§9.2) |
| `Script/run_all.sh` | sweeps for several `auth_frac` values for Parry and Parry-SH (§9.2) |
| `Script/netem.sh` | sets the delay and bandwidth on the loopback device (§7) |
| `Script/run_demo.sh` | runs every phase of the full system once (§10) |

### 9.1 The sweep script

Every experiment is a sweep over database sizes:

```
Script/run_sweep.sh <auth_frac> [trials] [log_sizes...]
```

| Parameter / variable | Default | Meaning |
| --- | --- | --- |
| `auth_frac` | required | probability that a request is authorized |
| `trials` | `3` | runs per size |
| `log_sizes` | `16 18 20 22 24 26 28 30` | database sizes |
| `SEMI_HONEST` | `0` | `1` runs Parry-SH |
| `CORES` | `1` | cores per server |
| `LEAFSIZE` | `2` | entry size = 16 × `LEAFSIZE` bytes |
| `REQUESTS` | `10` | requests per run |
| `BATCH` | `1` | requests per epoch |

It writes `results/summary_auth_frac_<f>.csv` (`summary_semi_honest_auth_frac_<f>.csv`
for Parry-SH), one row per size, averaged over the trials and the two servers
(`OUTDIR=<folder>` writes elsewhere):

| Column | Meaning (per request) |
| --- | --- |
| `offline_ms`, `offline_kb` | authorization package |
| `eval_ms`, `eval_bw_bytes` | DPFs, averaged over all requests |
| `online_ms`, `online_kb` | audit + write, averaged over all requests |
| `audit_ms`, `write_ms` | one audit; one write of an authorized request |
| `audit_bw_bytes`, `write_bw_bytes` | bytes of all audits / writes in the run, both directions |
| `throughput`, `goodput` | requests / authorized requests per second |
| `*_std` | standard deviation over the trials |

Preprocessing = `offline_ms + eval_ms`; total = `offline_ms + eval_ms + online_ms`.

### 9.2 Commands for each result

```bash
# audit and request processing time, no added delay
Script/run_sweep.sh 0.5 3                    # Parry
SEMI_HONEST=1 Script/run_sweep.sh 0.5 3      # Parry-SH

# the same at 10, 30 and 60 ms (needs sudo); writes results_lat<d>ms/
Script/run_latency.sh 3

# throughput and goodput at 30%, 60% and 90% unauthorized traffic; writes results_dpf_online/
FRACS="0.7 0.4 0.1" Script/run_all.sh 3

# scaling with cores at 2^26 (CORES=c needs 2c hardware threads, see nproc)
for c in 1 2 4 8 16 32; do
    CORES=$c OUTDIR=results_cores$c Script/run_sweep.sh 0.5 3 26
    CORES=$c OUTDIR=results_cores$c SEMI_HONEST=1 Script/run_sweep.sh 0.5 3 26
done
```

`run_latency.sh [trials] [log_sizes...]` takes `DELAYS` (default `"10 30 60"`),
`BANDWIDTH` (`1000`, Mbit/s) and `AUTH_FRAC` (`0.5`). `run_all.sh [trials] [log_sizes...]`
runs Parry and Parry-SH for each value in `FRACS` (default `"0.3 0.6 0.9"`).

| Paper result | Output | Values |
| --- | --- | --- |
| Audit time | `results/`, `results_lat<d>ms/` | `audit_ms` |
| Request processing time | `results_lat<d>ms/` | total and `online_ms`; error = square root of the sum of the squared `_std` values |
| Throughput and goodput | `results_dpf_online/` | `throughput`, `goodput` (± `_std`) |
| Cost breakdown | `results_lat30ms/` | preprocessing; audit = `audit_ms`; write = 0.5 × `write_ms` |
| Scaling with cores | `results_cores<c>/`, row 26 | total and `online_ms` |
| Bandwidth table | any sweep, row 20 | bytes per direction: preprocessing = `offline_kb` × 1000 ÷ 2 per request; audit = `audit_bw_bytes` ÷ (2 × requests); write and DPF = `write_bw_bytes`, `eval_bw_bytes` ÷ (2 × authorized requests) |

RemiseBB and Spectrum (PACL) are not part of this repository: RemiseBB comes from the
Remise artifact, run with the same arguments, and Spectrum (PACL) from the PACL codebase.

---

## 10. Full system and tests

`Script/run_demo.sh` runs every phase once (init, writer registration, preprocessing,
setup, one write epoch with cover, forged and malformed requests) with files in `run/`,
and ends with `CHECK OK`. Variables: `NW` (D has 2^NW entries; default `16`), `NS`
(setup database 2^NS; `10`), `WRITERS` (`8`), `COVER` (`4`), `DIR` (`run`).

```bash
bash Script/run_demo.sh
make test               # unit tests
make phase-test         # the real programs: honest runs and one cheating server per case
make -C mpc-prf test    # the MPC-PRF and its proofs
```

If a server cheats, the other prints `BLAME S<b>: ...` and keeps the signed evidence.
