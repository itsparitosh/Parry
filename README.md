# Parry: Accountable Authorized Anonymous Communication

## 1. Overview

This artifact contains the implementation and evaluation scripts of **Parry**, a
two-server anonymous bulletin board that extends Remise with accountability.

A writer first obtains an index i\* and a write proof WP = F_k(i\*) (setup phase).
Each write request is then **audited**: the two servers recompute F_k(i\*) on secret
shares and compare it with WP, without touching the database. An accepted request is
**written** into the XOR-shared board D with a DPF. In the accountable mode every
message is committed, proven and signed, so a server that cheats is blamed from
signed evidence.

One binary, `parry`, runs one server; it is started twice, as `p0` and `p1`.

| Mode | Paper name | Option |
| --- | --- | --- |
| accountable | **Parry** | (default) |
| semi-honest | **Parry-SH** | `--semi-honest`: the same protocol without commitments, proofs, signatures and public log |

`docs/IMPLEMENTATION.md` maps each step of the protocol to the code.

---

## 2. What the experiments measure

Every request goes through these phases, each timed separately:

| Phase | What it is | Paid by |
| --- | --- | --- |
| **offline** | the authorization package (Paillier MtA; with its proofs in Parry) | every request |
| **eval** | the DPF of the write, made jointly by the two servers | authorized requests |
| **audit** | Step 1 and the authorization check (5 rounds) | every request |
| **write** | one round (shift and final correction word) and one pass over D | authorized requests |

The scripts report, per request (averaged over all requests):

- **online** = `audit + write` (eval excluded), the "with preprocessed DPFs" setting of
  Remise;
- **total** = `offline + eval + online`;
- **throughput / goodput** = requests / authorized requests per second, over the online
  work only (Remise's "online throughput").

With `--dpf-mode online` (used for all results) the DPF is made after the audit and
reported as eval; with `--dpf-mode pre` it is made in preprocessing. Both make the same
DPF; it does not depend on the request.

Conventions, as in Remise:

- **Entry size (bytes) = 16 × `leafsize`**, so `leafsize = 2` gives 32-byte entries.
- **`auth_frac`** is the probability that a request is authorized; the others are
  forged and rejected. The paper's "*f*% unauthorized traffic" is
  `auth_frac = 1 − f/100` (e.g. 30% unauthorized → `0.7`). Requests are drawn with
  Remise's generator and seed, so the same arguments give the same requests in both
  systems.

---

## 3. Dependencies

Tested on 64-bit Linux (Ubuntu 24.04), x86-64.

- A CPU with **AES-NI**.
- **g++** with C++20, **make**, **python3** (for the scripts).
- **GMP** (`libgmp-dev`), **OpenSSL** (`libssl-dev`), **libsodium** (`libsodium-dev`).
- **iproute2** (`tc`) and root access, only for the network-delay experiments.

Memory: both servers run on one machine and each holds 2^n × 32 bytes of D, so 2^26
needs about 6 GB free, 2^28 about 18 GB and 2^30 about 66 GB. The paper's platform:
two Intel Xeon Gold 6430 CPUs, 251 GiB RAM, 64-bit Linux.

---

## 4. Building

```bash
cd parry
make deps      # only if libsodium is not installed (builds it into mpc-prf/deps/)
make           # builds parry, parry_client and test_bb
```

---

## 5. Quick check (about 10 minutes)

```bash
make test                                       # unit tests: 57 passed, 0 failed
bash Script/run_demo.sh                         # every phase once; last line: CHECK OK
Script/run_sweep.sh 0.5 1 16 20                 # Parry, 2^16 and 2^20, 1 trial
SEMI_HONEST=1 Script/run_sweep.sh 0.5 1 16 20   # the same for Parry-SH
```

The two sweeps write `results/summary_auth_frac_0.5.csv` and
`results/summary_semi_honest_auth_frac_0.5.csv` (columns in §8.1).

---

## 6. Network emulation

Both servers run on one machine, so the delay is set on the loopback device:

```bash
sudo Script/netem.sh 30 1000   # delay every message by 30 ms, cap 1000 Mbit/s
sudo Script/netem.sh 0 1000    # no delay
```

Every message between the servers is delayed once, so a round costs one delay and a
round trip two. `Script/run_latency.sh` sets and resets the delay itself.

---

## 7. Running a single experiment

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
| `--dpf-mode pre\|online` | `pre` | make each DPF in preprocessing, or after the audit (eval) |
| `--cores C` | all cores | cores used by this server |
| `--dpf-mem MB` | `512` | memory for making DPFs; more lets several DPFs share their rounds |
| `--batch` | off | all requests in one epoch |
| `--check` | off | open D at the end and check every write (not timed) |
| `--detail` | off | print the cost of every package and step |
| `--writes W`, `--dpfs K`, `--indices A` | as needed | number of authorization, write and setup packages to preprocess |
| `--no-fixed-base` | off | no precomputed tables for the proofs (slower, same results) |
| `--host IP` | `127.0.0.1` | address of `p0` (for `p1` on another machine) |
| `--port P` | `9200` | TCP port |
| `--deadline S` | `3600` | seconds a server waits for the other in a round |
| `--dir D` | `run` | folder for keys and state |

Example: Parry-SH, 2^20 entries, 32-byte entries, half of the requests authorized,
10 requests, one per epoch:

```bash
# terminal 1
./parry p0 20 2 0.5 10 1 --cores 1 --dpf-mode online --semi-honest --check
# terminal 2
./parry p1 20 2 0.5 10 1 --cores 1 --dpf-mode online --semi-honest --check
```

The first run creates the servers' keys (about a minute) and caches them in `run/bench/`.
Each server prints its offline, eval and online costs, Remise's "Experiment Summary"
(latencies, bandwidth, throughput, goodput) and, with `--check`, `CHECK OK`.

---

## 8. Reproducing the results

All experiments use one core per server, 32-byte entries, 10 requests, one request per
epoch, DPFs made online and 3 trials, and are run from the `parry` folder.
Timings depend on the machine; byte counts do not. The largest sizes (2^28 and 2^30)
take most of the time of a full sweep.

| Paper result | Command | Output | Values |
| --- | --- | --- | --- |
| Audit time | §8.2 | `results/`, `results_lat<d>ms/` | `audit_ms` |
| Request processing time | §8.2 | `results_lat<d>ms/` | total = `offline_ms + eval_ms + online_ms`; online = `online_ms`; error = square root of the sum of the squared `_std` values |
| Throughput and goodput | §8.3 | `results_dpf_online/` | `throughput`, `goodput` (± `_std`) |
| Cost breakdown | §8.2, 30 ms | `results_lat30ms/` | preprocessing = `offline_ms + eval_ms`; audit = `audit_ms`; write = 0.5 × `write_ms` |
| Scaling with cores | §8.4 | `results_cores<c>/`, row 26 | total and online, as above |
| Bandwidth table | any sweep, row 20 | `results/` | bytes per direction: preprocessing = `offline_kb` × 1000 ÷ 2 per request; audit = `audit_bw_bytes` ÷ (2 × requests); write and DPF = `write_bw_bytes`, `eval_bw_bytes` ÷ (2 × authorized requests) |

### 8.1 The sweep script

Every experiment is a sweep over database sizes with `Script/run_sweep.sh`:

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
| `DPF` | `online` | `online` or `pre` |
| `OUTDIR` | `results` | output folder |
| `PORT` | `9200` | TCP port |
| `EXTRA` | empty | more options for `./parry` |
| `FORCE` | `0` | `1` runs a size even if the memory check fails |

It writes `OUTDIR/summary_auth_frac_<f>.csv` (`summary_semi_honest_auth_frac_<f>.csv`
for Parry-SH), one row per size, averaged over the trials and the two servers:

| Column | Meaning (per request) |
| --- | --- |
| `offline_ms`, `offline_kb` | authorization package |
| `eval_ms`, `eval_bw_bytes` | DPFs, averaged over all requests |
| `online_ms`, `online_kb` | audit + write, averaged over all requests |
| `audit_ms`, `write_ms` | one audit; one write of an authorized request |
| `audit_bw_bytes`, `write_bw_bytes` | bytes of all audits / writes in the run, both directions |
| `throughput`, `goodput` | requests / authorized requests per second |
| `*_std` | standard deviation over the trials |

Total time per request = `offline_ms + eval_ms + online_ms`.

### 8.2 Audit time and request processing time

**What it shows.** The audit time (`audit_ms`), and the total and online time per
request, as the database grows, without added delay and at 10, 30 and 60 ms.

```bash
Script/run_sweep.sh 0.5 3                    # Parry,    no added delay
SEMI_HONEST=1 Script/run_sweep.sh 0.5 3      # Parry-SH, no added delay
Script/run_latency.sh 3                      # both, at 10, 30 and 60 ms (needs sudo)
```

`run_latency.sh [trials] [log_sizes...]` writes `results_lat<d>ms/`. Variables:
`DELAYS` (default `"10 30 60"`), `BANDWIDTH` (`1000`, Mbit/s), `AUTH_FRAC` (`0.5`),
`NETEM` (`Script/netem.sh`).

**Read it as:** the audit of Parry does not grow with the database; with delay it is
about five times the delay (its five rounds). The cost breakdown in the paper uses the
same runs at 30 ms.

### 8.3 Throughput and goodput

**What it shows.** Throughput and goodput as the database grows, under 30%, 60% and 90%
unauthorized traffic, without added delay.

```bash
FRACS="0.7 0.4 0.1" Script/run_all.sh 3
```

`run_all.sh [trials] [log_sizes...]` runs the sweep for each value in `FRACS` (default
`"0.3 0.6 0.9"`), for Parry and Parry-SH, into `results_dpf_online/`.

**Read it as:** a rejected request costs only its audit, so the throughput of Parry
rises with the share of unauthorized traffic.

### 8.4 Scaling with cores

**What it shows.** Total and online time per request at 2^26 entries with 1 to 32 cores
per server. Both servers share one machine, so `CORES=c` needs 2c hardware
threads (`nproc`).

```bash
for c in 1 2 4 8 16 32; do
    CORES=$c OUTDIR=results_cores$c Script/run_sweep.sh 0.5 3 26
    CORES=$c OUTDIR=results_cores$c SEMI_HONEST=1 Script/run_sweep.sh 0.5 3 26
done
```

### 8.5 Bandwidth

The bytes per request are in the `audit_bw_bytes`, `write_bw_bytes`, `eval_bw_bytes`
and `offline_kb` columns of any sweep. They do not depend on the machine.

### 8.6 Baselines

RemiseBB and Spectrum (PACL) are not part of this artifact. RemiseBB comes from the
Remise artifact, run with the same arguments; Spectrum (PACL) from the PACL codebase.

---

## 9. Full system and tests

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

---

## 10. Layout

| Folder | Contents |
| --- | --- |
| `src/` | `parry.cpp` (one server), `bench.h` (the experiment), `client.cpp` (the writers) |
| `bb/` | the bulletin board: OT, DPF, packages, requests, setup, write, update of D |
| `mpc-prf/` | the accountable MPC-PRF: commitments, sharing, Paillier MtA, zero-knowledge proofs, signed log |
| `remise/` | files taken unchanged from Remise (`aes.h`, `prg.h`, `types.hpp`, the DPF tree) |
| `Script/` | `run_sweep.sh`, `run_all.sh`, `run_latency.sh`, `netem.sh`, `run_demo.sh` |
| `tests/` | unit tests and tests with the real programs |
| `docs/` | `IMPLEMENTATION.md` |

---

## 11. Limitations and warning

As in Remise, the joint DPF generation, the final correction word and the local update
of D are only semi-honest: a cheating server can change the value of an accepted write
without being blamed, but learns nothing from it. Everything else is accountable.

This implementation is a research prototype for artifact evaluation and benchmarking.
It has not been hardened for production; do not deploy it or expose it to untrusted
networks.
