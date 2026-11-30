# Parry: the accountable MPC-PRF

This is the MPC-PRF of Parry on its own, with everything it is built on:
commitments, committed sharing, checked opening and Beaver multiplication,
the zero-knowledge proofs, preprocessing (triples, masks, ζ), and the PRF
evaluation in shared mode and in delivery mode.

    F_k(x) = (k + x)^d mod p,   k = K_0 + K_1,   server S_b holds K_b

Two servers run as two programs. Every message a server sends is signed and
kept in a log that both servers hold. If a server cheats, the other one names
it (`BLAME S1: ...`) and saves the signed record that proves it.

`docs/IMPLEMENTATION.md` explains where each part is, where every proof comes
from, and why each optimization is safe.

## Build

You need g++ with C++17, GMP (`libgmp-dev`), OpenSSL (`libssl-dev`) and
libsodium (`libsodium-dev`).

No sudo, so libsodium cannot be installed system-wide? Then build it inside
this folder once (about 30 s; the official source release is included in
`third_party/` and its SHA-256 is checked):

```
make deps     # builds libsodium into ./deps
make          # uses ./deps automatically
```

```
make              # mpcprf (one server) and test_prf (unit tests)
make test         # 64 unit tests (incl. attempts to forge or tamper with every proof)
make run-tests    # the real program: an honest run and 11 cheating runs (incl. a silent server)
```

`params.txt` holds a copy of the public parameters (λ, d, p, and the curve: q, b,
g, h). They are fixed in `include/base/params.h` and checked at every start;
`tools/find_curve.py` shows how d and the curve were found.

## Run in two terminals

Open two terminals in this folder. S0 waits for S1 on port 9300; start them in
any order.

```
# terminal 1                          # terminal 2
make                                  
./mpcprf p0 init                      ./mpcprf p1 init        # once: keys and the PRF key
./mpcprf p0 run --n 8                 ./mpcprf p1 run --n 8   # n PRF calls in each mode
```

* `init` (once, ~10-30 s): signing keys; Paillier keys with π^prm, π^mod,
  π^fac; the PRF key shares with proofs of knowledge. Saved in
  `run/s<b>.state`. It prints its own timing table (INIT); this is a one-time
  cost of the system and is not part of any PRF call.
* `run --n N`: N PRF calls in shared mode and N in delivery mode, each with
  its own preprocessing, and one timing table per mode. Both servers must use
  the same options.
* `--mode shared` or `--mode delivery`: measure only one mode (default: both).
* `--reps R`: repeats the whole run R times and prints the average (less noise).
* `--check`: opens k at the end and checks every output against (k + x)^d.
  Demo only; a real system never opens k.
* `--cores C`: how many cores this server may use (default: all of them).
  Each server takes its own value, e.g. `./mpcprf p0 run --n 16 --cores 4`
  and `./mpcprf p1 run --n 16 --cores 4`. The report shows the number used.
  If both servers run on the same machine, they share its cores, so give each
  at most half of them.
* `--deadline S`: the round deadline in seconds (default 3600). A server that
  sends nothing for that long is blamed, as in the paper.
* Other options: `--dir run --host 127.0.0.1 --port 9300`.
  For two machines, run S0 on one and give S1 `--host <S0's address>`.

What uses several cores: every preprocessing step runs over all calls of
the batch in parallel (and the ~380 product proofs inside a power proof run
in parallel too), and so do the local steps of the online part. The network rounds are
the same whatever the number of cores, so results are identical; only the
time changes.

Each server then prints one table per mode (S0, `--n 1 --cores 1`, both
servers on one 2-core VM):

```
[S0] 1 PRF call(s) per mode, 1 core(s)
----------------------------------------------------------------------------
SHARED MODE (write phase)                           total (ms) per call (ms)
  (y = (k + x)^d stays secret-shared)
OFFLINE (per call: 1 write mask + 1 Beaver triple, 4 MtA runs)
  MtA: Paillier encrypt, E', decrypt                     108.9         108.9
  Beaver triple: local alpha, beta, psi                    0.0           0.0
  mask: local m, m^e, inverse                              0.0           0.0
  Pedersen commitments (make, check in G)                  2.0           2.0
  proof pi^enc  (make + check)                           104.4         104.4
  proof pi^aff  (make + check)                           174.2         174.2
  proof pi^dec  (make + check)                           151.4         151.4
  proof pi^prod (make + check)                             3.2           3.2
  proof pi^pow  (make + check)                           316.1         316.1
  network: 3 rounds, incl. waiting for the peer           29.0          29.0
  rest: build/read round records, assemble                 0.2           0.2
OFFLINE TOTAL                                            889.3         889.3
ONLINE (2 rounds)
  round 1: Beaver Mult, open eps and delta                 3.3           3.3
  round 2: open omega; omega^d; y = omega^d * v            2.1           2.1
ONLINE TOTAL                                               5.4           5.4
OFFLINE + ONLINE                                         894.7         894.7
----------------------------------------------------------------------------
DELIVERY MODE (setup phase)                         total (ms) per call (ms)
  (the writer learns (k + x)^d)
OFFLINE (per call: 1 setup mask + 1 Beaver triple, 3 MtA runs)
  MtA: Paillier encrypt, E', decrypt                      83.0          83.0
  Beaver triple: local alpha, beta, psi                    0.0           0.0
  mask: local m, m^e, inverse                              0.0           0.0
  Pedersen commitments (make, check in G)                  1.6           1.6
  proof pi^enc  (make + check)                            74.3          74.3
  proof pi^aff  (make + check)                           109.5         109.5
  proof pi^dec  (make + check)                           121.4         121.4
  proof pi^prod (make + check)                             3.2           3.2
  proof pi^pow  (make + check)                           109.3         109.3
  network: 3 rounds, incl. waiting for the peer          136.6         136.6
  rest: build/read round records, assemble                 0.1           0.1
OFFLINE TOTAL                                            639.1         639.1
ONLINE (2 rounds)
  round 1: Beaver Mult, open eps and delta                 3.6           3.6
  round 2: encrypt to the writer, post                     0.5           0.5
ONLINE TOTAL (servers)                                     4.1           4.1
  writer: decrypt, check both shares, omega^d              0.6           0.6
OFFLINE + ONLINE (servers)                               643.1         643.1
----------------------------------------------------------------------------
Times are wall-clock time on this server, with all its cores working. Each line counts
everything of that kind done for all calls (e.g. every pi^dec made and checked), and the
lines add up to the totals. per call = total / 1 (the number of PRF calls).
The check of a mask's pi^prod is counted with its pi^pow.
```

How to read it:
* The two modes are different PRF calls in Parry: shared mode is used in the
  write phase, delivery mode in the setup phase. Each has its own table.
* Every time is **wall-clock time on this server**, with all its cores
  working. Each line counts everything of that kind done for all N calls: for
  example "pi^dec" is every pi^dec this server made plus every pi^dec of the
  other server it checked. The lines add up to OFFLINE TOTAL and ONLINE TOTAL.
* **per call** = total / N, the average time of one PRF call. With `--n 1`
  the two columns are equal.
* "network" includes waiting while the other server is still computing.
* The writer's own work in delivery mode is shown below ONLINE TOTAL, since
  the writer is not a server (S0 plays the writers, so only S0 prints it).
* For the cost of one call on one core, run with `--cores 1`. With C cores
  and a large N, per call shows the amortized time with all cores working.

## Code map

| folder | phase | what it holds |
|---|---|---|
| `include/base/` | all | randomness, F_p, bytes, SHA-256 transcripts, Ed25519, public parameters |
| `include/crypto/` | all | Pedersen commitments, Paillier, Ristretto255 (libsodium), hashed ElGamal (with a proof of the randomness) and complaints |
| `include/net/` | all | TCP link, one server with its signed public log |
| `include/zk/` | init + prep | opening, product, power proofs; π^prm, π^mod, π^fac, π^enc, π^aff (CGGMP20) and π^dec |
| `include/init/` | init | keys, proofs about the Paillier keys, PRF key registration, state file |
| `include/mpc/` | online | committed sharing ⟨x⟩, checked opening, Beaver Mult |
| `include/prep/` | preprocessing | MtA, triples, write masks, setup masks and ζ in one 3-round batch |
| `include/prf/` | online | the MPC-PRF: shared mode and delivery mode |
| `src/mpcprf.cpp` | | the server program |
| `tests/` | | unit tests (`test_prf.cpp`, `harness.h`), program tests (`run_tests.sh`) |
