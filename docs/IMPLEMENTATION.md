# Parry bulletin board: how the code is built

This note is for reviewers and for the authors. It says where each step of
the paper's setup and write phases is in the code, which code comes from
Remise unchanged, what is ours and why, and which parts are accountable.
The MPC-PRF and everything below it (commitments, proofs, preprocessing,
init) are described in `mpc-prf/docs/IMPLEMENTATION.md`.

## 1. Layout

| file | paper | what it does |
|---|---|---|
| `mpc-prf/` | Building Blocks, PRF and Key, Preprocessing, Evaluating the PRF | the accountable MPC-PRF package, the same code as the standalone package |
| `remise/aes.h`, `remise/prg.h`, `remise/types.hpp` | | Remise's AES-NI, PRG and block helpers, byte-identical |
| `remise/dpf_tree.hpp` | | Remise's `dpf::expand` and `dpf::stretch_leaf`, verbatim |
| `bb/ot.h` | | batched OT (Chou–Orlandi in G), for the joint DPF generation |
| `bb/dpf.h` | The DPF in the write package | DPFs on Remise's tree: made by a writer (setup) or jointly by the servers (write, in preprocessing or online); leaf payloads and fcw |
| `bb/packages.h` | Rounds and packages | setup, authorization and write packages (`DpfPackage` in the code), the prep file, `PrepStore` |
| `bb/state.h` | | board state (sizes, epoch, given-out indices, key in E), board init, `servers.pub` |
| `bb/requests.h` | Setup Stage 1, Write Step 1 | SETUPDB slots, write requests, ACCESSDB, the board file |
| `bb/setup.h` | Setup Phase (Protocol 3) | stages 1–3 |
| `bb/write.h` | Write Phase (Protocol 4) | steps 1–4, publishing D |
| `bb/update.h` | Write Phase, step 4 (local part) | the update of a database share: one XOR pass over D, the DPF keys expanded on the fly |
| `src/parry.cpp` | | the server program: the experiment (as Remise) and the phases |
| `src/bench.h` | Evaluation | the experiment, run and reported as in Remise (§6) |
| `src/client.cpp` | | the writers and cover users (tests, benchmarks) |

Paper notation in the code: ⟨x⟩ is `CShared`, Mult is `mul_begin`/`mul_end`,
Rec is `Opener`/`open_many`, the shift mask μ is `mu`, fcw_b is
`DpfPackage::fcw` (or made online), the final correction word CW is `cw`, ĉ is
`chat`, o is `UpdateJob::o`, x = H(m_0) − H(m_1) is `X` (its shares
`msg_share_value`), Blame(S_b) is `throw Fault(b, ...)`.

## 2. What comes from Remise, and every difference

Remise (USENIX Security '26) is the system Parry extends. Its code is a
research artifact; its README warns that it "may contain numerous security
vulnerabilities, including ... debugging code paths". We therefore use
**unchanged** only the parts that are correct, and write the rest ourselves.

**Used unchanged.** `aes.h`, `prg.h` and `types.hpp` are byte-identical copies;
`dpf_tree.hpp` holds lines 24–25, 31–32, 43–51 and 99–103 of Remise's
`dpf.hpp` verbatim (the `L`/`R` macros, `namespace dpf {`, `expand`,
`stretch_leaf`). Our code
calls Remise's `dpf::expand`, `dpf::stretch_leaf`, `dpf::PRG`, `xor_if` and
`clear_lsb`, so the DPF tree, the PRG, the fixed AES key and the seed and
advice-bit handling are exactly Remise's. One addition: the leaf payloads run
Remise's PRG on 4 leaves at once (`prg4` in `bb/dpf.h`, the AES blocks of 4
leaves interleaved round by round); the output is `dpf::PRG`'s (and so
`stretch_leaf`'s), bit for bit (a unit test compares them). We build with `-std=c++20`, as Remise does (its
`types.hpp` needs C++20).

**Not used, and why.**

| Remise code | problem | what Parry does instead |
|---|---|---|
| `dpf_key::gen` (`dpf.hpp`, lines 226–231) | draws random roots with `arc4random_buf`, then overwrites them with the constants `0x1111…` and `0x3333…` | `dealer_gen` in `bb/dpf.h`: the same BGI generation on Remise's tree, with random roots |
| `__evalinterval_mpc` (`dpf.hpp`) | each level, both servers send their share of the secret index bit (`Wire::bit_`, and again `mask_share`) and both sums L, R in the clear, so both learn every bit of the point, i.e. the writer's index; there is no OT (an earlier version of Remise's code also computed the correction word only under `#ifdef DEBUG`) | `dpf_gen_from` in `bb/dpf.h`: the joint generation the Remise paper describes (Doerner–shelat style), with the product of the secret bit and the blocks done by OT (`bb/ot.h`), at a random point c that is then shifted to i\* (the paper's "preprocessed DPFs", §2) |
| `arc4random_buf` in `mpcops.hpp` (line 25) | redefined with `std::mt19937_64`, which is not a cryptographic generator | all randomness from OpenSSL/libsodium (`random_bytes`, mpc-prf) |
| networking, shares, MPC ops (`network.hpp`, `shares.hpp`, `mpcops.hpp`) | not accountable: no signatures, no commitments, no log | mpc-prf's signed log, committed sharing and checked openings |
| `remise.cpp` | benchmarks only the write phase, with fixed indices and a fixed seed; both servers make the same dealer keys (`dpf_t::gen` with the same fixed seeds) and XOR shares of the index bits; its "online throughput with preprocessed DPFs" only leaves out the eval time, which includes the O(N) expansion that a preprocessed DPF still needs online | `src/bench.h` (same arguments and summary, real indices from setup), `src/client.cpp`; `--dpf-mode pre` really makes the DPFs offline, and the online update expands them |
| `remise_sabre.cpp` | its audit runs LowMC on a constant input, not tied to the index or the written DPF | not used |

The bulletin-board design (Riposte-style setup, servers that make the DPF,
cyclic shift by an opened offset, XOR-shared entries) follows the Remise paper.

## 3. Setup phase (`bb/setup.h`)

1. **Stage 1 (registration).** Each writer makes a DPF on Remise's tree
   (`dealer_gen`) that is its *slot* at a random location and 0 elsewhere,
   and sends key b to S_b. A slot is the key pk in E (32 bytes) and a 16-byte
   check value H(pk) (`slot_of_key`). Each server evaluates every key on all
   locations (`stretch_leaf` gives 3 blocks per location) and XORs the result
   into its share of SETUPDB. A malformed key is reported by the server that
   got it; both skip it. This stage stands for the anonymous broadcast F_AB
   and is not accountable (paper, Threat Model).
2. **Stage 2.** `open_large_share_into`: a signed hash of each share, then the
   shares. A location holds a key if it decodes to a point of E other than
   the identity *and* the check value matches (`key_of_slot`). ASSIGN
   (`assign_indices`) draws fresh indices uniformly, without repetition,
   from the indices of D **never given out before** (`BoardState::used`).
   Both servers sign the assignment; a different one is blamed.
3. **MPC-PRF in delivery mode** on the public input i\*, one setup package each.
4. **Stage 3.** Each S_b posts (l, i\*, pk, C_ω0, C_ω1, ciphertext) signed.
   The peer checks the public parts and that the ciphertext is well formed.
   The writer checks that the entry carries its own pk (otherwise its
   location collided: it registers again, without complaint), decrypts, and
   complains if a share is wrong; the complaint is judged with the pk of the
   location.

## 4. Write phase (`bb/write.h`)

**Step 1 (requests).** A request is: the epoch, commitments to both shares
of i\* and of WP, commitments to x_0 = H(m_0) and x_1 = −H(m_1), where m_0, m_1
are XOR shares of the update ΔM (m_0 uniformly random), and for each S_b a
hashed-ElGamal ciphertext, under S_b's key in E, of S_b's openings and of m_b.
The ciphertexts' label is a hash of the epoch and the six commitments. Both servers read the same list
and sign its digest. Then, the same on both sides:

* dropped (the writer's fault): the request does not parse, its epoch is
  wrong, a commitment is outside G, a ciphertext has the wrong shape
  (elements outside F_p, R not a point), or it repeats an earlier request of
  the epoch (same commitments; the first stays);
* each S_b decrypts its openings; if they do not open its commitments (for x_b:
  the commitment must open to x_b recomputed from m_b), S_b complains. Only then does it check the ciphertext's proof of u: if valid,
  the complaint is the one-time key K with a Chaum–Pedersen proof; if not,
  the complaint says "the proof of u fails" and reveals no K. The peer
  judges either from public data: upheld → the request is dropped; false →
  the complainer is blamed. So a server cannot drop a valid request by
  calling it malformed. A request that decrypts right is never asked for its
  proof of u (nothing about its ciphertexts is revealed).

A request replayed from an earlier epoch is dropped by the epoch check; with
its epoch number changed, its ciphertexts decrypt to garbage and fail their
proof of u, so both servers complain without revealing a key, and it is
dropped.

**Entries of D.** As in Remise, an entry has B = `leafsize` blocks of 16 bytes,
and the servers hold XOR shares of D. A write XORs ΔM = M' ⊕ M into an entry
(the board is public, so a writer knows M). A DPF leaf's payload is Remise's PRG
on the leaf seed, B blocks (`leaf_stream`, = `stretch_leaf`).

**Complaints go with the first audit round.** Every request that passes the
public checks takes an authorization package; in round a1 each server posts its
complaints together with its masked openings (ε, δ below) for every such request
it does not complain about. Opened ε, δ are masked by fresh triples, so opening
them for a request that the peer's complaint then drops reveals nothing (its
package is used up, as a forged request's is). So step 1 + the audit take 5
rounds (r0, a1 with the complaints, a2, a3, a4) instead of 6. The two servers
then open different lists in a1 (`open_lists`, mpc-prf `mpc/sharing.h`; each
side reads the other's complaints first, from the same record).

**Audit (Steps 2–3), 4 rounds for all requests at once.** (a1) ε,δ of
ω = r(k + i\*) and of U = ζ·x with x = H(m_0) − H(m_1); (a2) ω, then y = ω^d·v
and B = y − WP; (a3) ε,δ of Z = U·B; (a4) Z. x = 0 exactly when m_0 = m_1, i.e.
ΔM = 0 (cover traffic), unless the writer finds a collision of H (a SHA-256 based
hash into F_p, `msg_hash`). Each server's share of x is computed from its own m_b
and is committed by the writer, so it is checked like any other share. Hence the
check costs one PRF and two multiplications for any entry size. Z = 0 means
accepted.

**Write (Step 4), only for accepted requests.** Accepted request a takes the
next write package (both servers in the same order; reserved before anything of
it is used; the label of w0 names the first one). The package holds the random
point c (XOR shares of its bits, committed F_p shares ⟨c⟩), ⟨μ⟩, and either the
DPF at c with my fcw_b = ⊕_j G(s_j) (the XOR of all my leaf payloads), made in
preprocessing (`--dpf-mode pre`, the default), or the random OTs to make it
online (`--dpf-mode online`). (eval, only for the online ones, 2 rounds per tree
level for all of them together) the DPF is made jointly at c, as in Remise, with
the random OTs prepared offline: the receiver's choice bits are its random
shares of the bits of c, so each online OT is just two one-time pads (no
public-key work online); fcw_b is computed from the last stored level.
(w0, one round) ĉ = i\* + N − c + Nμ (checked opening), o = ĉ mod N, and in the
same round each S_b sends fcw_b ⊕ m_b; both get CW = fcw_0 ⊕ fcw_1 ⊕ ΔM (the two do
not depend on each other). (update, local, one pass)
D_b[(j + o) mod N] ^= G(s_j) ⊕ t_j·CW for every leaf j of my key. Off the point
both servers' leaves are equal and cancel; at c exactly one t_j is 1, so the two
shares XOR to G(s_0c) ⊕ G(s_1c) ⊕ CW = ΔM at i\* = c + o. This is Remise's final
correction word ("FCW exchange"). fcw_b ⊕ m_b hides m_b, since fcw_b contains
the payload of my leaf at c, which the peer does not know. The DPF, fcw and the
local update are semi-honest, as in Remise: a server that sends a wrong
fcw_b ⊕ m_b changes the written entry without blame: it can XOR any value of its
choice into it, and with a colluding user who sends cover traffic (accepted without
a WP), into the entry at any index. It learns nothing by it. Writing only accepted requests opens
nothing new, since Z is public.

The update (`bb/update.h`) never stores the 2^n leaves: each key is expanded in
subtrees of 2^15 leaves while D is walked in blocks of 2^15 entries, all
accepted writes of the epoch in the same pass, so the pass reads and writes D
once per epoch. A DPF made online in the same write keeps its leaves for the
update if they fit in `--dpf-mem` (2^n · 17 bytes per DPF; `dpf_gen_from`,
`UpdateJob::leaves`), so the update reads them instead of expanding the key
again. If an epoch stops during the update, D holds a half-done update: the
server program saves D only after a successful write.

**Packages are never used twice.** `PrepStore::take_setup` / `take_auth` /
`take_dpf` mark the packages as used and save the prep file *before* anything
of them is opened, so even a cancelled phase never reuses a mask or a triple.
A request that is checked takes one authorization package; only an accepted
one takes a write package.

## 5. Details of the code beyond the protocol description


1. **Hashed ElGamal carries a Schnorr proof of the randomness u** (bound to
   the label, the receiver key and the ciphertext). Without it, a complaint
   is a Diffie–Hellman oracle: given someone's ciphertext (R, c), post
   R' = a·R, let the receiver complain about the garbage, and get
   K = K'/a. In setup, a rushing server sees the honest server's ACCESSDB
   record first, sends R' = a·R_honest with a wrong share, and learns the
   honest share from the writer's complaint, hence ω and WP(i\*). In the
   write phase, anyone could learn the openings of an honest request. With
   the proof, a ciphertext without a valid proof is publicly the sender's
   fault and its key K is never revealed (`hel_well_formed`, in mpc-prf). In
   the write phase the proof is checked only when a server is about to
   complain (a request that decrypts right does not need it); setup checks
   it on arrival, as before.
2. **SETUPDB slots have a check value** H(pk). Without it about one in four
   collisions of two writers decodes to a valid point (the unit test counts
   them), and gets an index and a setup package that nobody can use.
3. **ASSIGN is seeded with the opened SETUPDB** (and both signed hashes),
   not with the two hashes alone: the hashes are posted in the same round,
   so a rushing server sees the honest hash first and could try many shares
   of its own to steer the seed.
4. **ASSIGN skips indices given out in earlier setups**, so no index is
   given to two writers.
5. **ACCESSDB records carry pk**, so a writer whose location collided sees
   that the entry is not its own instead of complaining (and a complaint is
   judged with the location's key).
6. **Combined openings.** When 32 or more values are opened in one round, a
   server posts its shares and one combined randomness ρ\* = Σ e_i ρ_i
   (weights hashed after the shares). A failed check blames the sender at
   once; the checker then asks for the single ρ_i, which name the wrong item
   (`mpc/sharing.h`).
7. **Preprocessing in chunks.** Packages are made 64 at a time; after each
   chunk the log goes to its file. Only memory changes.
8. **Labels, epochs, indices, repeats.**
   delivery ciphertexts are bound to their run, slot and sender (a copy is not a valid
   ciphertext, so no complaint can be used to reveal the other server's share); an epoch
   number and the assigned indices are used up as soon as they are signed, even if the
   phase is cancelled; repeats (same commitments) are dropped after the complaints.
9. **Two kinds of package for a write request.** An authorization package
   (write mask, ζ, 3 triples) for every checked request, and a write package
   (the random point c with ⟨c⟩, ⟨μ⟩, and the DPF at c or its random OTs) only
   for every accepted write. A rejected request opens only ω and Z, so it needs
   no DPF.
10. **XOR database.** D is XOR-shared, as in Remise; the writer sends ΔM as XOR
    shares m_0, m_1, with commitments to x_0 = H(m_0), x_1 = −H(m_1); the audit
    uses x = x_0 + x_1 (x = 0 iff ΔM = 0, up to a collision of H). The write is
    Remise's final correction word: each S_b sends fcw_b ⊕ m_b, and the update is
    one XOR pass. The correction word is not checked (see §4).
11. **Rounds.** The complaints of Write Step 1 go in the first audit round, and the
    write's shift and correction word in one round: 5 + 1 rounds per epoch. A
    request that passes the public checks takes its authorization package before
    the complaints (a malformed one uses one up, as a forged one does).
12. **Preprocessed or online DPFs.** As in Remise's paper (§2 and Fig. 4), the
    DPF at the random point c can be made in preprocessing (`--dpf-mode pre`,
    the default: the write package then holds the key and fcw, and the online
    write is 1 round + one pass) or online after the audit (`--dpf-mode
    online`: 2 rounds per level, then fcw from the last level). Both make the
    same DPF with the same protocol; c is random and fixed before the DPF is
    made, so nothing of it depends on a request. The point is moved to i\* by
    the opened shift ĉ, which ties the written index to the checked ⟨i\*⟩.
13. **The proof of u in a write request is checked only before a complaint**
    (item 1 above), and a complaint about a ciphertext without a valid proof
    reveals no key ("the proof of u fails", judged publicly).

Code only, no change to the protocol: a server derives only the PEER's
commitment in local operations (add, sub, scale, Beaver's last step); its own
is never used in a check of its own and equals Com(x; ρ), which it computes
where a record names both (setup's delivery records). This halves the
commitment arithmetic of the audit and the write rounds.

Code only, no change to the protocol: **fixed-base tables** (mpc-prf
`crypto/fixedbase.h`). The provers of π^enc, π^aff, π^dec commit with the other
server's ring-Pedersen s, t (fixed after init): each server builds tables of
s^(j·2^8k), t^(j·2^8k) once (about 125 MB, about 1.7 s on 2 cores), so s^x t^m is
one multiplication per 8 exponent bits instead of one squaring per bit. The
verifier's own t mod P and mod Q get tables too (its CRT check), and the N-th
root in π^dec (the Paillier randomness) uses the CRT. Every value is exactly what
mpz_powm gives (unit tests); `--no-fixed-base` turns the tables off.

Code only, no change to the protocol: **faster curve arithmetic**
(mpc-prf `crypto/fastcurve.h`). The same group, points and encodings, computed with
our own field and point code instead of OpenSSL's generic one: Montgomery
arithmetic, Pippenger with signed digits and affine bucket sums, and tables of
multiples for the Bulletproof generators (made once per process with the other
tables). Received points are still checked by OpenSSL. π^pow is about 3× faster;
`PARRY_OPENSSL_CURVE=1` switches back (unit tests compare the two).

Code only, no change to the protocol: **batch verification of π^pow**. A server
checks all the other server's Bulletproofs of a preprocessing round in one
multi-exponentiation (each proof's equation raised to a fresh random weight; the
generators' terms added up). A false proof makes the batch fail except with
probability 1/p; then each proof is checked alone and the bad one is blamed, as
before. The proofs on the log are unchanged.

## 6. The experiment (comparison with Remise, `src/bench.h`)

`./parry p0 <log_nitems> <leafsize> <auth_frac> <num_requests>` takes Remise's
four arguments with Remise's meaning, and prints Remise's summary with the same
lines and units.

* **Requests:** authorized with probability auth_frac, else unauthorized,
  drawn with Remise's generator (`std::mt19937(12345)`,
  `std::bernoulli_distribution`), so a given set of arguments gives the same
  sequence as Remise. Remise's optional fifth number `batch_size` (default 64)
  is the number of requests per epoch (Remise: parallel lanes; Parry: one epoch,
  one set of rounds for all of them); `1` = one request per epoch, `--batch` =
  all in one epoch. Before each epoch the servers meet (an empty exchange, not
  part of the protocol), so a step's time does not include waiting for the
  other server to finish the previous epoch.
* **eval / audit / write:** with `--dpf-mode pre` (default) the DPFs are made
  in preprocessing (Remise's "preprocessed DPFs") and eval is 0; with
  `--dpf-mode online`, eval = making the DPF jointly online (2 rounds per level,
  all DPFs of an epoch together, as many as `--dpf-mem` allows; Remise's
  "on-the-fly DPFs"), only for authorized requests and after the audit.
  Remise's code makes its DPF with no OT and opens the index bits (§2);
  Parry's OTs are precomputed, so its online eval has no public-key work
  either. audit = Step 1 + PRF + authorization check; write = the round +
  the update of D (with the expansion of the key, which Remise does in its
  eval). As in Remise, an unauthorized request is rejected after the audit,
  with no DPF and no write: the benchmark makes it a forged request (nonzero
  ΔM, wrong WP), so Z ≠ 0. Latency: audit / all requests; eval and write /
  authorized requests.
* **Bandwidth:** bytes sent + received by this server, per stage, as in Remise.
  **Throughput / goodput:** requests / authorized requests per second of the
  online loop, as in Remise. **Online throughput / goodput:** the same over
  audit + write time, Remise's formula (Remise leaves out its online eval;
  Parry's online work is all in audit + write). In place of Remise's two extra
  latency lines (`for PACL`, `FCW exchange`), Parry prints `Average update
  latency (local)` (the update of D) and `Average write-round latency` (the
  write's round: shift and FCW exchange); the two add up to the write latency.
  Every run appends Remise's figure rows (`results/*_parry.csv`,
  `online_compute.csv`; columns and meaning in `src/bench.h`, write_remise_csvs).
* **Not in Remise, reported after its summary and never mixed in:** offline
  time and bytes per request (authorization package), per authorized request
  (write package; with `--dpf-mode pre` it includes making the DPF) and per
  writer (setup package), and setup time and bytes per index. Keys are made
  once and cached (`<dir>/bench`), and the fixed-base tables once per run;
  neither is part of any reported number.
* **Writers** are played by S0's process before the measured steps (not timed);
  they pick distinct SETUPDB locations so that every writer gets an index.
* `--check` opens D after the measurement and compares every entry.

## 7. Test hooks (`--cheat <point>`)

The hooks of mpc-prf (preprocessing, openings, delivery) work here too.
Added for the bulletin board:

| point | what the server does | caught by |
|---|---|---|
| `board.ek` | an invalid proof for its key in E | board init |
| `setup.db.swap` | a SETUPDB share that differs from its signed hash | hash check |
| `setup.assign` | a wrong assignment | rerunning ASSIGN |
| `setup.prf.mul` | a wrong opening in the MPC-PRF | checked opening |
| `setup.deliver` | a wrong share to the writer | the writer's complaint |
| `write.complain` | false complaints about valid requests | public judgement of the complaint |
| `.r1` … `.r4`, `.w0` | a wrong opening in an audit round or the write's shift | checked opening |
| `bb.publish.swap` | a share of D that differs from its signed hash | hash check |
| `open.combined`, `open.noreveal` | a wrong ρ\* in a combined opening / no single openings when asked | combined check (the reveal names the item) |
| `silent` | sends nothing | round deadline |
| `dpf.cw` | corrupts the joint DPF generation (in prep or online) | **not caught** (semi-honest part, as in Remise) |
| `write.cw` | sends a wrong fcw_b ⊕ m_b in the write | **not caught**: the entry is spoiled (semi-honest, as in Remise) |

## 8. Tests

* `make test` (`tests/test_bb.cpp`, 57 tests): ASSIGN, slots and collisions,
  messages and entries, blocks ↔ F_p values, x = H(m_0) − H(m_1) is 0 iff
  m_0 = m_1, the writer-made DPF, the DPF eval in place = the level-by-level
  eval, the leaf payloads (4 leaves at a time, B = 1 … 12) against Remise's
  `stretch_leaf`, the one-pass XOR update against the plain formula entry by
  entry (n = 1 .. 17, 1, 3 and 70 writes, B = 1, 2, 3, 1 and 3 threads), request
  format and binding (moved or replayed ciphertexts fail), the openings as each
  server decrypts them (m_0 ⊕ m_1 = ΔM, each share random, x = 0 exactly for
  cover traffic), OT, the joint DPF (n = 1, 2, 5, 11, 14, with chunking, with and
  without stored leaves, fcw = the XOR of my payloads, XOR leaves give the value
  at c), setup end to end (malformed registration, collision, WP = (k + i\*)^d)
  and its cheating cases, a write epoch with every kind of request (authorized,
  cover, forged, malformed for S0 or S1, repeat, wrong epoch, replay with a new
  epoch number), for entries of 32 and 128 bytes and with preprocessed and with
  online DPFs, its cheating cases, a wrong fcw (not blamed: known limitation),
  the proof of u checked only before a complaint (and a false "proof fails"
  complaint blamed), too few write packages, preprocessed and online packages in
  one epoch through the prep file, complaints in audit round 1 with many requests (different lists, combined openings, a wrong share named), two epochs on 2^17 entries (several subtrees
  and blocks, a changed entry; both DPF modes), the semi-honest mode (section 9:
  setup, the same write epoch with the same expected statuses, complaints,
  packages and board, 42 requests with complaints, 2^17 entries; no record
  signed), and Remise's choice of authorized requests.
* `make phase-test`: the real binaries, two epochs, every hook above, online
  DPFs, different `--dpf-mode` on the two servers refused, and the experiment
  (also with 128-byte entries and `--batch`) with `--check`.
* `cd mpc-prf; make test; make run-tests`: the MPC-PRF and its proofs.

## 9. Semi-honest mode (`--semi-honest`, experiment only)

For a comparison with Remise's model (two honest-but-curious servers), the
experiment can run Parry with both servers trusted: `./parry p0 … --semi-honest`
and the same for p1 (both servers must use it; this is checked before anything is
measured). It is refused for the phase-by-phase commands, so its packages never
get into a prep file. Keys and board init run in full as always (not measured);
`Party::semi_honest` is set right after board init.

What stays exactly as in the accountable mode: every value that is computed and
every message that the protocol needs for its result. Preprocessing: the same
local values (triples, write masks, setup masks, ζ) and the same Paillier MtA
runs (S_A sends E = Enc(a_A); S_B sends E' = E^{a_B}·Enc(ν) with ν of the same
size; S_A decrypts), the same random OTs and joint DPF generation. Setup: the
same registration, opening of SETUPDB, ASSIGN, MPC-PRF in delivery mode, and each
server encrypts its share ω_b to the writer (hashed ElGamal). Write: the writer
splits i\*, WP and ΔM as before and encrypts each server's part to it (hashed
ElGamal); the audit has the same 5 rounds (r0, a1 … a4) with the same Beaver
multiplications and openings, and Z = 0 decides; the write has the same round (ĉ
and fcw_b ⊕ m_b) and the same local update.

What is left out (all of it exists only to catch or blame a cheating server or
writer):

| part | accountable mode | semi-honest mode |
|---|---|---|
| log records | signed (Ed25519), signatures checked | not signed |
| sharings | Pedersen commitments, updated in every local operation | no commitments |
| openings | share + ρ (or combined ρ\*), checked | the share only, not checked |
| preprocessing proofs | π^enc, π^aff, π^dec, π^prod, π^pow, PoK of ζ | none |
| preprocessing rounds | A, B, C | A, B (round C only carries Com(q_A) and π^dec) |
| write package | c and μ committed (one round) | c and μ shared locally (no round) |
| SETUPDB opening | hash round, then the shares | the shares only |
| delivery | (i\*, ω_b, ρ_{ω,b}), proof of u, commitments in the record | ω_b only, no proof, no commitments |
| writer | checks both shares against the commitments | adds the two shares |
| write request | 6 commitments; (i_b, ρ, w_b, ρ, ρ_x, m_b) per server; proof of u | (i_b, w_b, m_b) per server; no proof |
| request checks | commitments in G, openings match them | m_b readable (as in the accountable mode) |
| complaints | with K and its proof, judged publicly | a plain "malformed" (q, 0) in a1, upheld |
| repeats | same label (= same commitments) | same request values |

The rounds of the online audit and write, and the decisions (accepted, rejected,
dropped) are the same in both modes; the tests check this with the same requests
and the same expected board. The report says which mode ran (`[S0] mode: …` and
the title line of the short report); `Script/run_sweep.sh` with `SEMI_HONEST=1` writes its
own file (`summary_semi_honest_auth_frac_<v>.csv`) and checks that every run used
the mode.

