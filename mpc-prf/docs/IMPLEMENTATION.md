# The MPC-PRF implementation: what is where, and where it comes from

This package is the accountable MPC-PRF of Parry on its own: the building
blocks, preprocessing, and the PRF evaluation in both modes (paper: "Parry in
Detail", the subsections Building Blocks to Evaluating the PRF). The full
Parry code (setup and write phases, DPFs) uses exactly these headers.

## 1. Folder layout

Everything is header-only C++17 under `include/`. One folder per layer; a
folder only uses the folders above it in this list.

| folder | phase | files | paper |
|---|---|---|---|
| `base/` | all | `common.h` (randomness, F_p, `Fault`, threads), `serial.h` (bytes), `crypto.h` (SHA-256 transcripts, Ed25519), `params.h` (p, d, Q, g, h) | Parameters |
| `crypto/` | all | `pedersen.h` (commitments in G), `paillier.h`, `ristretto.h` (the group E), `elgamal.h` (hashed ElGamal + Chaum–Pedersen complaint), `fixedbase.h` (tables for fixed bases mod N, P, Q) | Commitments; Sending a value to one party |
| `net/` | all | `net.h` (TCP link), `party.h` (one server, the signed public log) | Notation and the public log |
| `zk/` | prep + init | `sigma.h` (opening, product, power proofs over Pedersen), `cggmp.h` (π^prm, π^mod, π^fac, π^enc, π^aff, π^dec) | Commitments and proofs; Range proofs; Proofs used |
| `mpc/` | online | `sharing.h` (committed sharing ⟨x⟩, checked opening Rec, Beaver Mult) | Committed sharing; Checked opening; Secure multiplication |
| `init/` | init (once) | `keys.h` (keys, π^prm/π^mod/π^fac, PRF key registration, state file) | Paillier keys; Key registration |
| `prep/` | **preprocessing** | `mta.h` (MtA, triples, masks, ζ in one 3-round batch) | Preprocessing |
| `prf/` | **online** | `mpc_prf.h` (key registration, shared mode, delivery mode) | The PRF and the Key; Evaluating the PRF |

## 2. Preprocessing in one picture

`gen_prep_batch(c, n_triples, n_write_masks, n_setup_masks, n_zeta)` in
`prep/mta.h`. Every item, whatever its kind, goes through the same three
rounds, so a whole batch costs three rounds:

| round | each server posts, per item | the other server checks |
|---|---|---|
| A | commitments to its own values; local proof (π^prod for a triple, π^pow + π^prod for a mask, PoK for ζ); for every MtA run where it is S_A: E and π^enc | commitments in G, local proof, π^enc |
| B | for every run where it is S_B: E′, Com(q_B), π^aff | Com(q_B) in G, π^aff |
| C | for every run where it is S_A: Com(q_A), π^dec | Com(q_A) in G, π^dec |

| item | values of S_b | MtA runs (S_A first) | result |
|---|---|---|---|
| triple | α_b, β_b, ψ_b = α_b β_b | (α_0, β_1), (α_1, β_0) | γ = ψ_0 + ψ_1 + both outputs |
| write mask | m_b, t_b = m_b^d, n_b = t_b^-1 | (m_0, m_1), (n_1, n_0) | r = m_0 m_1, v = n_0 n_1 = r^-d |
| setup mask | m_b, u_b = m_b^(2^λ), u_b^-1 | (u_0, u_1) | r = u_0 u_1, r^d = 1 |
| ζ | ζ_b | none | ζ = ζ_0 + ζ_1 |

In Parry, a setup package (one setup mask + one triple) needs 3 MtA runs and a
write package (one write mask + ζ + four triples) needs 10; every mask and
triple is used once.

There is no sacrifice and no replay any more: every MtA message carries a
proof that the other server checks in the round it arrives, so a cheating
server is blamed from its own signed message and nobody reveals anything.

## 3. Parameters used

| name | value | where |
|---|---|---|
| ℓ (field) | 384 bits, p = 2^128·d + 1 | `params.h` |
| λ | 128 | `params.h` |
| G | the curve y² = x³ + 18 over F_q, q 384-bit (q ≡ 3 mod 4), with exactly p points (CM method, discriminant −3; embedding degree > 1000); elements sent as 49-byte compressed points | `base/curve.h`, `params.h`, `tools/find_curve.py` |
| E | Ristretto255 (libsodium) | `crypto/ristretto.h` |
| Paillier N | 3072 bits, two safe primes | `crypto/paillier.h`, `net/party.h` |
| ℓ_π (slack) | 384 (≥ 256 + κ) | `ZkSizes` in `zk/cggmp.h` |
| challenge | 256 bits | `ZkSizes` |
| κ | 80 | `ZkSizes` |
| ℓ_ν | 2ℓ + ℓ_π + κ = 1232 | `ZkSizes` |
| bound in π^dec | honest χ < 2^1618; proven \|χ\| ≤ 2^2003 < N/2 | `ZkSizes::chi`, `mta_modulus_ok` |

## 4. Where every proof and primitive comes from

"Written here" means the code was written for this project from the
description in the cited paper; no code was copied from another library or
project. "Library" means we call a well-known library and do not
reimplement the primitive.

| part | file | origin |
|---|---|---|
| π^prm (ring-Pedersen parameters) | `zk/cggmp.h` | written here, from CGGMP20 (Canetti, Gennaro, Goldfeder, Makriyannis, Peled, CCS 2020, ePrint 2021/060), Π^prm |
| π^mod (Paillier–Blum modulus) | `zk/cggmp.h` | written here, from CGGMP20, Π^mod |
| π^fac (no small factors) | `zk/cggmp.h` | written here, from CGGMP20, Π^fac |
| π^enc (encryption in range) | `zk/cggmp.h` | written here, from CGGMP20 Π^enc; **changed**: the plaintext is tied to a Pedersen commitment g^a h^ρ instead of a curve point a·G (one extra response z4 for ρ); sent in (challenge, responses) form |
| π^aff (affine operation in range) | `zk/cggmp.h` | written here, from CGGMP20 Π^aff-g; **changed** in the same way for x and for B's output share −y (responses v1, v2) |
| π^dec | `zk/cggmp.h` | **ours**: π^enc applied by S_A to E′ with plaintext χ, a larger bound (`ZkSizes::chi`) and its own proof label |
| fast verification of the above | `zk/cggmp.h` (`RpVerifier`), `crypto/paillier.h` (`pow_mod_n`, `pow_mod_n2`) | written here: the verifier uses its own factorization and λ = log_t s to compute the same values with the CRT; the accepted proofs are exactly the same |
| opening proof (PoK) | `zk/sigma.h` | written here; the standard Schnorr/Okamoto proof for a Pedersen commitment (Okamoto, CRYPTO '92) |
| product proof π^prod | `zk/sigma.h` | written here; standard Sigma protocol for a multiplicative relation between Pedersen commitments (Cramer–Damgård, CRYPTO '98) |
| power proof π^pow | `zk/sigma.h` (`power_circuit`, `prove_power`) | written here; the sliding-window addition chain of e (window 4: 312 steps for d, 128 for 2^128) as an arithmetic circuit, one multiplication gate per step, wired by linear constraints to x (= V_0 = Cx) and y (= V_1 = Cy), padded to 512 / 128 gates |
| Bulletproof for arithmetic circuits | `zk/bulletproof.h` | written here from Bünz, Bootle, Boneh, Poelstra, Wuille, Maxwell, IEEE S&P 2018: Section 5 (Protocol 3) with the inner-product argument of Section 3 (Protocol 2, with the u^(x_u) trick), non-interactive with Fiat–Shamir. The verifier checks both equations in one multi-exponentiation (the second raised to a private random weight). Generators g_i, h_i, u hashed to the curve like g and h (`params.h`), about 0.1 s once per process. Fiat–Shamir hashes the context, prover, circuit (name, exponent, n, m), g, h, V and every message before each challenge (no "Frozen Heart") |
| Chaum–Pedersen (complaint) | `crypto/elgamal.h` | written here on top of libsodium group operations (Chaum–Pedersen, CRYPTO '92) |
| hashed ElGamal | `crypto/elgamal.h` | written here (Abdalla–Bellare–Rogaway, DHIES), plus a Schnorr proof of knowledge of the randomness u bound to the label, the receiver key and the ciphertext ("signed ElGamal": Schnorr–Jakobsson, ASIACRYPT 2000; Tsiounis–Yung, PKC 1998). The delivery label names the run, the slot and the sender (`delivery_label`), so a copied ciphertext is not valid in another slot. See the note below the table |
| Schnorr proof of knowledge | `crypto/elgamal.h` | written here; the standard Sigma protocol (Schnorr, CRYPTO '89) with Fiat–Shamir |
| Fiat–Shamir transcripts | `base/crypto.h` | written here; SHA-256 from OpenSSL |
| Ristretto255 group | `crypto/ristretto.h` | library: libsodium (RFC 9496) |
| Ed25519 signatures, SHA-256 | `base/crypto.h` | library: OpenSSL |
| big integers | everywhere | library: GMP |
| elliptic-curve arithmetic | `crypto/fastcurve.h` (default), `base/curve.h` | written here: F_q in Montgomery form (6 × 64-bit limbs), Jacobian formulas for a = 0 from the Explicit-Formulas Database (dbl-2009-l, add-2007-bl, madd-2007-bl), Pippenger with signed digits, affine bucket sums with batch inversion (Montgomery's trick), tables of multiples for the Bulletproof generators. Parsing and checking received points stays OpenSSL's (`curve.h`); `PARRY_OPENSSL_CURVE=1` runs everything on OpenSSL instead (same values) |
| point parsing and checks; reference arithmetic | `base/curve.h`, `crypto/pedersen.h` | library: OpenSSL (`EC_GROUP_new_curve_GFp`), our curve; textbook Pippenger, fixed-base tables and Shamir's trick on top |
| the curve | `tools/find_curve.py` | CM method for discriminant −3 (Atkin–Morain; Cohen, A Course in Computational Algebraic Number Theory, Alg. 1.5.3 for Cornacchia) |

**Why the ciphertext carries a proof of u.** A complaint reveals the one-time
key K = R^sk of one ciphertext. Without the proof, someone who sees a ciphertext
(R, c) for the same receiver could post R' = a·R with garbage, make the
receiver complain, and compute K = K'/a from the revealed K' = a·K, and so
decrypt (R, c). In setup this lets a rushing server read the honest server's
share in the writer's ACCESSDB entry (it sees the honest record before it sends
its own) and learn WP(i\*). With the proof, the receiver decrypts and complains
only about ciphertexts whose sender knows u, so the revealed K = pk^u was
already known to that sender. A ciphertext with an invalid proof is publicly
the sender's fault and is never decrypted (`hel_well_formed`,
`judge_complaint`). Cost: one more base-point multiplication to encrypt and two
to check, and two more values per ciphertext (T, z).

## 5. Optimizations and why they are safe

| optimization | where | why it does not change security |
|---|---|---|
| all items of a batch in the same 3 rounds | `prep/mta.h` | the messages and proofs are exactly those of separate runs; each proof has its own Fiat–Shamir context (batch id, item, run, prover), so nothing can be moved between items |
| MtA outputs are directly the mask shares (no extra Mult) | `prep/mta.h` | the MtA inputs are the committed values the power proofs talk about, and π^enc/π^aff prove that the ciphertexts use exactly those values |
| CRT for everything a server computes under its own key | `crypto/paillier.h`, `zk/cggmp.h` | same numbers as the plain computation (unit test "CRT verifier ..."); only the owner of the factors can do it, and it only helps that owner. Also the N-th root (the randomness of a ciphertext, for π^dec) |
| fixed-base tables for s, t (mod N) and t (mod P, Q) | `crypto/fixedbase.h`, `rp_commit`, `enable_fast_proofs` (`net/party.h`) | the provers commit with the OTHER server's ring-Pedersen s, t, which never change after init: tables of base^(j·2^8k) make s^x t^m one multiplication per 8 exponent bits (no squarings). Made once per process (about 145 MB, about 1.7 s on 2 cores); exactly mpz_powm's values (unit test "fixed-base tables ..."). Only for registered bases and exponents that fit; anything else uses mpz_powm |
| trapdoor λ for ring-Pedersen checks | `RpVerifier` | s^x t^m = t^(λx + m) holds by construction; the verifier checks its own parameters, so it cannot be fooled by its own trapdoor |
| group membership = "a canonical point on the curve" | `base/curve.h` (`decode`) | the curve has exactly p points (cofactor 1), so every point on it is in G; decode() rejects x ≥ q, a wrong prefix, and points not on the curve (no invalid-curve attack). Points this thread already encoded or checked are kept, so they are not decoded twice |
| π^pow as one Bulletproof | `zk/sigma.h`, `zk/bulletproof.h` | the same statement (Cy commits to x^e). The intermediate powers are not committed one by one; a Bulletproof is sound (computational, discrete log in G) and zero-knowledge. Every proof element is checked to be a point of G and every scalar to be in [0, p). 31 values (≈ 1.5 KB on the curve) instead of 1871 for d. Padding gates get no blinding (their l and r are public constants), so they cost little. The prover keeps the folded generators as exponents of the original ones until only a few are left (n/64 with the fast curve, 32 without): the same L and R, fewer exponentiations |
| faster curve arithmetic | `crypto/fastcurve.h` | the same group, points and encodings, only computed differently; every operation is compared with OpenSSL in the unit tests (random, special and edge-case inputs: the identity, P + P, P − P, zero and p − 1 exponents, one bucket holding every point). Received points are still checked by `curve.h` before use. About 3× faster π^pow (make + check per authorization package: about 0.86 s → 0.28 s on one core) |
| π^enc, π^aff, π^dec in (challenge, responses) form | `zk/cggmp.h` | the proofs send e instead of their first messages (T, A, D; Bx, By, A, Dx, Dy); the verifier recomputes them from the responses and checks that they hash to e. A proof passes one form exactly when it passes the other, so soundness and zero knowledge are CGGMP20's; the range checks are unchanged. About −50 % bytes; no extra time, since these proofs were already checked one by one |
| combined opening (32 values or more in one round) | `mpc/sharing.h` (`open_many`) | the sender posts its shares x_i and one ρ\* = Σ e_i ρ_i instead of every ρ_i; the 128-bit weights e_i are hashed from the session, round, sender and all x_i, so they are fixed after the x_i. A wrong x_i passes only with probability 2^-128 (or by breaking Pedersen binding). A failed check is signed evidence by itself; the checker then asks for the single ρ_i (`Party::ask_reveal`) to name the exact item. Revealing ρ_i of opened values is what the plain opening does anyway. Fewer than 32 values: the plain opening (it is faster there) |
| compact messages | `net/party.h` (`post`), `base/serial.h` | the label, round and position of a record are not sent (the receiver knows them; the signature still covers them, so a record for another round fails); lengths are 1–2 byte varints (shortest form only), signatures raw 64 bytes. The signed bytes and the log file are unchanged |
| preprocessing in chunks of 64 packages | `bb/packages.h`, `net/party.h` (`Log::spill`) | between chunks the log is appended to its file and dropped from memory; the proofs were checked already and stay in the file as evidence. Same packages and the same messages as one big batch |
| multi-threading | `base/common.h` | only local computation is parallel; all network rounds and ids are created on the main thread in the same order on both servers |

What is not done (and not claimed): constant-time arithmetic. GMP's
`mpz_powm` and our curve code (window tables, Pippenger, both curve back ends) are not constant-time, so a server's own secrets could leak through
timing to a local attacker on the same machine. This is common for research
prototypes; the protocol-level security does not depend on it.

## 6. Test hooks (`--cheat <point>`)

| point | what the server does | caught by |
|---|---|---|
| `triple.psi` | ψ_b ≠ α_b β_b | π^prod, round A |
| `mta.E` | E encrypts a + 1 | π^enc, round A |
| `mta.big` | E encrypts a + p·2^(ℓ+ℓ_π) (Alpha-Rays) | π^enc range check, round A |
| `mta.nu` | ν far too large | π^aff range check, round B |
| `mta.Ep` | E′ uses b + 1 | π^aff, round B |
| `mta.dec` | Com(q_A) holds χ + 1 | π^dec, round C |
| `mask.pow` | a wrong mask factor | π^pow / π^prod, round A |
| `zeta.pok`, `key.pok` | invalid proof of knowledge | round A / init |
| `omega`, `delivery.mul` | wrong share in an opening | checked opening |
| `open.combined` | a wrong ρ\* in a combined opening | combined check; the reveal names it |
| `open.noreveal` | refuses to send the single ρ_i | still blamed by the combined record |
| `setup.deliver` | wrong share sent to the writer | writer's complaint |

## 7. How the proof code was checked

1. **Written from the published protocols.** Each proof was implemented from
   its description (CGGMP20 for π^prm, π^mod, π^fac, π^enc, π^aff; textbook
   Sigma protocols for π^prod, the opening proof and Chaum–Pedersen). Every
   proof's comment lists its messages, responses and verification equations,
   so it can be compared with the paper line by line.
2. **Compared with an independent implementation.** π^enc, π^aff-g, π^fac and
   π^mod were compared with Dfns' open-source Rust crate `paillier-zk`
   (docs.rs/paillier-zk), which implements the same CGGMP proofs:
   * π^enc, π^aff: same sampled values and ranges, same responses, same
     verification equations and range checks, plus our documented change
     (a Pedersen commitment instead of a curve point / a second Paillier key).
   * π^mod: same checks (N odd, N not prime, w a unit, z^N = y,
     x^4 = (−1)^a w^b y); we also check that w has Jacobi symbol −1 and use
     128 challenges.
   * π^fac: same equations and responses; our sampling ranges are derived for
     a 256-bit challenge and κ = 80 (derivation in the code comment), where
     CGGMP's constants assume ε = 2ℓ.
3. **Tests that try to break the proofs** (`make test`): honest proofs pass;
   changing any single value of a proof makes it fail; values just outside
   the proven range fail; a proof moved to another context, prover or
   statement fails; false statements (wrong product, wrong power, n·t ≠ 1,
   χ + N) fail; commitments outside G are rejected.
4. **Cheating runs** (`make run-tests`): one server deviates at each test
   hook (section 6) and the honest server must blame it from the signed log.
5. **Sanitizers:** the tests run clean under AddressSanitizer,
   UndefinedBehaviorSanitizer and ThreadSanitizer.

Tests cannot prove soundness or zero knowledge; those come from the papers'
proofs. What the checks above establish is that the code follows the
published protocols and behaves as they require.

## Notes on speed (no change to any value or check)

* **Only the peer's commitment is derived.** In local operations (`add`,
  `sub`, `scale`, `add_const`, Beaver's last step) a server derives the
  peer's new commitment, which it needs to check the peer's later openings.
  It does not derive its own: no check of its own uses it, and it always
  equals Com(x; ρ). `own_commitment` / `with_both_commitments` compute it
  where a record names both commitments (delivery mode). `C[me] = 0` marks it
  as not derived; 0 is not a point, so a use by mistake throws.
* **Beaver's last step uses `pow2`** (Shamir's trick) for γ + εβ + δα: one
  double scalar multiple instead of two.
* **Preprocessing reports the checking part** of each proof's time
  (`PrepStats::check_secs`), so making and checking can be told apart.
* **Openings of different lists** (`open_lists`, `mpc/sharing.h`): the two servers may
  open different lists of items in one round, with plain values in front that say which
  (Parry puts its complaints there); each share is checked exactly as in `open_many`
  (the same code: `open_detail::my_part`, `check_peer`), combined or one by one.
* **Batch verification of π^pow** (`zk/bulletproof.h`, `BpBatch`; `prep/mta.h`):
  all of the peer's Bulletproofs of a round in one multi-exponentiation, each
  proof's equation raised to a fresh random weight, the terms of the shared
  generators added up. If the batch fails, every proof is checked alone and the
  bad one is blamed (unit test "pi^pow batch verification").
* **Fixed-base tables** (`crypto/fixedbase.h`) for the other server's s, t and
  for my own t mod P and mod Q, and the CRT for N-th roots (table above). About
  25% less per authorization package; `./mpcprf` builds them at start.
* A table lookup's position depends on the exponent's digits, as mpz_powm's
  window does; neither is constant-time (side channels on the same machine are
  outside the model, as before).
