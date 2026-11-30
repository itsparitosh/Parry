// mta.h: preprocessing in three rounds: Beaver triples, write masks (r, r^-d), setup
// masks (r^d = 1) and zeta. Products of S0's and S1's values use MtA with Paillier
// (rounds A, B, C), with pi^enc, pi^aff, pi^dec checked on arrival; local values come
// with pi^prod, pi^pow (Bulletproof) or a proof of knowledge.
#pragma once
#include "mpc/sharing.h"
#include "zk/sigma.h"
#include <atomic>
#include <chrono>

namespace parry {

struct WriteMask { CShared r, v; };   // v = r^-d

// Is N_A large enough for MtA? Two numbers must stay below N_A / 2:
//  * the bound that pi^dec proves on chi (so the proven chi is the true decryption), and
//  * the true integer a_A a_B + nu for any values that pass pi^enc and pi^aff
//    (one extra bit on each proven bound, from the extraction).
inline bool mta_modulus_ok(const ZkSizes& Z, const mpz_class& N) {
    const mpz_class dec_bound = pow2k(Z.chi + Z.slack + 1);
    const mpz_class true_bound = pow2k(2 * (Z.ell + Z.slack + 1)) + pow2k(Z.nu + Z.slack + 1);
    return 2 * dec_bound < N && 2 * true_bound < N;
}

enum class ItemKind : uint8_t { Triple, WriteMask, SetupMask, Zeta };

// One MtA run inside an item: a_A is value ia of S_A, a_B is value ib of S_B.
struct RunSpec { int A; size_t ia, ib; };

inline std::vector<RunSpec> item_runs(ItemKind k) {
    switch (k) {
        case ItemKind::Triple: return {{0, 0, 1}, {1, 0, 1}};      // alpha_0 beta_1, alpha_1 beta_0
        case ItemKind::WriteMask: return {{0, 0, 0}, {1, 2, 2}};   // m_0 m_1, n_1 n_0
        case ItemKind::SetupMask: return {{0, 1, 1}};              // u_0 u_1
        case ItemKind::Zeta: return {};
    }
    return {};
}

inline const char* item_name(ItemKind k) {
    switch (k) {
        case ItemKind::Triple: return "triple";
        case ItemKind::WriteMask: return "wmask";
        case ItemKind::SetupMask: return "smask";
        case ItemKind::Zeta: return "zeta";
    }
    return "?";
}

// Public exponent of the power proof: d for a write mask, 2^lambda for a setup mask.
inline mpz_class pow_exponent(const Party& c, ItemKind k) {
    return k == ItemKind::WriteMask ? c.P.d : mpz_class(mpz_class(1) << c.P.lambda);
}

// Length of the local proof of an item, as it appears in the round-A record.
inline size_t local_proof_len(const Party& c, ItemKind k) {
    switch (k) {
        case ItemKind::Triple: return 5;
        case ItemKind::Zeta: return 3;
        default: {
            return power_proof_len(pow_exponent(c, k)) + 5;   // power proof, then the mask's product proof
        }
    }
}

// Number of MtA runs of an item in which server b is S_A.
template <class It>
inline size_t runs_of(const It& it, int b) {
    size_t k = 0;
    for (const auto& run : it.runs) k += run.spec.A == b;
    return k;
}

// Fiat-Shamir context of item i, for proofs made by server `b`.
inline std::string item_ctx(const std::string& id, size_t i, int b) { return id + ".i" + std::to_string(i) + ".S" + std::to_string(b); }

// ---- optional timing (benchmarks only): wall-clock time per step of a batch ----
enum class Op : int { MtA, TripleLocal, MaskLocal, Commit, ProofEnc, ProofAff, ProofDec, ProofProd, ProofPow, ProofPok,
                      Network, kCount };

struct PrepStats {
    double secs[static_cast<int>(Op::kCount)] = {};
    double check_secs[static_cast<int>(Op::kCount)] = {};   // the part of secs spent checking the peer's proofs
    uint64_t bytes[static_cast<int>(Op::kCount)] = {};   // bytes of each kind in the round records, both directions
    uint64_t sent = 0;            // bytes this server sent
    double get(Op o) const { return secs[static_cast<int>(o)]; }
    uint64_t get_bytes(Op o) const { return bytes[static_cast<int>(o)]; }
    double total() const {
        double t = 0;
        for (double s : secs) t += s;
        return t;
    }
};

// Output of one batch.
struct PrepBatch {
    std::vector<Triple> triples;
    std::vector<WriteMask> wmasks;
    std::vector<CShared> smasks;     // r with r^d = 1
    std::vector<CShared> zetas;
};

// One server's view of an item while it is being built.
struct Item {
    ItemKind kind;
    std::vector<CShared> val;                      // my values; val[k].C[peer] comes from the peer's record
    std::vector<mpz_class> pf_pow, pf_prod, pf_pok; // my local proofs, as they go into the round-A record
    struct Run {
        RunSpec spec;
        mpz_class E, Ep;                           // the two ciphertexts (public)
        mpz_class eta, nu, xi, chi;                // my secrets in this run (as S_A: eta, chi; as S_B: nu, xi)
        mpz_class a_used, b_used;                  // the integers I really used (differ only in test hooks)
        std::vector<mpz_class> pf;                 // my proof of this round (enc, aff or dec)
        CShared out;                               // my share of a_A a_B, with both commitments
    };
    std::vector<Run> runs;
};

// Size of a value on the wire (Writer::mpz_c: compact length, then the bytes).
inline uint64_t wire_size(const mpz_class& x) {
    uint64_t n = x == 0 ? 0 : (bitlen(x) + 7) / 8, len = 1;
    for (uint64_t k = n; k >= 0x80; k >>= 7) len++;
    return len + n;
}

// Semi-honest mode: the same values from the same MtA runs, without commitments or proofs, in
// two rounds (A: E as S_A; B: E' as S_B; then S_A decrypts). B's mask nu has the same size as
// in the full protocol, so S_A's decryption a_A a_B + nu hides a_A a_B statistically.
inline PrepBatch gen_prep_batch_semi_honest(Party& c, size_t nt, size_t nw, size_t ns, size_t nz, PrepStats* stats) {
    using clk = std::chrono::steady_clock;
    const int me = c.me, pe = c.peer();
    const ZkSizes& Z = c.Z;
    const Field& F = c.F();
    const PaillierPub& pkme = c.pal[me];
    const PaillierPub& pkpe = c.pal[pe];
    if (!mta_modulus_ok(Z, pkme.N) || !mta_modulus_ok(Z, pkpe.N)) throw std::runtime_error("Paillier modulus too small for MtA");
    const uint64_t sent_before = c.ch ? c.ch->stats.bytes_sent : 0;
    std::vector<Item> I;
    for (size_t i = 0; i < nt; i++) I.push_back({ItemKind::Triple, {}, {}, {}, {}, {}});
    for (size_t i = 0; i < nw; i++) I.push_back({ItemKind::WriteMask, {}, {}, {}, {}, {}});
    for (size_t i = 0; i < ns; i++) I.push_back({ItemKind::SetupMask, {}, {}, {}, {}, {}});
    for (size_t i = 0; i < nz; i++) I.push_back({ItemKind::Zeta, {}, {}, {}, {}, {}});
    const size_t n = I.size();
    PrepBatch out;
    if (n == 0) return out;
    size_t smask_no = 0;   // as in the full protocol: S0 and S1 take turns as S_A of a setup mask
    for (Item& it : I)
        for (RunSpec sp : item_runs(it.kind)) {
            if (it.kind == ItemKind::SetupMask) sp.A = static_cast<int>(smask_no++ % 2);
            it.runs.push_back({sp, 0, 0, 0, 0, 0, 0, 0, 0, {}, CShared{}});
        }
    const std::string id = c.fresh_id("prep");
    std::vector<size_t> triples, masks, zetas;
    for (size_t i = 0; i < n; i++)
        (I[i].kind == ItemKind::Triple ? triples : I[i].kind == ItemKind::Zeta ? zetas : masks).push_back(i);
    struct RunRef { size_t i, r; };
    std::vector<RunRef> runs_A_me, runs_A_peer;
    for (size_t i = 0; i < n; i++)
        for (size_t r = 0; r < I[i].runs.size(); r++) (I[i].runs[r].spec.A == me ? runs_A_me : runs_A_peer).push_back({i, r});
    auto step = [&](Op op, const auto& list, auto body) {
        const auto t0 = clk::now();
        parallel_for(list.size(), [&](size_t k) { body(list[k]); });
        if (stats) stats->secs[static_cast<int>(op)] += std::chrono::duration<double>(clk::now() - t0).count();
    };
    auto timed = [&](Op op, auto body) {
        const auto t0 = clk::now();
        auto r = body();
        if (stats) stats->secs[static_cast<int>(op)] += std::chrono::duration<double>(clk::now() - t0).count();
        return r;
    };
    auto count = [&](const std::vector<mpz_class>& v) {
        if (!stats) return;
        for (const mpz_class& x : v) stats->bytes[static_cast<int>(Op::MtA)] += wire_size(x);
    };

    // local values, as in the full protocol (no commitments: rho = 0, C = {1, 1})
    step(Op::TripleLocal, triples, [&](size_t i) {
        I[i].val.resize(3);
        I[i].val[0].x = F.rand();
        I[i].val[1].x = F.rand();
        I[i].val[2].x = F.mul(I[i].val[0].x, I[i].val[1].x);
    });
    step(Op::MaskLocal, masks, [&](size_t i) {
        I[i].val.resize(3);
        I[i].val[0].x = F.rand_nonzero();
        I[i].val[1].x = F.pow(I[i].val[0].x, pow_exponent(c, I[i].kind));
        I[i].val[2].x = F.inv(I[i].val[1].x);
    });
    step(Op::MaskLocal, zetas, [&](size_t i) {
        I[i].val.resize(1);
        I[i].val[0].x = F.rand();
    });

    // round A: as S_A, E = Enc_me(a_A)
    step(Op::MtA, runs_A_me, [&](RunRef rr) {
        Item::Run& run = I[rr.i].runs[rr.r];
        run.eta = pkme.rand_r();
        run.E = c.pal_key.enc(I[rr.i].val[run.spec.ia].x, run.eta);
    });
    std::vector<std::vector<mpz_class>> recA(n);
    for (size_t i = 0; i < n; i++)
        for (const Item::Run& run : I[i].runs)
            if (run.spec.A == me) recA[i].push_back(run.E);
    Round ra = timed(Op::Network, [&] { return c.post(id + ".A", recA, n); });
    for (size_t i = 0; i < n; i++) { count(recA[i]); count(c.peer_values(ra, i)); }
    for (size_t i = 0; i < n; i++) {
        const std::vector<mpz_class>& th = c.peer_values(ra, i);
        if (th.size() != runs_of(I[i], pe)) throw Fault(pe, std::string("prep round A: malformed ") + item_name(I[i].kind) + " record", ra.ids[pe][i]);
        size_t at = 0;
        for (Item::Run& run : I[i].runs)
            if (run.spec.A == pe) run.E = th[at++];
    }

    // round B: as S_B, E' = E^b Enc_peer(nu); my share is -nu
    step(Op::MtA, runs_A_peer, [&](RunRef rr) {
        Item::Run& run = I[rr.i].runs[rr.r];
        run.nu = rand_below(pow2k(Z.nu));
        run.xi = pkpe.rand_r();
        run.Ep = pkpe.add(pkpe.scale(run.E, I[rr.i].val[run.spec.ib].x), pkpe.enc(run.nu, run.xi));
        run.out.x = F.neg(run.nu);
    });
    std::vector<std::vector<mpz_class>> recB(n);
    for (size_t i = 0; i < n; i++)
        for (const Item::Run& run : I[i].runs)
            if (run.spec.A == pe) recB[i].push_back(run.Ep);
    Round rb = timed(Op::Network, [&] { return c.post(id + ".B", recB, n); });
    for (size_t i = 0; i < n; i++) { count(recB[i]); count(c.peer_values(rb, i)); }
    for (size_t i = 0; i < n; i++) {
        const std::vector<mpz_class>& th = c.peer_values(rb, i);
        if (th.size() != runs_of(I[i], me)) throw Fault(pe, std::string("prep round B: malformed ") + item_name(I[i].kind) + " record", rb.ids[pe][i]);
        size_t at = 0;
        for (Item::Run& run : I[i].runs)
            if (run.spec.A == me) run.Ep = th[at++];
    }
    // as S_A: my share is the decryption mod p
    step(Op::MtA, runs_A_me, [&](RunRef rr) {
        Item::Run& run = I[rr.i].runs[rr.r];
        run.out.x = F.mod(c.pal_key.dec_signed(run.Ep));
    });
    if (stats && c.ch) stats->sent += c.ch->stats.bytes_sent - sent_before;

    for (Item& it : I) {
        auto run_out = [&](size_t r) -> const CShared& { return it.runs[r].out; };
        switch (it.kind) {
            case ItemKind::Triple: {
                Triple t;
                t.a = it.val[0];
                t.b = it.val[1];
                t.c = add(c, add(c, it.val[2], run_out(0)), run_out(1));   // gamma = psi + q(A=0) + q(A=1)
                out.triples.push_back(t);
                break;
            }
            case ItemKind::WriteMask: out.wmasks.push_back({run_out(0), run_out(1)}); break;
            case ItemKind::SetupMask: out.smasks.push_back(run_out(0)); break;
            case ItemKind::Zeta: out.zetas.push_back(it.val[0]); break;
        }
    }
    return out;
}

// Makes nt triples, nw write masks, ns setup masks and nz values zeta in three rounds.
inline PrepBatch gen_prep_batch(Party& c, size_t nt, size_t nw, size_t ns, size_t nz, PrepStats* stats = nullptr) {
    if (c.semi_honest) return gen_prep_batch_semi_honest(c, nt, nw, ns, nz, stats);
    const int me = c.me, pe = c.peer();
    const ZkSizes& Z = c.Z;
    const Field& F = c.F();
    const PaillierPub& pkme = c.pal[me];
    const PaillierPub& pkpe = c.pal[pe];
    if (!mta_modulus_ok(Z, pkme.N) || !mta_modulus_ok(Z, pkpe.N)) throw std::runtime_error("Paillier modulus too small for MtA");
    const RpVerifier rv = c.rp_verifier();
    const uint64_t sent_before = c.ch ? c.ch->stats.bytes_sent : 0;

    std::vector<Item> I;
    for (size_t i = 0; i < nt; i++) I.push_back({ItemKind::Triple, {}, {}, {}, {}, {}});
    for (size_t i = 0; i < nw; i++) I.push_back({ItemKind::WriteMask, {}, {}, {}, {}, {}});
    for (size_t i = 0; i < ns; i++) I.push_back({ItemKind::SetupMask, {}, {}, {}, {}, {}});
    for (size_t i = 0; i < nz; i++) I.push_back({ItemKind::Zeta, {}, {}, {}, {}, {}});
    const size_t n = I.size();
    PrepBatch out;
    if (n == 0) return out;
    // A setup mask has one MtA run, so S0 and S1 take turns as S_A to balance the work.
    size_t smask_no = 0;
    for (Item& it : I)
        for (RunSpec s : item_runs(it.kind)) {
            if (it.kind == ItemKind::SetupMask) s.A = static_cast<int>(smask_no++ % 2);
            it.runs.push_back({s, 0, 0, 0, 0, 0, 0, 0, 0, {}, CShared{}});
        }
    const std::string id = c.fresh_id("prep");
    auto run_ctx = [&](size_t i, size_t r) { return id + ".i" + std::to_string(i) + ".run" + std::to_string(r); };

    // Index lists, so that each step loops over exactly the items or runs it needs.
    std::vector<size_t> triples, masks, zetas;
    for (size_t i = 0; i < n; i++)
        (I[i].kind == ItemKind::Triple ? triples : I[i].kind == ItemKind::Zeta ? zetas : masks).push_back(i);
    struct RunRef { size_t i, r; };
    std::vector<RunRef> runs_A_me, runs_A_peer;   // runs where I am S_A / where the peer is S_A
    for (size_t i = 0; i < n; i++)
        for (size_t r = 0; r < I[i].runs.size(); r++) (I[i].runs[r].spec.A == me ? runs_A_me : runs_A_peer).push_back({i, r});
    // Every item has at most one run per S_A, so a step over runs touches each item once
    // (the checks below write err[item] from parallel threads).
    for (const Item& it : I)
        if (runs_of(it, 0) > 1 || runs_of(it, 1) > 1) throw std::logic_error("gen_prep_batch: two MtA runs with the same S_A in one item");

    // step(op, list, body): runs body(x) for every x in list on all cores, and adds the
    // wall-clock time to op.
    auto step = [&](Op op, const auto& list, auto body) {
        const auto t0 = std::chrono::steady_clock::now();
        parallel_for(list.size(), [&](size_t k) { body(list[k]); });
        if (stats) stats->secs[static_cast<int>(op)] += std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    };
    // The same for a step that checks the peer's proofs: also counted in check_secs.
    auto check_step = [&](Op op, const auto& list, auto body) {
        const auto t0 = std::chrono::steady_clock::now();
        parallel_for(list.size(), [&](size_t k) { body(list[k]); });
        if (stats) {
            const double d = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
            stats->secs[static_cast<int>(op)] += d;
            stats->check_secs[static_cast<int>(op)] += d;
        }
    };
    // Same for work done once on the main thread (group checks, the network).
    auto timed = [&](Op op, auto body) {
        const auto t0 = std::chrono::steady_clock::now();
        auto r = body();
        if (stats) stats->secs[static_cast<int>(op)] += std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
        return r;
    };
    // Throws the first error found by a check step (in item order, so both runs agree).
    auto throw_first = [&](const std::vector<std::string>& err, const Round& rd) {
        for (size_t i = 0; i < n; i++)
            if (!err[i].empty()) throw Fault(pe, err[i], rd.ids[pe][i]);
    };

    // Byte count (for the report only): adds the size of v[from, from + len) to op.
    auto count = [&](Op op, const std::vector<mpz_class>& v, size_t from, size_t len) {
        if (!stats) return;
        uint64_t b = 0;
        for (size_t k = from; k < from + len && k < v.size(); k++) b += wire_size(v[k]);
        stats->bytes[static_cast<int>(op)] += b;
    };
    // The parts of an item's round-A record: commitments, local proofs, then (E, pi^enc) per run.
    auto count_A = [&](const Item& it, const std::vector<mpz_class>& v) {
        const size_t nv = it.val.size(), lp = local_proof_len(c, it.kind);
        count(Op::Commit, v, 0, nv);
        if (it.kind == ItemKind::Triple) count(Op::ProofProd, v, nv, lp);
        else if (it.kind == ItemKind::Zeta) count(Op::ProofPok, v, nv, lp);
        else { count(Op::ProofPow, v, nv, lp - 5); count(Op::ProofProd, v, nv + lp - 5, 5); }
        for (size_t at = nv + lp; at < v.size(); at += 1 + kEncProofLen) { count(Op::MtA, v, at, 1); count(Op::ProofEnc, v, at + 1, kEncProofLen); }
    };

    // ================= Round A: my values, local proofs, and E + pi^enc as S_A =================
    // Local values. Triple: alpha, beta, psi = alpha beta. Mask: m, m^e, (m^e)^-1 with e = d for a
    // write mask (m, t, n) and e = 2^lambda for a setup mask (m, u, u^-1). Zeta: one random value.
    step(Op::TripleLocal, triples, [&](size_t i) {
        std::vector<mpz_class> x = {F.rand(), F.rand(), 0};
        x[2] = F.mul(x[0], x[1]);
        if (c.cheat("triple.psi")) x[2] = F.add(x[2], 1);                 // test hook
        I[i].val.resize(3);
        for (int k = 0; k < 3; k++) I[i].val[k].x = x[k];
    });
    step(Op::MaskLocal, masks, [&](size_t i) {
        const bool write = I[i].kind == ItemKind::WriteMask;
        std::vector<mpz_class> x(3);
        x[0] = F.rand_nonzero();
        x[1] = F.pow(x[0], pow_exponent(c, I[i].kind));
        if (!write && c.cheat("mask.pow")) x[1] = F.add(x[1], 1);         // test hook (setup mask)
        x[2] = F.inv(x[1]);
        if (write && c.cheat("mask.pow")) x[2] = F.add(x[2], 1);          // test hook (write mask)
        I[i].val.resize(3);
        for (int k = 0; k < 3; k++) I[i].val[k].x = x[k];
    });
    std::vector<size_t> all(n);
    for (size_t i = 0; i < n; i++) all[i] = i;
    step(Op::Commit, all, [&](size_t i) {
        Item& it = I[i];
        if (it.kind == ItemKind::Zeta) { it.val.resize(1); it.val[0].x = F.rand(); }
        for (CShared& v : it.val) {
            v.rho = F.rand();
            v.C[me] = c.ped.commit(v.x, v.rho);
        }
    });
    // pi^prod. Triple: psi = alpha * beta, i.e. C_psi = C_beta^alpha h^s with s = rho_psi - alpha rho_beta.
    // Mask: value 2 times value 1 is 1, i.e. C_1^x2 h^s = g = Com(1; 0) with s = -x2 rho_1; this
    // also shows that the mask factor is not 0.
    std::vector<size_t> prod_items = triples;
    prod_items.insert(prod_items.end(), masks.begin(), masks.end());
    step(Op::ProofProd, prod_items, [&](size_t i) {
        Item& it = I[i];
        const CShared* v = it.val.data();
        const std::string ctx = item_ctx(id, i, me) + ".prod";
        ProductProof p = it.kind == ItemKind::Triple
            ? prove_product(c, ctx, me, v[0].C[me], v[1].C[me], v[2].C[me], v[0].x, v[0].rho, F.sub(v[2].rho, F.mul(v[0].x, v[1].rho)))
            : prove_product(c, ctx, me, v[2].C[me], v[1].C[me], c.P.g, v[2].x, v[2].rho, F.neg(F.mul(v[2].x, v[1].rho)));
        it.pf_prod = {p.T1, p.T2, p.za, p.zr, p.zs};
    });
    // pi^pow: value 1 is value 0 to the power e.
    step(Op::ProofPow, masks, [&](size_t i) {
        Item& it = I[i];
        const CShared* v = it.val.data();
        it.pf_pow = flatten(prove_power(c, item_ctx(id, i, me) + ".pow", me, pow_exponent(c, it.kind), v[0].C[me], v[0].x,
                                        v[0].rho, v[1].C[me], v[1].rho));
    });
    // proof of knowledge of zeta_b
    step(Op::ProofPok, zetas, [&](size_t i) {
        CShared& v = I[i].val[0];
        OpeningProof p = prove_opening(c, item_ctx(id, i, me) + ".pok", me, v.C[me], v.x, v.rho);
        if (c.cheat("zeta.pok")) p.z1 = F.add(p.z1, 1);                    // test hook
        I[i].pf_pok = {p.T, p.z1, p.z2};
    });
    // MtA as S_A: E = Enc_me(a_A; eta).
    // Test hooks: mta.E encrypts a + 1 (does not match the commitment); mta.big encrypts
    // a + p 2^(ell+slack) (matches mod p, but is far too large).
    step(Op::MtA, runs_A_me, [&](RunRef rr) {
        Item::Run& run = I[rr.i].runs[rr.r];
        run.a_used = I[rr.i].val[run.spec.ia].x;
        if (c.cheat("mta.E")) run.a_used = F.add(run.a_used, 1);
        if (c.cheat("mta.big")) run.a_used += c.P.p() * pow2k(Z.ell + Z.slack);
        run.eta = pkme.rand_r();
        run.E = c.pal_key.enc(run.a_used, run.eta);
    });
    step(Op::ProofEnc, runs_A_me, [&](RunRef rr) {
        Item::Run& run = I[rr.i].runs[rr.r];
        const CShared& a = I[rr.i].val[run.spec.ia];
        run.pf = flatten(prove_enc(Z, c.ped, F, c.pal_key, c.rp[pe], run.E, a.C[me], run.a_used, run.eta, a.rho, Z.ell,
                                   run_ctx(rr.i, rr.r) + ".enc", me));
    });
    // Record per item: my commitments, local proofs (pow before prod), then E + pi^enc per run where I am S_A.
    std::vector<std::vector<mpz_class>> recA(n);
    for (size_t i = 0; i < n; i++) {
        const Item& it = I[i];
        std::vector<mpz_class>& rec = recA[i];
        for (const CShared& v : it.val) rec.push_back(v.C[me]);
        for (const std::vector<mpz_class>* p : {&it.pf_pow, &it.pf_prod, &it.pf_pok}) rec.insert(rec.end(), p->begin(), p->end());
        for (const Item::Run& run : it.runs)
            if (run.spec.A == me) {
                rec.push_back(run.E);
                rec.insert(rec.end(), run.pf.begin(), run.pf.end());
            }
    }
    Round ra = timed(Op::Network, [&] { return c.post(id + ".A", recA, n); });
    for (size_t i = 0; i < n; i++) { count_A(I[i], recA[i]); count_A(I[i], c.peer_values(ra, i)); }

    // ---- check round A of the peer ----
    std::vector<mpz_class> allC;
    for (size_t i = 0; i < n; i++) {
        Item& it = I[i];
        const std::vector<mpz_class>& th = c.peer_values(ra, i);
        const size_t want = it.val.size() + local_proof_len(c, it.kind) + runs_of(it, pe) * (1 + kEncProofLen);
        if (th.size() != want) throw Fault(pe, std::string("prep round A: malformed ") + item_name(it.kind) + " record", ra.ids[pe][i]);
        for (size_t k = 0; k < it.val.size(); k++) {
            it.val[k].C[pe] = th[k];
            allC.push_back(th[k]);
        }
    }
    timed(Op::Commit, [&] { check_peer_commitments(c, allC, ra.first(pe), id + ".A"); return 0; });
    std::vector<std::string> err(n);
    auto peer_local = [&](size_t i) {   // the peer's local proof of item i
        const std::vector<mpz_class>& th = c.peer_values(ra, i);
        const size_t nv = I[i].val.size();
        return std::vector<mpz_class>(th.begin() + static_cast<long>(nv), th.begin() + static_cast<long>(nv + local_proof_len(c, I[i].kind)));
    };
    check_step(Op::ProofProd, triples, [&](size_t i) {
        const CShared* v = I[i].val.data();
        if (!verify_product(c, item_ctx(id, i, pe) + ".prod", pe, v[0].C[pe], v[1].C[pe], v[2].C[pe], product_at(peer_local(i), 0)))
            err[i] = "invalid proof pi^prod for psi";
    });
    // pi^pow and pi^prod of the masks; the Bulletproofs are checked in one batch, and one by
    // one only if the batch fails.
    {
        const auto t0 = std::chrono::steady_clock::now();
        std::vector<PowerProof> pw(n);
        std::vector<BpBatch> part(masks.size());
        std::vector<char> parsed(n, 0);
        parallel_for(masks.size(), [&](size_t k) {
            const size_t i = masks[k];
            const Item& it = I[i];
            const CShared* v = it.val.data();
            ProductProof pr;
            const std::string ctx = item_ctx(id, i, pe);
            if (!parse_power_and_product(peer_local(i), pow_exponent(c, it.kind), pw[i], pr) ||
                !verify_product(c, ctx + ".prod", pe, v[2].C[pe], v[1].C[pe], c.P.g, pr) ||
                !verify_power_add(c, ctx + ".pow", pe, pow_exponent(c, it.kind), v[0].C[pe], v[1].C[pe], pw[i], F.rand_nonzero(), part[k])) {
                err[i] = std::string("invalid pi^pow / pi^prod for a ") + item_name(it.kind);
                return;
            }
            parsed[i] = 1;
        });
        BpBatch all;
        for (size_t k = 0; k < masks.size(); k++)
            if (parsed[masks[k]]) all.merge(part[k], F);
        if (!bp_batch_check(c, all)) {   // someone's proof is wrong: find it, one by one
            std::vector<char> found(masks.size(), 0);
            parallel_for(masks.size(), [&](size_t k) {
                const size_t i = masks[k];
                if (!parsed[i]) return;
                const Item& it = I[i];
                if (!verify_power(c, item_ctx(id, i, pe) + ".pow", pe, pow_exponent(c, it.kind), it.val[0].C[pe], it.val[1].C[pe], pw[i])) {
                    err[i] = std::string("invalid pi^pow / pi^prod for a ") + item_name(it.kind);
                    found[k] = 1;
                }
            });
            // cannot happen (the batch is a product of the single checks), but never go on silently
            if (std::none_of(found.begin(), found.end(), [](char f) { return f != 0; }))
                throw std::logic_error("pi^pow: the batch check failed but every single proof passed");
        }
        if (stats) {
            const double d = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
            stats->secs[static_cast<int>(Op::ProofPow)] += d;
            stats->check_secs[static_cast<int>(Op::ProofPow)] += d;
        }
    }
    check_step(Op::ProofPok, zetas, [&](size_t i) {
        const std::vector<mpz_class> pf = peer_local(i);
        if (!verify_opening(c, item_ctx(id, i, pe) + ".pok", pe, I[i].val[0].C[pe], {pf[0], pf[1], pf[2]}))
            err[i] = "invalid proof of knowledge for zeta";
    });
    throw_first(err, ra);
    // pi^enc of the peer: its E encrypts the value in its commitment, and that value is small
    auto enc_at = [&](size_t i, size_t r) {   // position of E for run r in the peer's round-A record
        size_t at = I[i].val.size() + local_proof_len(c, I[i].kind);
        for (size_t q = 0; q < r; q++) at += (I[i].runs[q].spec.A == pe) * (1 + kEncProofLen);
        return at;
    };
    check_step(Op::ProofEnc, runs_A_peer, [&](RunRef rr) {
        Item::Run& run = I[rr.i].runs[rr.r];
        const std::vector<mpz_class>& th = c.peer_values(ra, rr.i);
        const size_t at = enc_at(rr.i, rr.r);
        run.E = th[at];
        EncProof ep;
        if (!parse_enc(th, at + 1, ep) ||
            !verify_enc(Z, c.ped, F, pkpe, rv, run.E, I[rr.i].val[run.spec.ia].C[pe], ep, Z.ell, run_ctx(rr.i, rr.r) + ".enc", pe))
            err[rr.i] = "MtA: invalid proof pi^enc for E";
    });
    throw_first(err, ra);

    // ================= Round B: as S_B, E' + Com(q_B) + pi^aff =================
    step(Op::MtA, runs_A_peer, [&](RunRef rr) {
        Item::Run& run = I[rr.i].runs[rr.r];
        const CShared& b = I[rr.i].val[run.spec.ib];
        run.nu = rand_below(pow2k(Z.nu));
        if (c.cheat("mta.nu")) run.nu = pow2k(Z.nu + Z.slack + 1);                 // test hook: far too large
        run.b_used = c.cheat("mta.Ep") ? F.add(b.x, 1) : b.x;                        // test hook
        run.xi = pkpe.rand_r();
        run.Ep = pkpe.add(pkpe.scale(run.E, run.b_used), pkpe.enc(run.nu, run.xi));
    });
    step(Op::Commit, runs_A_peer, [&](RunRef rr) {
        Item::Run& run = I[rr.i].runs[rr.r];
        run.out.x = F.neg(run.nu);                                                   // my share as S_B: q_B = -nu
        run.out.rho = F.rand();
        run.out.C[me] = c.ped.commit(run.out.x, run.out.rho);
    });
    step(Op::ProofAff, runs_A_peer, [&](RunRef rr) {
        Item::Run& run = I[rr.i].runs[rr.r];
        const CShared& b = I[rr.i].val[run.spec.ib];
        run.pf = flatten(prove_aff(Z, c.ped, F, pkpe, c.rp[pe], run.E, run.Ep, b.C[me], run.out.C[me], run.b_used, run.nu,
                                   run.xi, b.rho, run.out.rho, run_ctx(rr.i, rr.r) + ".aff", me));
    });
    std::vector<std::vector<mpz_class>> recB(n);
    for (size_t i = 0; i < n; i++)
        for (const Item::Run& run : I[i].runs)
            if (run.spec.A == pe) {
                recB[i].push_back(run.Ep);
                recB[i].push_back(run.out.C[me]);
                recB[i].insert(recB[i].end(), run.pf.begin(), run.pf.end());
            }
    Round rb = timed(Op::Network, [&] { return c.post(id + ".B", recB, n); });
    for (size_t i = 0; i < n; i++)   // per run: E', Com(q_B), pi^aff
        for (const std::vector<mpz_class>* v : {static_cast<const std::vector<mpz_class>*>(&recB[i]), &c.peer_values(rb, i)})
            for (size_t at = 0; at < v->size(); at += 2 + kAffProofLen) {
                count(Op::MtA, *v, at, 1); count(Op::Commit, *v, at + 1, 1); count(Op::ProofAff, *v, at + 2, kAffProofLen);
            }

    // ---- check round B of the peer ----
    allC.clear();
    for (size_t i = 0; i < n; i++) {
        const std::vector<mpz_class>& th = c.peer_values(rb, i);
        if (th.size() != runs_of(I[i], me) * (2 + kAffProofLen))
            throw Fault(pe, std::string("prep round B: malformed ") + item_name(I[i].kind) + " record", rb.ids[pe][i]);
        size_t at = 0;
        for (Item::Run& run : I[i].runs)
            if (run.spec.A == me) {
                run.Ep = th[at];
                run.out.C[pe] = th[at + 1];                                          // Com(q_B) of the peer
                allC.push_back(th[at + 1]);
                at += 2 + kAffProofLen;
            }
    }
    timed(Op::Commit, [&] { check_peer_commitments(c, allC, rb.first(pe), id + ".B"); return 0; });
    auto aff_at = [&](size_t i, size_t r) {
        size_t at = 0;
        for (size_t q = 0; q < r; q++) at += (I[i].runs[q].spec.A == me) * (2 + kAffProofLen);
        return at;
    };
    check_step(Op::ProofAff, runs_A_me, [&](RunRef rr) {
        Item::Run& run = I[rr.i].runs[rr.r];
        AffProof ap;
        // E' = E^b (1+N)^nu xi^N for the b the peer committed to, Com(q_B) holds -nu, both small
        if (!parse_aff(c.peer_values(rb, rr.i), aff_at(rr.i, rr.r) + 2, ap) ||
            !verify_aff(Z, c.ped, F, c.pal_key, rv, run.E, run.Ep, I[rr.i].val[run.spec.ib].C[pe], run.out.C[pe], ap,
                        run_ctx(rr.i, rr.r) + ".aff", pe))
            err[rr.i] = "MtA: invalid proof pi^aff for E'";
    });
    throw_first(err, rb);

    // ================= Round C: as S_A, decrypt, Com(q_A) + pi^dec =================
    step(Op::MtA, runs_A_me, [&](RunRef rr) {
        Item::Run& run = I[rr.i].runs[rr.r];
        run.chi = c.pal_key.dec_signed(run.Ep);
    });
    step(Op::Commit, runs_A_me, [&](RunRef rr) {
        Item::Run& run = I[rr.i].runs[rr.r];
        run.out.x = F.mod(c.cheat("mta.dec") ? run.chi + 1 : run.chi);              // my share as S_A: q_A = chi mod p
        run.out.rho = F.rand();
        run.out.C[me] = c.ped.commit(run.out.x, run.out.rho);
    });
    step(Op::ProofDec, runs_A_me, [&](RunRef rr) {
        Item::Run& run = I[rr.i].runs[rr.r];
        if (c.cheat("mta.dec")) {
            // test hook: try to prove the wrong share chi + 1 (the proof cannot verify)
            mpz_class m = run.chi % pkme.N;
            if (m < 0) m += pkme.N;
            run.pf = flatten(prove_enc(Z, c.ped, F, c.pal_key, c.rp[pe], run.Ep, run.out.C[me], run.chi + 1,
                                       c.pal_key.randomness(run.Ep, m), run.out.rho, Z.chi, run_ctx(rr.i, rr.r) + ".dec", me));
        } else {
            run.pf = flatten(prove_dec(Z, c.ped, F, c.pal_key, c.rp[pe], run.Ep, run.out.C[me], run.chi, run.out.rho,
                                       run_ctx(rr.i, rr.r), me));
        }
    });
    std::vector<std::vector<mpz_class>> recC(n);
    for (size_t i = 0; i < n; i++)
        for (const Item::Run& run : I[i].runs)
            if (run.spec.A == me) {
                recC[i].push_back(run.out.C[me]);
                recC[i].insert(recC[i].end(), run.pf.begin(), run.pf.end());
            }
    Round rc = timed(Op::Network, [&] { return c.post(id + ".C", recC, n); });
    for (size_t i = 0; i < n; i++)   // per run: Com(q_A), pi^dec
        for (const std::vector<mpz_class>* v : {static_cast<const std::vector<mpz_class>*>(&recC[i]), &c.peer_values(rc, i)})
            for (size_t at = 0; at < v->size(); at += 1 + kEncProofLen) { count(Op::Commit, *v, at, 1); count(Op::ProofDec, *v, at + 1, kEncProofLen); }

    // ---- check round C of the peer ----
    allC.clear();
    for (size_t i = 0; i < n; i++) {
        const std::vector<mpz_class>& th = c.peer_values(rc, i);
        if (th.size() != runs_of(I[i], pe) * (1 + kEncProofLen))
            throw Fault(pe, std::string("prep round C: malformed ") + item_name(I[i].kind) + " record", rc.ids[pe][i]);
        size_t at = 0;
        for (Item::Run& run : I[i].runs)
            if (run.spec.A == pe) {
                run.out.C[pe] = th[at];                                              // Com(q_A) of the peer
                allC.push_back(th[at]);
                at += 1 + kEncProofLen;
            }
    }
    timed(Op::Commit, [&] { check_peer_commitments(c, allC, rc.first(pe), id + ".C"); return 0; });
    auto dec_at = [&](size_t i, size_t r) {
        size_t at = 0;
        for (size_t q = 0; q < r; q++) at += (I[i].runs[q].spec.A == pe) * (1 + kEncProofLen);
        return at;
    };
    check_step(Op::ProofDec, runs_A_peer, [&](RunRef rr) {
        Item::Run& run = I[rr.i].runs[rr.r];
        EncProof dp;
        // Com(q_A) holds chi mod p for the chi that E' really encrypts
        if (!parse_enc(c.peer_values(rc, rr.i), dec_at(rr.i, rr.r) + 1, dp) ||
            !verify_dec(Z, c.ped, F, pkpe, rv, run.Ep, run.out.C[pe], dp, run_ctx(rr.i, rr.r), pe))
            err[rr.i] = "MtA: invalid proof pi^dec for S_A's share";
    });
    throw_first(err, rc);
    if (stats && c.ch) stats->sent += c.ch->stats.bytes_sent - sent_before;

    // ================= assemble =================
    for (Item& it : I) {
        auto run_out = [&](size_t r) -> const CShared& { return it.runs[r].out; };
        switch (it.kind) {
            case ItemKind::Triple: {
                Triple t;
                t.a = it.val[0];
                t.b = it.val[1];
                t.c = add(c, add(c, it.val[2], run_out(0)), run_out(1));   // gamma = psi + q(A=0) + q(A=1)
                out.triples.push_back(t);
                break;
            }
            case ItemKind::WriteMask: out.wmasks.push_back({run_out(0), run_out(1)}); break;
            case ItemKind::SetupMask: out.smasks.push_back(run_out(0)); break;
            case ItemKind::Zeta: out.zetas.push_back(it.val[0]); break;
        }
    }
    return out;
}

// n random values, each with a proof of knowledge of its opening, in one round.
// Used once at init for the PRF key shares K_b. The proof stops a server from
// choosing its commitment as a function of the other server's commitment.
inline std::vector<CShared> random_with_pok(Party& c, size_t n, const std::string& what) {
    std::vector<CShared> out(n);
    if (n == 0) return out;
    const std::string id = c.fresh_id(what);
    std::vector<mpz_class> mine(4 * n);
    parallel_for(n, [&](size_t i) {
        CShared& z = out[i];
        z.x = c.F().rand();
        z.rho = c.F().rand();
        z.C[c.me] = c.ped.commit(z.x, z.rho);
        OpeningProof pf = prove_opening(c, id + "." + std::to_string(i), c.me, z.C[c.me], z.x, z.rho);
        if (c.cheat(what + ".pok")) pf.z1 = c.F().add(pf.z1, 1);   // test hook
        mine[4 * i] = z.C[c.me]; mine[4 * i + 1] = pf.T; mine[4 * i + 2] = pf.z1; mine[4 * i + 3] = pf.z2;
    });
    Round r = c.post1(id + ".pok", mine);
    const long rec = r.first(c.peer());
    const std::vector<mpz_class>& th = c.peer_values(r);
    if (th.size() != 4 * n) throw Fault(c.peer(), what + ": malformed record", rec);
    std::vector<mpz_class> Cs(n);
    for (size_t i = 0; i < n; i++) Cs[i] = th[4 * i];
    check_peer_commitments(c, Cs, rec, id);
    std::vector<char> bad(n, 0);
    parallel_for(n, [&](size_t i) {
        bad[i] = !verify_opening(c, id + "." + std::to_string(i), c.peer(), th[4 * i], {th[4 * i + 1], th[4 * i + 2], th[4 * i + 3]});
    });
    for (size_t i = 0; i < n; i++)
        if (bad[i]) throw Fault(c.peer(), what + ": invalid proof of knowledge", rec);
    for (size_t i = 0; i < n; i++) out[i].C[c.peer()] = Cs[i];
    return out;
}

}  // namespace parry
