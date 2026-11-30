// sigma.h: proofs over Pedersen commitments: openings (Okamoto), products
// (Cramer-Damgard) and powers (pi^pow, a Bulletproof of the square-and-multiply chain).
// Every proof is bound to the prover and a context string.
#pragma once
#include "zk/bulletproof.h"
#include <map>

namespace parry {

constexpr unsigned kChallengeBits = 256;

// ---------------- Opening proof ----------------
struct OpeningProof { mpz_class T, z1, z2; };

inline OpeningProof prove_opening(const Party& c, const std::string& ctx, int prover, const mpz_class& C,
                                  const mpz_class& x, const mpz_class& r) {
    mpz_class u = c.F().rand(), v = c.F().rand();
    OpeningProof pf;
    pf.T = c.ped.commit(u, v);
    Transcript t("opening");
    t.put_str(ctx); t.put("prover", prover); t.put("C", C); t.put("T", pf.T);
    mpz_class e = t.challenge_bits("e", kChallengeBits);
    pf.z1 = c.F().add(u, e * x);
    pf.z2 = c.F().add(v, e * r);
    return pf;
}

// Responses must be canonical (in [0, p)), and first messages T must be points of G
// (canonical encoding, on the curve), so every valid proof has one encoding.
// Statement elements are checked by the caller.
inline bool canonical(const Party& c, const mpz_class& z) { return z >= 0 && z < c.P.p(); }

inline bool verify_opening(const Party& c, const std::string& ctx, int prover, const mpz_class& C, const OpeningProof& pf) {
    if (!c.ped.in_group(pf.T) || !canonical(c, pf.z1) || !canonical(c, pf.z2)) return false;
    Transcript t("opening");
    t.put_str(ctx); t.put("prover", prover); t.put("C", C); t.put("T", pf.T);
    mpz_class e = t.challenge_bits("e", kChallengeBits);
    return c.ped.commit(pf.z1, pf.z2) == c.ped.mul(pf.T, c.ped.pow(C, e));
}

// ---------------- Product proof ----------------
struct ProductProof { mpz_class T1, T2, za, zr, zs; };

// Witness: a, ra with A = g^a h^ra, and s with C = B^a h^s.
inline ProductProof prove_product(const Party& c, const std::string& ctx, int prover, const mpz_class& A,
                                  const mpz_class& B, const mpz_class& C, const mpz_class& a,
                                  const mpz_class& ra, const mpz_class& s) {
    mpz_class u = c.F().rand(), v = c.F().rand(), w = c.F().rand();
    ProductProof pf;
    pf.T1 = c.ped.commit(u, v);
    pf.T2 = c.ped.mul(c.ped.pow(B, u), c.ped.h_pow(w));
    Transcript t("product");
    t.put_str(ctx); t.put("prover", prover);
    t.put("A", A); t.put("B", B); t.put("C", C); t.put("T1", pf.T1); t.put("T2", pf.T2);
    mpz_class e = t.challenge_bits("e", kChallengeBits);
    pf.za = c.F().add(u, e * a);
    pf.zr = c.F().add(v, e * ra);
    pf.zs = c.F().add(w, e * s);
    return pf;
}

inline mpz_class product_challenge(const std::string& ctx, int prover, const mpz_class& A, const mpz_class& B,
                                   const mpz_class& C, const mpz_class& T1, const mpz_class& T2) {
    Transcript t("product");
    t.put_str(ctx); t.put("prover", prover);
    t.put("A", A); t.put("B", B); t.put("C", C); t.put("T1", T1); t.put("T2", T2);
    return t.challenge_bits("e", kChallengeBits);
}

// Checks  g^za h^zr = T1 * A^e  and  B^za h^zs = T2 * C^e.
// The second check is computed as B^za * C^(p-e) * h^zs in one pass (Shamir's trick);
// B and C are in G (checked by the caller), so exponents work mod p.
inline bool verify_product(const Party& c, const std::string& ctx, int prover, const mpz_class& A,
                           const mpz_class& B, const mpz_class& C, const ProductProof& pf) {
    if (!c.ped.in_group(pf.T1) || !c.ped.in_group(pf.T2) || !canonical(c, pf.za) ||
        !canonical(c, pf.zr) || !canonical(c, pf.zs))
        return false;
    mpz_class e = product_challenge(ctx, prover, A, B, C, pf.T1, pf.T2);
    bool ok1 = c.ped.commit(pf.za, pf.zr) == c.ped.mul(pf.T1, c.ped.pow(A, e));
    bool ok2 = c.ped.mul(c.ped.pow2(B, pf.za, C, c.F().neg(e)), c.ped.h_pow(pf.zs)) == pf.T2;
    return ok1 && ok2;
}

// ---------------- Power proof ----------------
// pi^pow: "Cy commits to x^e". A sliding-window chain (window 4) for e, one multiplication
// gate per step, proven with one Bulletproof; the intermediate powers stay hidden.
// d: 311 steps (31 proof values); 2^128: 128 steps (27 values).
struct PowStep { uint32_t l, r; };   // w_k = w_l * w_r (indices into w_0 ... w_n)

inline std::vector<PowStep> power_chain(const mpz_class& e) {
    if (e < 2) throw std::invalid_argument("power proof needs e >= 2");
    constexpr unsigned kWindow = 4;
    const long top = static_cast<long>(bitlen(e)) - 1;
    auto bit = [&](long i) { return mpz_tstbit(e.get_mpz_t(), static_cast<mp_bitcnt_t>(i)) != 0; };
    // the windows, from the top: (value of the window, number of bits), and zero bits between them
    struct Win { unsigned val, len; long zeros_before; };
    std::vector<Win> wins;
    long i = top, zeros = 0;
    unsigned max_odd = 1;
    while (i >= 0) {
        if (!bit(i)) { zeros++; i--; continue; }
        long j = std::max<long>(i - static_cast<long>(kWindow) + 1, 0);
        while (!bit(j)) j++;                           // the window ends on a one
        unsigned val = 0;
        for (long q = i; q >= j; q--) val = 2 * val + (bit(q) ? 1u : 0u);
        wins.push_back({val, static_cast<unsigned>(i - j + 1), zeros});
        max_odd = std::max(max_odd, val);
        zeros = 0;
        i = j - 1;
    }
    std::vector<PowStep> st;
    uint32_t next = 1;                                 // index of the next new value
    std::vector<uint32_t> odd(max_odd + 1, 0);        // odd[v] = index of x^v
    odd[1] = 0;
    if (max_odd > 1) {
        const uint32_t sq = next++;
        st.push_back({0, 0});                          // x^2
        for (unsigned v = 3; v <= max_odd; v += 2) { odd[v] = next++; st.push_back({odd[v - 2], sq}); }
    }
    uint32_t acc = odd[wins[0].val];
    for (size_t k = 1; k < wins.size(); k++) {
        for (long z = 0; z < wins[k].zeros_before + static_cast<long>(wins[k].len); z++) { st.push_back({acc, acc}); acc = next++; }
        st.push_back({acc, odd[wins[k].val]});
        acc = next++;
    }
    for (long z = 0; z < zeros; z++) { st.push_back({acc, acc}); acc = next++; }   // trailing zero bits
    return st;
}

// The statement for a Bulletproof (bulletproof.h): the chain as a circuit with one
// multiplication gate per step, a_L[k] * a_R[k] = a_O[k] = w_(k+1), and linear
// constraints that wire each input to x (= v_0) or to an earlier output, and the last
// output to y (= v_1). Gates are padded with zeros to a power of two (311 -> 512).
inline size_t power_gates(size_t steps) {
    size_t n = 1;
    while (n < steps) n *= 2;
    return n;
}

inline BpCircuit power_circuit(const Field& F, const mpz_class& e) {
    auto ch = std::make_shared<const std::vector<PowStep>>(power_chain(e));
    BpCircuit C;
    C.name = "pi-pow/window4/" + e.get_str(16);
    C.n = power_gates(ch->size());
    C.m = 2;
    C.used = ch->size();
    const size_t n = C.n;
    C.weights = [ch, n, F](const mpz_class& z) {
        // constraint rows: 2k (left input of gate k), 2k + 1 (right input), 2N (the output y);
        // row q has weight z^(q+1)
        const size_t N = ch->size();
        BpWeights W;
        W.wL.assign(n, 0); W.wR.assign(n, 0); W.wO.assign(n, 0); W.wV.assign(2, 0);
        mpz_class zq = z;   // z^(q+1) for the current row q
        auto wire = [&](uint32_t src, const mpz_class& wt) {   // "... - w_src = 0"
            if (src == 0) W.wV[0] = F.add(W.wV[0], wt);
            else W.wO[src - 1] = F.sub(W.wO[src - 1], wt);
        };
        for (size_t k = 0; k < N; k++) {
            W.wL[k] = zq; wire((*ch)[k].l, zq); zq = F.mul(zq, z);
            W.wR[k] = zq; wire((*ch)[k].r, zq); zq = F.mul(zq, z);
        }
        W.wO[N - 1] = F.add(W.wO[N - 1], zq);   // a_O[N-1] = y
        W.wV[1] = zq;
        return W;
    };
    return C;
}

struct PowerProof { BpProof bp; };

// Proves Cy = Com(x^e; ry) given Cx = Com(x; rx).
inline PowerProof prove_power(const Party& c, const std::string& ctx, int prover, const mpz_class& e,
                              const mpz_class& Cx, const mpz_class& x, const mpz_class& rx,
                              const mpz_class& Cy, const mpz_class& ry) {
    const std::vector<PowStep> ch = power_chain(e);
    const Field& F = c.F();
    const BpCircuit C = power_circuit(F, e);
    std::vector<mpz_class> w(ch.size() + 1), aL(C.n, 0), aR(C.n, 0), aO(C.n, 0);
    w[0] = F.mod(x);
    for (size_t k = 0; k < ch.size(); k++) {
        aL[k] = w[ch[k].l];
        aR[k] = w[ch[k].r];
        w[k + 1] = aO[k] = F.mul(aL[k], aR[k]);
    }
    return {bp_prove(c, ctx, prover, C, {Cx, Cy}, {rx, ry}, aL, aR, aO)};
}

// Cx and Cy must be in G (checked by the caller).
inline bool verify_power(const Party& c, const std::string& ctx, int prover, const mpz_class& e,
                         const mpz_class& Cx, const mpz_class& Cy, const PowerProof& pf) {
    return bp_verify(c, ctx, prover, power_circuit(c.F(), e), {Cx, Cy}, pf.bp);
}

// Adds a power proof's check, raised to rho, to a batch (bulletproof.h, BpBatch).
inline bool verify_power_add(const Party& c, const std::string& ctx, int prover, const mpz_class& e, const mpz_class& Cx,
                             const mpz_class& Cy, const PowerProof& pf, const mpz_class& rho, BpBatch& acc) {
    return bp_verify_add(c, ctx, prover, power_circuit(c.F(), e), {Cx, Cy}, pf.bp, rho, acc);
}

// A power proof and the mask's product proof (n * t = 1), as they come in one record.
inline bool verify_power_and_product(const Party& c, const std::string& ctx_pow, const std::string& ctx_prod, int prover,
                                     const mpz_class& e, const mpz_class& Cx, const mpz_class& Cy, const PowerProof& pf,
                                     const mpz_class& A2, const mpz_class& B2, const mpz_class& C2, const ProductProof& pr) {
    return verify_power(c, ctx_pow, prover, e, Cx, Cy, pf) && verify_product(c, ctx_prod, prover, A2, B2, C2, pr);
}

// Number of values a power proof for e has in a record.
inline size_t power_proof_len(const mpz_class& e) { return bp_proof_len(power_gates(power_chain(e).size())); }

// ---- Encoding proofs as values on the log, and reading them back ----
// Verifiers always read the proof from the signed record, so the record itself is the evidence.
inline std::vector<mpz_class> flatten(const PowerProof& pf) { return bp_flatten(pf.bp); }
inline ProductProof product_at(const std::vector<mpz_class>& v, size_t i) {
    return {v[i], v[i + 1], v[i + 2], v[i + 3], v[i + 4]};
}
// Reads a power proof for exponent e followed by one product proof.
// Returns false if the record has the wrong length.
inline bool parse_power_and_product(const std::vector<mpz_class>& v, const mpz_class& e, PowerProof& pw, ProductProof& pr) {
    const size_t len = power_proof_len(e);
    if (v.size() != len + 5) return false;
    if (!bp_parse(v, 0, power_gates(power_chain(e).size()), pw.bp)) return false;
    pr = product_at(v, len);
    return true;
}

}  // namespace parry
