// bulletproof.h: Bulletproofs for arithmetic circuits (Bunz et al., S&P 2018, sec. 5 with
// the inner-product argument), non-interactive. Used for pi^pow. Every challenge hashes
// the whole statement and all earlier messages. Proofs can be checked in a batch.
#pragma once
#include "net/party.h"
#include <map>
#include <memory>
#include <mutex>

namespace parry {

// ---- Generators ----
struct BpGens { std::vector<mpz_class> g, h; mpz_class u; };

// At least n of each (512 at least), made once per process: one hash to the curve each,
// which is cheap (about 1025 square roots in F_q).
inline std::shared_ptr<const BpGens> bp_gens(const Params& P, size_t n) {
    static std::mutex mu;
    static std::map<const Curve*, std::shared_ptr<const BpGens>> cache;
    std::lock_guard<std::mutex> lk(mu);
    auto it = cache.find(P.E.get());
    if (it != cache.end() && it->second->g.size() >= n) return it->second;
    n = std::max<size_t>(n, 512);   // enough for both power proofs (512 and 128 gates)
    auto G = std::make_shared<BpGens>();
    G->u = P.E->hash_to_curve("parry-bp-v1/u");
    G->g.resize(n);
    G->h.resize(n);
    parallel_for(2 * n, [&](size_t k) {
        const size_t i = k / 2;
        if (k % 2 == 0) G->g[i] = P.E->hash_to_curve("parry-bp-v1/g/" + std::to_string(i));
        else G->h[i] = P.E->hash_to_curve("parry-bp-v1/h/" + std::to_string(i));
    });
#if PARRY_HAVE_FASTCURVE
    if (fast_curve_on()) {   // every thread reads these, so they are checked once for all
        auto fc = fc::fast_curve_for(P.E);
        fc->preload(G->g);
        fc->preload(G->h);
        fc->preload({G->u});
    }
#endif
    cache[P.E.get()] = G;
    return G;
}

// ---- Circuits ----
struct BpWeights {
    std::vector<mpz_class> wL, wR, wO;   // z_Q W_L, z_Q W_R, z_Q W_O (length n)
    std::vector<mpz_class> wV;           // z_Q W_V (length m)
    mpz_class wc = 0;                    // <z_Q, c>
};
struct BpCircuit {
    std::string name;                    // the circuit and its public constants, for Fiat-Shamir
    size_t n = 0, m = 0;                 // gates (a power of two), committed values
    size_t used = 0;                     // gates [used, n) are padding: no constraint uses them (0 = none)
    std::function<BpWeights(const mpz_class& z)> weights;
};

struct BpProof {
    mpz_class AI, AO, S, T1, T3, T4, T5, T6;   // in G
    mpz_class taux, mu, that;                  // in F_p
    std::vector<mpz_class> L, R;               // in G, log2(n) each
    mpz_class a, b;                            // in F_p
};

inline size_t bp_log2(size_t n) {
    size_t k = 0;
    while ((size_t(1) << k) < n) k++;
    if ((size_t(1) << k) != n) throw std::invalid_argument("bulletproof: n must be a power of two");
    return k;
}
inline size_t bp_proof_len(size_t n) { return 13 + 2 * bp_log2(n); }

inline std::vector<mpz_class> bp_flatten(const BpProof& pf) {
    std::vector<mpz_class> v = {pf.AI, pf.AO, pf.S, pf.T1, pf.T3, pf.T4, pf.T5, pf.T6, pf.taux, pf.mu, pf.that};
    v.insert(v.end(), pf.L.begin(), pf.L.end());
    v.insert(v.end(), pf.R.begin(), pf.R.end());
    v.push_back(pf.a);
    v.push_back(pf.b);
    return v;
}
// Reads a proof for n gates from v[at ...]. False if v is too short.
inline bool bp_parse(const std::vector<mpz_class>& v, size_t at, size_t n, BpProof& pf) {
    const size_t k = bp_log2(n);
    if (v.size() < at + bp_proof_len(n)) return false;
    const mpz_class* q = v.data() + at;
    pf.AI = q[0]; pf.AO = q[1]; pf.S = q[2]; pf.T1 = q[3]; pf.T3 = q[4]; pf.T4 = q[5]; pf.T5 = q[6]; pf.T6 = q[7];
    pf.taux = q[8]; pf.mu = q[9]; pf.that = q[10];
    pf.L.assign(q + 11, q + 11 + k);
    pf.R.assign(q + 11 + k, q + 11 + 2 * k);
    pf.a = q[11 + 2 * k];
    pf.b = q[12 + 2 * k];
    return true;
}

namespace bp_detail {

// A challenge in F_p^* (all challenges are inverted somewhere).
inline mpz_class chal(Transcript& t, const Field& F, const std::string& label) { return t.challenge_mod(label, F.p - 1) + 1; }

inline Transcript start(const Party& c, const std::string& ctx, int prover, const BpCircuit& C, const std::vector<mpz_class>& V) {
    Transcript t("bulletproof-ac");
    t.put_str("parry-bp-v1");          // version of the generators and of this encoding
    t.put_str(ctx);
    t.put("prover", prover);
    t.put_str(C.name);
    t.put("n", static_cast<int64_t>(C.n));
    t.put("m", static_cast<int64_t>(C.m));
    t.put("q", c.P.q);   // the curve
    t.put("b", c.P.b);
    t.put("g", c.P.g);
    t.put("h", c.P.h);
    for (const mpz_class& x : V) t.put("V", x);
    return t;
}

inline mpz_class inner(const Field& F, const std::vector<mpz_class>& a, const std::vector<mpz_class>& b, size_t from = 0,
                       size_t len = static_cast<size_t>(-1), size_t bfrom = 0) {
    if (len == static_cast<size_t>(-1)) len = a.size() - from;
    mpz_class s = 0;
    for (size_t i = 0; i < len; i++) s += a[from + i] * b[bfrom + i];
    return F.mod(s);
}

inline std::vector<mpz_class> powers(const Field& F, const mpz_class& y, size_t n) {
    std::vector<mpz_class> v(n);
    if (n) v[0] = 1;
    for (size_t i = 1; i < n; i++) v[i] = F.mul(v[i - 1], y);
    return v;
}

// prod bases[i]^exps[i], exponents reduced mod p (all bases are in G).
inline mpz_class mexp(const Party& c, std::vector<mpz_class> bases, std::vector<mpz_class> exps) {
    std::vector<mpz_class> b, e;
    b.reserve(bases.size());
    e.reserve(exps.size());
    for (size_t i = 0; i < bases.size(); i++) {
        mpz_class x = c.F().mod(exps[i]);
        if (x != 0) { b.push_back(std::move(bases[i])); e.push_back(std::move(x)); }
    }
    return b.empty() ? mpz_class(1) : c.ped.multi_pow(b, e);
}

}  // namespace bp_detail

// Proves the circuit for the witness. V[j] = g^v[j] h^gamma[j] must hold (v is implied by
// the wires through the constraints and is not needed here).
inline BpProof bp_prove(const Party& c, const std::string& ctx, int prover, const BpCircuit& C, const std::vector<mpz_class>& V,
                        const std::vector<mpz_class>& gamma, const std::vector<mpz_class>& aL, const std::vector<mpz_class>& aR,
                        const std::vector<mpz_class>& aO) {
    using namespace bp_detail;
    const Field& F = c.F();
    const size_t n = C.n, k = bp_log2(n);
    if (aL.size() != n || aR.size() != n || aO.size() != n || V.size() != C.m || gamma.size() != C.m)
        throw std::invalid_argument("bp_prove: sizes");
    const auto gens = bp_gens(c.P, n);
    const std::vector<mpz_class> g(gens->g.begin(), gens->g.begin() + static_cast<long>(n));
    const std::vector<mpz_class> h(gens->h.begin(), gens->h.begin() + static_cast<long>(n));
    auto cat = [](std::vector<mpz_class> a, const std::vector<mpz_class>& b) { a.insert(a.end(), b.begin(), b.end()); return a; };
    Transcript t = start(c, ctx, prover, C, V);
    BpProof pf;

    // 1. commitments to the wires and to the blinding vectors
    const mpz_class alpha = F.rand(), beta = F.rand(), rho = F.rand();
    // Padding gates (no constraint uses them) have zero wires, and need no blinding: there
    // l(X) = 0 and r(X) = -y^i whatever the witness, so they reveal nothing. Zero entries
    // are skipped by the multi-exponentiations, so S costs a little less.
    const size_t used = C.used ? C.used : n;
    std::vector<mpz_class> sL(n, 0), sR(n, 0);
    for (size_t i = 0; i < used; i++) { sL[i] = F.rand(); sR[i] = F.rand(); }
    pf.AI = c.ped.mul(c.ped.h_pow(alpha), mexp(c, cat(g, h), cat(aL, aR)));
    pf.AO = c.ped.mul(c.ped.h_pow(beta), mexp(c, g, aO));
    pf.S = c.ped.mul(c.ped.h_pow(rho), mexp(c, cat(g, h), cat(sL, sR)));
    t.put("AI", pf.AI); t.put("AO", pf.AO); t.put("S", pf.S);
    const mpz_class y = chal(t, F, "y"), z = chal(t, F, "z");

    // 2. the polynomial t(X) = <l(X), r(X)>, with
    //    l(X) = (a_L + y^-n o wR) X + a_O X^2 + s_L X^3,   r(X) = (wO - y^n) + (y^n o a_R + wL) X + y^n o s_R X^3
    const BpWeights W = C.weights(z);
    if (W.wL.size() != n || W.wR.size() != n || W.wO.size() != n || W.wV.size() != C.m) throw std::logic_error("bp: circuit weights");
    const std::vector<mpz_class> yn = powers(F, y, n), yi = powers(F, F.inv(y), n);
    std::vector<mpz_class> l1(n), r0(n), r1(n), r3(n);
    for (size_t i = 0; i < n; i++) {
        l1[i] = F.add(aL[i], F.mul(yi[i], W.wR[i]));
        r0[i] = F.sub(W.wO[i], yn[i]);
        r1[i] = F.add(F.mul(yn[i], aR[i]), W.wL[i]);
        r3[i] = F.mul(yn[i], sR[i]);
    }
    const mpz_class t1 = inner(F, l1, r0);
    const mpz_class t3 = F.add(inner(F, aO, r1), inner(F, sL, r0));
    const mpz_class t4 = F.add(inner(F, l1, r3), inner(F, sL, r1));
    const mpz_class t5 = inner(F, aO, r3);
    const mpz_class t6 = inner(F, sL, r3);
    const mpz_class tau1 = F.rand(), tau3 = F.rand(), tau4 = F.rand(), tau5 = F.rand(), tau6 = F.rand();
    pf.T1 = c.ped.commit(t1, tau1); pf.T3 = c.ped.commit(t3, tau3); pf.T4 = c.ped.commit(t4, tau4);
    pf.T5 = c.ped.commit(t5, tau5); pf.T6 = c.ped.commit(t6, tau6);
    t.put("T1", pf.T1); t.put("T3", pf.T3); t.put("T4", pf.T4); t.put("T5", pf.T5); t.put("T6", pf.T6);
    const mpz_class x = chal(t, F, "x");

    // 3. l = l(x), r = r(x), and the openings
    const mpz_class x2 = F.mul(x, x), x3 = F.mul(x2, x);
    std::vector<mpz_class> a(n), b(n);
    for (size_t i = 0; i < n; i++) {
        a[i] = F.mod(l1[i] * x + aO[i] * x2 + sL[i] * x3);
        b[i] = F.mod(r0[i] + r1[i] * x + r3[i] * x3);
    }
    pf.that = inner(F, a, b);
    mpz_class tg = 0;
    for (size_t j = 0; j < C.m; j++) tg += W.wV[j] * gamma[j];
    const mpz_class x4 = F.mul(x3, x), x5 = F.mul(x4, x), x6 = F.mul(x5, x);
    pf.taux = F.mod(tau1 * x + tau3 * x3 + tau4 * x4 + tau5 * x5 + tau6 * x6 + x2 * F.mod(tg));
    pf.mu = F.mod(alpha * x + beta * x2 + rho * x3);
    t.put("taux", pf.taux); t.put("mu", pf.mu); t.put("that", pf.that);
    const mpz_class xu = chal(t, F, "xu");

    // 4. inner-product argument for <a, b> = that (generators g, h' = h^(y^-n), u^xu).
    //    While m is large the folded generators are kept as exponents of the original ones
    //    (cg, ch), and L, R are multi-exponentiations over the originals (cheap with the
    //    tables of fastcurve.h); below kFoldBelow they are computed and folded. Same L, R.
    const size_t kFoldBelow = fast_curve_on() ? std::max<size_t>(2, n / 64) : 32;
    std::vector<mpz_class> G = g, H = h, cg(n, mpz_class(1)), ch = yi;   // ch: exponents of H
    bool virt = n > kFoldBelow;   // true: G, H are the n original generators with exponents cg, ch
    for (size_t round = 0, m = n; round < k; round++, m /= 2) {
        const size_t q = m / 2;
        const mpz_class cL = inner(F, a, b, 0, q, q), cR = inner(F, a, b, q, q, 0);
        std::vector<mpz_class> Lb, Le, Rb, Re;
        const size_t nb = G.size();   // n while virtual, m once folded
        Lb.reserve(nb + 1); Le.reserve(nb + 1); Rb.reserve(nb + 1); Re.reserve(nb + 1);
        for (size_t t = 0; t < nb; t++) {
            const size_t i = t % m;   // the current generator that base t belongs to
            if (i >= q) {             // G_(q+i') in L with a_i', H_(q+i') in R with b_i'
                Lb.push_back(G[t]); Le.push_back(F.mul(cg[t], a[i - q]));
                Rb.push_back(H[t]); Re.push_back(F.mul(ch[t], b[i - q]));
            } else {                  // H_i in L with b_(q+i), G_i in R with a_(q+i)
                Lb.push_back(H[t]); Le.push_back(F.mul(ch[t], b[q + i]));
                Rb.push_back(G[t]); Re.push_back(F.mul(cg[t], a[q + i]));
            }
        }
        Lb.push_back(gens->u); Le.push_back(F.mul(xu, cL));
        Rb.push_back(gens->u); Re.push_back(F.mul(xu, cR));
        pf.L.push_back(mexp(c, Lb, Le));
        pf.R.push_back(mexp(c, Rb, Re));
        t.put("L", pf.L.back()); t.put("R", pf.R.back());
        const mpz_class e = chal(t, F, "ipa"), ei = F.inv(e);
        std::vector<mpz_class> a2(q), b2(q);
        for (size_t i = 0; i < q; i++) {
            a2[i] = F.mod(a[i] * e + a[q + i] * ei);
            b2[i] = F.mod(b[i] * ei + b[q + i] * e);
        }
        a.swap(a2); b.swap(b2);
        if (virt) {
            for (size_t t = 0; t < n; t++) {
                const bool lo = t % m < q;
                cg[t] = F.mul(cg[t], lo ? ei : e);
                ch[t] = F.mul(ch[t], lo ? e : ei);
            }
            if (q <= kFoldBelow) {   // compute the q generators once: G_i = prod_{t = i mod q} g_t^cg[t]
                std::vector<mpz_class> G2(q), H2(q);
                parallel_for(2 * q, [&](size_t w) {
                    const size_t i = w / 2;
                    std::vector<mpz_class> bs, es;
                    for (size_t t = i; t < n; t += q) {
                        bs.push_back(w % 2 ? H[t] : G[t]);
                        es.push_back(w % 2 ? ch[t] : cg[t]);
                    }
                    (w % 2 ? H2 : G2)[i] = mexp(c, bs, es);
                });
                G.swap(G2); H.swap(H2);
                cg.assign(q, mpz_class(1)); ch.assign(q, mpz_class(1));
                virt = false;
            }
        } else {
            std::vector<mpz_class> G2(q), H2(q);
            parallel_for(q, [&](size_t i) {
                G2[i] = c.ped.pow2(G[i], F.mul(cg[i], ei), G[q + i], F.mul(cg[q + i], e));
                H2[i] = c.ped.pow2(H[i], F.mul(ch[i], e), H[q + i], F.mul(ch[q + i], ei));
            });
            G.swap(G2); H.swap(H2);
            cg.assign(q, mpz_class(1)); ch.assign(q, mpz_class(1));
        }
    }
    pf.a = a[0];
    pf.b = b[0];
    return pf;
}

// ---- Checking: one proof, or many at once ----
// Each proof is one equation "product of powers = 1". A batch multiplies them, each raised
// to a fresh private random weight, and adds up the generator terms first. If the batch
// fails, the caller checks the proofs one by one to blame the bad one.
struct BpBatch {
    std::vector<mpz_class> gE, hE;   // exponents of g_i and h_i, summed over the proofs
    mpz_class uE = 0, eg = 0, eh = 0;
    std::vector<mpz_class> B, E;     // the other terms (proof elements, V_j)
    size_t proofs = 0;
    void merge(const BpBatch& o, const Field& F) {
        if (o.gE.size() > gE.size()) { gE.resize(o.gE.size(), 0); hE.resize(o.hE.size(), 0); }
        for (size_t i = 0; i < o.gE.size(); i++) { gE[i] = F.add(gE[i], o.gE[i]); hE[i] = F.add(hE[i], o.hE[i]); }
        uE = F.add(uE, o.uE); eg = F.add(eg, o.eg); eh = F.add(eh, o.eh);
        B.insert(B.end(), o.B.begin(), o.B.end());
        E.insert(E.end(), o.E.begin(), o.E.end());
        proofs += o.proofs;
    }
};

// Adds the check of one proof, raised to rho, to acc. False if the proof is malformed (then
// acc may hold a part of it: drop acc). The caller checks that every V_j is in G.
inline bool bp_verify_add(const Party& c, const std::string& ctx, int prover, const BpCircuit& C, const std::vector<mpz_class>& V,
                          const BpProof& pf, const mpz_class& rho, BpBatch& acc) {
    using namespace bp_detail;
    const Field& F = c.F();
    const size_t n = C.n, k = bp_log2(n);
    if (V.size() != C.m || pf.L.size() != k || pf.R.size() != k) return false;
    for (const mpz_class* s : {&pf.taux, &pf.mu, &pf.that, &pf.a, &pf.b})
        if (*s < 0 || *s >= F.p) return false;
    std::vector<mpz_class> elems = {pf.AI, pf.AO, pf.S, pf.T1, pf.T3, pf.T4, pf.T5, pf.T6};
    elems.insert(elems.end(), pf.L.begin(), pf.L.end());
    elems.insert(elems.end(), pf.R.begin(), pf.R.end());
    if (!c.ped.all_in_group(elems)) return false;   // points of G, in canonical form

    // the challenges, exactly as the prover made them
    Transcript t = start(c, ctx, prover, C, V);
    t.put("AI", pf.AI); t.put("AO", pf.AO); t.put("S", pf.S);
    const mpz_class y = chal(t, F, "y"), z = chal(t, F, "z");
    t.put("T1", pf.T1); t.put("T3", pf.T3); t.put("T4", pf.T4); t.put("T5", pf.T5); t.put("T6", pf.T6);
    const mpz_class x = chal(t, F, "x");
    t.put("taux", pf.taux); t.put("mu", pf.mu); t.put("that", pf.that);
    const mpz_class xu = chal(t, F, "xu");
    std::vector<mpz_class> e(k), ei(k);
    for (size_t j = 0; j < k; j++) {
        t.put("L", pf.L[j]); t.put("R", pf.R[j]);
        e[j] = chal(t, F, "ipa");
        ei[j] = F.inv(e[j]);
    }

    const BpWeights W = C.weights(z);
    if (W.wL.size() != n || W.wR.size() != n || W.wO.size() != n || W.wV.size() != C.m) return false;
    const std::vector<mpz_class> yi = powers(F, F.inv(y), n);
    // s_i = prod_j e_j^(+-1): + if bit (k-1-j) of i is 1 (the "hi" half in round j)
    std::vector<mpz_class> s{1}, si{1};
    for (size_t j = 0; j < k; j++) {
        std::vector<mpz_class> s2(2 * s.size()), si2(2 * s.size());
        for (size_t i = 0; i < s.size(); i++) {
            s2[2 * i] = F.mul(s[i], ei[j]); s2[2 * i + 1] = F.mul(s[i], e[j]);
            si2[2 * i] = F.mul(si[i], e[j]); si2[2 * i + 1] = F.mul(si[i], ei[j]);
        }
        s.swap(s2); si.swap(si2);
    }
    const mpz_class x2 = F.mul(x, x), x3 = F.mul(x2, x), x4 = F.mul(x3, x), x5 = F.mul(x4, x), x6 = F.mul(x5, x);
    mpz_class delta = 0;
    for (size_t i = 0; i < n; i++) delta += F.mul(yi[i], W.wR[i]) * W.wL[i];
    delta = F.mod(delta);
    const mpz_class w = F.rand_nonzero();   // weight of the second equation (private, so the two cannot cancel)

    // (1) the inner-product argument on P = AI^x AO^x^2 S^x^3 g^eg h^eh h^-mu u^(xu that):
    //     prod L_j^(e_j^2) P prod R_j^(e_j^-2) = g^(a s) h^(b y^-n o s^-1) u^(xu a b)
    // (2) g^that h^taux = g^(x^2 (delta + wc)) V^(x^2 wV) T1^x T3^x^3 ... T6^x^6
    // Both are written as "product = 1" and multiplied, (2) raised to w; all raised to rho.
    if (acc.gE.size() < n) { acc.gE.resize(n, 0); acc.hE.resize(n, 0); }
    auto add = [&](const mpz_class& base, const mpz_class& ex) { acc.B.push_back(base); acc.E.push_back(F.mul(rho, ex)); };
    for (size_t i = 0; i < n; i++) {
        acc.gE[i] = F.add(acc.gE[i], F.mul(rho, F.mod(x * F.mul(yi[i], W.wR[i]) - pf.a * s[i])));
        acc.hE[i] = F.add(acc.hE[i], F.mul(rho, F.mod(F.mul(yi[i], F.add(W.wO[i], F.mul(x, W.wL[i]))) - 1 - pf.b * F.mul(yi[i], si[i]))));
    }
    acc.uE = F.add(acc.uE, F.mul(rho, F.mul(xu, F.sub(pf.that, F.mul(pf.a, pf.b)))));
    add(pf.AI, x);
    add(pf.AO, x2);
    add(pf.S, x3);
    for (size_t j = 0; j < k; j++) {
        add(pf.L[j], F.mul(e[j], e[j]));
        add(pf.R[j], F.mul(ei[j], ei[j]));
    }
    add(pf.T1, F.neg(F.mul(w, x)));
    add(pf.T3, F.neg(F.mul(w, x3)));
    add(pf.T4, F.neg(F.mul(w, x4)));
    add(pf.T5, F.neg(F.mul(w, x5)));
    add(pf.T6, F.neg(F.mul(w, x6)));
    for (size_t j = 0; j < C.m; j++) add(V[j], F.neg(F.mul(w, F.mul(x2, W.wV[j]))));
    acc.eg = F.add(acc.eg, F.mul(rho, F.mul(w, F.sub(pf.that, F.mul(x2, F.add(delta, W.wc))))));
    acc.eh = F.add(acc.eh, F.mul(rho, F.sub(F.mul(w, pf.taux), pf.mu)));
    acc.proofs++;
    return true;
}

// The product of all equations in acc is 1 (true also for an empty batch).
inline bool bp_batch_check(const Party& c, const BpBatch& acc) {
    using namespace bp_detail;
    if (acc.proofs == 0) return true;
    const auto gens = bp_gens(c.P, acc.gE.size());
    std::vector<mpz_class> B, E;
    B.reserve(2 * acc.gE.size() + 1 + acc.B.size());
    E.reserve(B.capacity());
    for (size_t i = 0; i < acc.gE.size(); i++) { B.push_back(gens->g[i]); E.push_back(acc.gE[i]); }
    for (size_t i = 0; i < acc.hE.size(); i++) { B.push_back(gens->h[i]); E.push_back(acc.hE[i]); }
    B.push_back(gens->u); E.push_back(acc.uE);
    B.insert(B.end(), acc.B.begin(), acc.B.end());
    E.insert(E.end(), acc.E.begin(), acc.E.end());
    return c.ped.mul(c.ped.commit(acc.eg, acc.eh), mexp(c, B, E)) == 1;
}

// Checks one proof (weight 1). The caller checks that every V_j is in G.
inline bool bp_verify(const Party& c, const std::string& ctx, int prover, const BpCircuit& C, const std::vector<mpz_class>& V,
                      const BpProof& pf) {
    BpBatch acc;
    return bp_verify_add(c, ctx, prover, C, V, pf, 1, acc) && bp_batch_check(c, acc);
}

}  // namespace parry
