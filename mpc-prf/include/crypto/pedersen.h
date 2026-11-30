// pedersen.h: Pedersen commitments Com(m; r) = g^m h^r in G, and the group operations
// on encoded points (mul = point addition, pow = scalar multiple). Uses fastcurve.h
// when it is on, else OpenSSL; both give the same values.
#pragma once
#include "base/params.h"
#include "crypto/fastcurve.h"
#include <algorithm>
#include <map>
#include <mutex>

namespace parry {

// Fixed-base multiples: table[i][j] = (j * 256^i) * base, for j = 1..255.
// pow(e) is then one addition per byte of e.
class FixedBase {
public:
    FixedBase(std::shared_ptr<const Curve> curve, const mpz_class& base, unsigned max_exp_bits) : C_(std::move(curve)), E_(*C_) {
        const Curve& E = E_;
        windows_ = (max_exp_bits + 7) / 8;
        table_.resize(windows_);
        Pt b = E.decode_or_throw(base);
        for (unsigned i = 0; i < windows_; i++) {
            table_[i].reserve(255);
            table_[i].push_back(E.copy(b.get()));
            for (unsigned j = 2; j < 256; j++) {
                Pt t = E.point();
                E.add(t.get(), table_[i].back().get(), b.get());
                table_[i].push_back(std::move(t));
            }
            Pt next = E.point();
            E.add(next.get(), table_[i].back().get(), b.get());   // 256^(i+1) * base
            b = std::move(next);
        }
    }
    // r = e * base. Requires 0 <= e < 2^(8*windows).
    void pow_into(EC_POINT* r, const mpz_class& e) const {
        if (e < 0 || bitlen(e) > 8 * windows_) throw std::invalid_argument("FixedBase: exponent out of range");
        std::vector<unsigned char> bytes(windows_, 0);
        size_t n = 0;
        if (e != 0) mpz_export(bytes.data(), &n, -1, 1, 0, 0, e.get_mpz_t());   // little-endian bytes
        EC_POINT_set_to_infinity(E_.grp(), r);
        for (size_t i = 0; i < n; i++)
            if (bytes[i]) E_.add(r, r, table_[i][bytes[i] - 1].get());
    }
    mpz_class pow(const mpz_class& e) const {
        Pt r = E_.point();
        pow_into(r.get(), e);
        return E_.encode(r.get());
    }

private:
    std::shared_ptr<const Curve> C_;   // keeps the curve alive as long as the table
    const Curve& E_;
    unsigned windows_;
    std::vector<std::vector<Pt>> table_;
};

class Pedersen {
public:
    explicit Pedersen(const Params& P) : P_(P), E_(*P.E), g_(table(P, P.g)), h_(table(P, P.h)) {
#if PARRY_HAVE_FASTCURVE
        if (fast_curve_on()) {
            fast_ = fc::fast_curve_for(P.E);
            gF_ = fast_table(P, P.g, fast_);
            hF_ = fast_table(P, P.h, fast_);
        }
#endif
    }

    // Exponents are taken mod p (the group order).
    mpz_class g_pow(const mpz_class& e) const {
        if (fast()) return F().encode(gF_->pow(P_.F.mod(e)));
        return g_->pow(P_.F.mod(e));
    }
    mpz_class h_pow(const mpz_class& e) const {
        if (fast()) return F().encode(hF_->pow(P_.F.mod(e)));
        return h_->pow(P_.F.mod(e));
    }
    mpz_class pow(const mpz_class& a, const mpz_class& e) const {
        if (fast()) return F().encode(F().msm({F().decode(a)}, {P_.F.mod(e)}));
        Pt A = E_.decode_or_throw(a), R = E_.point();
        E_.mul(R.get(), A.get(), P_.F.mod(e));
        return E_.encode(R.get());
    }
    mpz_class mul(const mpz_class& a, const mpz_class& b) const {
        if (fast()) {
            fc::Jac r = F().from_aff(F().decode(a));
            F().madd(r, F().decode(b));
            return F().encode(r);
        }
        Pt A = E_.decode_or_throw(a), B = E_.decode_or_throw(b);
        E_.add(A.get(), A.get(), B.get());
        return E_.encode(A.get());
    }
    mpz_class inv(const mpz_class& a) const {
        if (fast()) return F().encode(F().neg(F().decode(a)));
        Pt A = E_.decode_or_throw(a);
        E_.neg(A.get());
        return E_.encode(A.get());
    }

    mpz_class commit(const mpz_class& m, const mpz_class& r) const {
        if (fast()) {
            fc::Jac a = gF_->pow(P_.F.mod(m));
            F().add(a, hF_->pow(P_.F.mod(r)));
            return F().encode(a);
        }
        Pt A = E_.point(), B = E_.point();
        g_->pow_into(A.get(), P_.F.mod(m));
        h_->pow_into(B.get(), P_.F.mod(r));
        E_.add(A.get(), A.get(), B.get());
        return E_.encode(A.get());
    }
    bool opens(const mpz_class& C, const mpz_class& m, const mpz_class& r) const { return commit(m, r) == C; }

    // True iff x encodes a point of G (on the curve, canonical form; the identity is 1).
    // Every received group element is checked.
    bool in_group(const mpz_class& x) const {
        Pt t = E_.point();
        return E_.decode(x, t.get());
    }
    bool all_in_group(const std::vector<mpz_class>& xs) const {
        std::vector<char> ok(xs.size(), 1);
        if (xs.size() > 64) parallel_for(xs.size(), [&](size_t i) { ok[i] = in_group(xs[i]); });
        else for (size_t i = 0; i < xs.size(); i++) ok[i] = in_group(xs[i]);
        return std::all_of(ok.begin(), ok.end(), [](char c) { return c != 0; });
    }

    // x * a + y * b in one pass (Shamir's trick, 2-bit joint windows): the doublings are
    // shared, so this costs about one scalar multiple plus a quarter instead of two.
    mpz_class pow2(const mpz_class& a, const mpz_class& x, const mpz_class& b, const mpz_class& y) const {
        const mpz_class xe = P_.F.mod(x), ye = P_.F.mod(y);
        if (fast()) return F().encode(F().msm({F().decode(a), F().decode(b)}, {xe, ye}));
        Pt A = E_.decode_or_throw(a), B = E_.decode_or_throw(b);
        std::vector<Pt> tab;   // tab[i + 4j] = i A + j B, i, j in 0..3
        for (int k = 0; k < 16; k++) tab.push_back(E_.point());
        E_.add(tab[1].get(), tab[0].get(), A.get());
        E_.add(tab[4].get(), tab[0].get(), B.get());
        E_.dbl(tab[2].get(), tab[1].get()); E_.add(tab[3].get(), tab[2].get(), tab[1].get());
        E_.dbl(tab[8].get(), tab[4].get()); E_.add(tab[12].get(), tab[8].get(), tab[4].get());
        for (int j = 1; j < 4; j++)
            for (int i = 1; i < 4; i++) E_.add(tab[i + 4 * j].get(), tab[i].get(), tab[4 * j].get());
        unsigned bits = std::max(bitlen(xe), bitlen(ye));
        bits += bits % 2;
        Pt r = E_.point();
        for (long k = static_cast<long>(bits) - 2; k >= 0; k -= 2) {
            E_.dbl(r.get(), r.get());
            E_.dbl(r.get(), r.get());
            unsigned i = static_cast<unsigned>(mpz_tstbit(xe.get_mpz_t(), k) | (mpz_tstbit(xe.get_mpz_t(), k + 1) << 1));
            unsigned j = static_cast<unsigned>(mpz_tstbit(ye.get_mpz_t(), k) | (mpz_tstbit(ye.get_mpz_t(), k + 1) << 1));
            if (i | j) E_.add(r.get(), r.get(), tab[i + 4 * j].get());
        }
        return E_.encode(r.get());
    }

    // Multi-exponentiation sum_i exps[i] * bases[i]. With several cores, the bases are
    // split into one chunk per thread, each chunk is done with Pippenger, and the partial
    // results are added.
    mpz_class multi_pow(const std::vector<mpz_class>& bases, const std::vector<mpz_class>& exps) const {
        if (bases.size() != exps.size()) throw std::invalid_argument("multi_pow: size mismatch");
        const size_t t = std::min<size_t>(thread_budget(), bases.size() / 64);
        if (fast()) {
            // Bases with precomputed multiples (the Bulletproof generators) go to the fixed
            // part; the rest are decoded here, where this thread's cache is.
            std::vector<fc::Aff> b;
            std::vector<mpz_class> e, fe;
            std::vector<const fc::FastCurve::FixedPoint*> fb;
            for (size_t i = 0; i < bases.size(); i++) {
                if (exps[i] < 0) throw std::invalid_argument("multi_pow: negative exponent");
                const mpz_class x = exps[i] < P_.p() ? exps[i] : P_.F.mod(exps[i]);
                if (const auto* f = F().fixed(bases[i])) { fb.push_back(f); fe.push_back(x); }
                else { b.push_back(F().decode(bases[i])); e.push_back(x); }
            }
            const size_t tt = std::min<size_t>(thread_budget(), (b.size() + fb.size()) / 64);
            if (tt <= 1) return F().encode(F().msm(b, e, fb, fe));
            std::vector<fc::Jac> part(tt);
            parallel_for(tt, [&](size_t k) {
                std::vector<fc::Aff> bk;
                std::vector<mpz_class> ek, fek;
                std::vector<const fc::FastCurve::FixedPoint*> fbk;
                for (size_t i = k; i < b.size(); i += tt) { bk.push_back(b[i]); ek.push_back(e[i]); }
                for (size_t i = k; i < fb.size(); i += tt) { fbk.push_back(fb[i]); fek.push_back(fe[i]); }
                part[k] = F().msm(bk, ek, fbk, fek);
            });
            fc::Jac r = F().identity();
            for (const fc::Jac& x : part) F().add(r, x);
            return F().encode(r);
        }
        if (t <= 1) return multi_pow_seq(bases, exps);
        std::vector<mpz_class> part(t);
        parallel_for(t, [&](size_t k) {
            std::vector<mpz_class> b, e;
            for (size_t i = k; i < bases.size(); i += t) { b.push_back(bases[i]); e.push_back(exps[i]); }
            part[k] = multi_pow_seq(b, e);
        });
        Pt r = E_.point();
        for (const mpz_class& x : part) {
            Pt y = E_.decode_or_throw(x);
            E_.add(r.get(), r.get(), y.get());
        }
        return E_.encode(r.get());
    }

    // Multi-exponentiation on one core (Pippenger's bucket method).
    // Exponents must be >= 0. Much cheaper than separate scalar multiples because all
    // bases share the same doublings.
    mpz_class multi_pow_seq(const std::vector<mpz_class>& bases, const std::vector<mpz_class>& exps) const {
        if (bases.size() != exps.size()) throw std::invalid_argument("multi_pow: size mismatch");
        const size_t n = bases.size();
        if (n == 0) return 1;
        if (fast()) { BudgetScope one(1); return multi_pow(bases, exps); }
        std::vector<Pt> pts;
        pts.reserve(n);
        unsigned maxbits = 1;
        for (size_t i = 0; i < n; i++) {
            if (exps[i] < 0) throw std::invalid_argument("multi_pow: negative exponent");
            maxbits = std::max(maxbits, bitlen(exps[i]));
            pts.push_back(E_.decode_or_throw(bases[i]));
        }
        // window size c: about log2(n) - 3, between 2 and 12 (tuned)
        unsigned c = 2;
        while (c < 12 && (1u << (c + 3)) < n) c++;
        const unsigned windows = (maxbits + c - 1) / c;
        Pt result = E_.point(), running = E_.point(), acc = E_.point();
        std::vector<Pt> bucket;
        for (size_t k = 0; k < (size_t(1) << c); k++) bucket.push_back(E_.point());
        std::vector<char> used(bucket.size());
        for (long w = static_cast<long>(windows) - 1; w >= 0; w--) {
            for (unsigned i = 0; i < c; i++) E_.dbl(result.get(), result.get());
            std::fill(used.begin(), used.end(), 0);
            bool any = false;
            for (size_t i = 0; i < n; i++) {
                unsigned digit = 0;
                for (unsigned j = 0; j < c; j++)
                    if (mpz_tstbit(exps[i].get_mpz_t(), static_cast<mp_bitcnt_t>(w * c + j))) digit |= 1u << j;
                if (!digit) continue;
                if (used[digit]) E_.add(bucket[digit].get(), bucket[digit].get(), pts[i].get());
                else { EC_POINT_copy(bucket[digit].get(), pts[i].get()); used[digit] = 1; }
                any = true;
            }
            if (!any) continue;
            // sum_k k * bucket[k] via running sums
            EC_POINT_set_to_infinity(E_.grp(), running.get());
            EC_POINT_set_to_infinity(E_.grp(), acc.get());
            for (size_t k = bucket.size() - 1; k >= 1; k--) {
                if (used[k]) E_.add(running.get(), running.get(), bucket[k].get());
                E_.add(acc.get(), acc.get(), running.get());
            }
            E_.add(result.get(), result.get(), acc.get());
        }
        return E_.encode(result.get());
    }

private:
    const Params& P_;
    const Curve& E_;
    std::shared_ptr<const FixedBase> g_, h_;
#if PARRY_HAVE_FASTCURVE
    std::shared_ptr<const fc::FastCurve> fast_;
    std::shared_ptr<const fc::FastFixedBase> gF_, hF_;
    bool fast() const { return fast_ != nullptr && fast_curve_on(); }
    const fc::FastCurve& F() const { return *fast_; }
    static std::shared_ptr<const fc::FastFixedBase> fast_table(const Params& P, const mpz_class& base,
                                                            const std::shared_ptr<const fc::FastCurve>& C) {
        static std::mutex mu;
        static std::map<std::pair<const Curve*, mpz_class>, std::shared_ptr<const fc::FastFixedBase>> cache;
        std::lock_guard<std::mutex> lk(mu);
        auto key = std::make_pair(P.E.get(), base);
        auto it = cache.find(key);
        if (it != cache.end()) return it->second;
        C->preload({base});
        auto t = std::make_shared<const fc::FastFixedBase>(*C, base, bitlen(P.p()));
        cache[key] = t;
        return t;
    }
#else
    bool fast() const { return false; }
#endif

    // The tables of g and h, made once per process (shared by all Pedersen objects).
    static std::shared_ptr<const FixedBase> table(const Params& P, const mpz_class& base) {
        static std::mutex mu;
        static std::map<std::pair<const Curve*, mpz_class>, std::shared_ptr<const FixedBase>> cache;
        std::lock_guard<std::mutex> lk(mu);
        auto key = std::make_pair(P.E.get(), base);
        auto it = cache.find(key);
        if (it != cache.end()) return it->second;
        auto t = std::make_shared<const FixedBase>(P.E, base, bitlen(P.p()));
        cache[key] = t;
        return t;
    }
};

}  // namespace parry
