// fastcurve.h: faster arithmetic for the curve of curve.h (same points, same encoding).
// F_q in Montgomery form with six 64-bit limbs; Jacobian points with the a = 0 formulas
// (dbl-2009-l, add-2007-bl, madd-2007-bl). Multi-exponentiation: Pippenger with signed
// digits, buckets summed in affine coordinates with one inversion per round, and tables
// of multiples for fixed generators. Received points are still checked by curve.h.
// Not constant-time (nor is the OpenSSL path it replaces). Tests compare every
// operation with OpenSSL; PARRY_OPENSSL_CURVE=1 switches back to it.
#pragma once
#include "base/curve.h"
#include <cstdlib>
#include <cstring>
#include <map>
#include <mutex>
#include <shared_mutex>

#if defined(__SIZEOF_INT128__)
#define PARRY_HAVE_FASTCURVE 1
#else
#define PARRY_HAVE_FASTCURVE 0
#endif

namespace parry {

// Off: every group operation goes through OpenSSL as before (for tests and comparison).
// Also off if PARRY_OPENSSL_CURVE is set in the environment.
inline std::atomic<bool>& fast_curve_flag() {
    static std::atomic<bool> on{PARRY_HAVE_FASTCURVE && std::getenv("PARRY_OPENSSL_CURVE") == nullptr};
    return on;
}
inline bool fast_curve_on() { return fast_curve_flag().load(std::memory_order_relaxed); }
inline void set_fast_curve(bool on) { fast_curve_flag() = on && PARRY_HAVE_FASTCURVE; }

#if PARRY_HAVE_FASTCURVE
namespace fc {

using u64 = uint64_t;
using u128 = unsigned __int128;
constexpr int L = 6;   // limbs

struct Fe { u64 v[L]; };

inline void limbs_from_mpz(const mpz_class& x, u64 out[L]) {
    std::memset(out, 0, sizeof(u64) * L);
    if (x < 0 || bitlen(x) > 64 * L) throw std::invalid_argument("fastcurve: value does not fit 384 bits");
    size_t n = 0;
    if (x != 0) mpz_export(out, &n, -1, sizeof(u64), 0, 0, x.get_mpz_t());
}
inline mpz_class limbs_to_mpz(const u64 a[L]) {
    mpz_class x;
    mpz_import(x.get_mpz_t(), L, -1, sizeof(u64), 0, 0, a);
    return x;
}

// F_q in Montgomery form (R = 2^384). Values are always fully reduced (< q).
class Fq {
public:
    explicit Fq(const mpz_class& q) : Q_(q) {
        if (q <= 2 || mpz_even_p(q.get_mpz_t()) || bitlen(q) > 64 * L) throw std::invalid_argument("fastcurve: bad modulus");
        limbs_from_mpz(q, q_);
        u64 inv = 1;   // q^-1 mod 2^64 by Newton steps
        for (int i = 0; i < 7; i++) inv *= 2 - q_[0] * inv;
        n0_ = 0 - inv;
        const mpz_class R = mpz_class(1) << (64 * L);
        limbs_from_mpz(R % q, one_.v);
        limbs_from_mpz(R * R % q, r2_.v);
        zero_ = Fe{};
    }
    const mpz_class& modulus() const { return Q_; }
    const Fe& one() const { return one_; }
    const Fe& zero() const { return zero_; }

    Fe from_mpz(const mpz_class& x) const {   // x in [0, q)
        Fe a;
        limbs_from_mpz(x, a.v);
        return mul(a, r2_);
    }
    mpz_class to_mpz(const Fe& a) const {
        Fe raw{};
        raw.v[0] = 1;
        return limbs_to_mpz(mul(a, raw).v);
    }

    static bool is_zero(const Fe& a) {
        u64 t = 0;
        for (int i = 0; i < L; i++) t |= a.v[i];
        return t == 0;
    }
    static bool eq(const Fe& a, const Fe& b) {
        u64 t = 0;
        for (int i = 0; i < L; i++) t |= a.v[i] ^ b.v[i];
        return t == 0;
    }

    Fe add(const Fe& a, const Fe& b) const {
        Fe s;
        u64 c = 0;
#pragma GCC unroll 6
        for (int i = 0; i < L; i++) {
            const u128 t = (u128)a.v[i] + b.v[i] + c;
            s.v[i] = (u64)t;
            c = (u64)(t >> 64);
        }
        return reduce_once(s, c);
    }
    Fe sub(const Fe& a, const Fe& b) const {
        Fe d;
        u64 br = 0;
#pragma GCC unroll 6
        for (int i = 0; i < L; i++) {
            const u128 t = (u128)a.v[i] - b.v[i] - br;
            d.v[i] = (u64)t;
            br = (u64)(t >> 64) & 1;
        }
        if (br) {   // add q back
            u64 c = 0;
#pragma GCC unroll 6
            for (int i = 0; i < L; i++) {
                const u128 t = (u128)d.v[i] + q_[i] + c;
                d.v[i] = (u64)t;
                c = (u64)(t >> 64);
            }
        }
        return d;
    }
    Fe neg(const Fe& a) const { return is_zero(a) ? a : sub(zero_, a); }
    Fe dbl(const Fe& a) const { return add(a, a); }

    // Montgomery product a b R^-1 mod q (CIOS, written out for the six limbs).
    Fe mul(const Fe& a, const Fe& b) const {
        u64 t0 = 0, t1 = 0, t2 = 0, t3 = 0, t4 = 0, t5 = 0, t6 = 0, t7;
        const u64 a0 = a.v[0], a1 = a.v[1], a2 = a.v[2], a3 = a.v[3], a4 = a.v[4], a5 = a.v[5];
        const u64 q0 = q_[0], q1 = q_[1], q2 = q_[2], q3 = q_[3], q4 = q_[4], q5 = q_[5];
#pragma GCC unroll 6
        for (int i = 0; i < L; i++) {
            const u64 bi = b.v[i];
            u128 s;
            u64 C;
            s = (u128)a0 * bi + t0; t0 = (u64)s; C = (u64)(s >> 64);
            s = (u128)a1 * bi + t1 + C; t1 = (u64)s; C = (u64)(s >> 64);
            s = (u128)a2 * bi + t2 + C; t2 = (u64)s; C = (u64)(s >> 64);
            s = (u128)a3 * bi + t3 + C; t3 = (u64)s; C = (u64)(s >> 64);
            s = (u128)a4 * bi + t4 + C; t4 = (u64)s; C = (u64)(s >> 64);
            s = (u128)a5 * bi + t5 + C; t5 = (u64)s; C = (u64)(s >> 64);
            s = (u128)t6 + C; t6 = (u64)s; t7 = (u64)(s >> 64);
            const u64 m = t0 * n0_;   // makes the low limb 0; then shift down one limb
            s = (u128)m * q0 + t0; C = (u64)(s >> 64);
            s = (u128)m * q1 + t1 + C; t0 = (u64)s; C = (u64)(s >> 64);
            s = (u128)m * q2 + t2 + C; t1 = (u64)s; C = (u64)(s >> 64);
            s = (u128)m * q3 + t3 + C; t2 = (u64)s; C = (u64)(s >> 64);
            s = (u128)m * q4 + t4 + C; t3 = (u64)s; C = (u64)(s >> 64);
            s = (u128)m * q5 + t5 + C; t4 = (u64)s; C = (u64)(s >> 64);
            s = (u128)t6 + C; t5 = (u64)s; t6 = t7 + (u64)(s >> 64);
        }
        return reduce_once(Fe{{t0, t1, t2, t3, t4, t5}}, t6);
    }
    Fe sqr(const Fe& a) const { return mul(a, a); }

    Fe inv(const Fe& a) const {   // a != 0
        mpz_class x = to_mpz(a), r;
        if (mpz_invert(r.get_mpz_t(), x.get_mpz_t(), Q_.get_mpz_t()) == 0) throw std::domain_error("fastcurve: inverse of 0");
        return from_mpz(r);
    }

private:
    mpz_class Q_;
    u64 q_[L], n0_;
    Fe one_, r2_, zero_;

    // s + c 2^384 is in [0, 2q): subtract q once if needed.
    Fe reduce_once(const Fe& s, u64 c) const {
        Fe d;
        u64 br = 0;
#pragma GCC unroll 6
        for (int i = 0; i < L; i++) {
            const u128 t = (u128)s.v[i] - q_[i] - br;
            d.v[i] = (u64)t;
            br = (u64)(t >> 64) & 1;
        }
        return (c || !br) ? d : s;
    }
};

struct Aff { Fe x, y; bool inf = true; };
struct Jac { Fe X, Y, Z; };   // Z = 0 is the identity

class FastCurve {
public:
    explicit FastCurve(const Curve& E) : E_(E), F_(E.q()), id_(next_id()) {}
    const Fq& F() const { return F_; }
    const Curve& curve() const { return E_; }

    Jac identity() const { return Jac{F_.one(), F_.one(), F_.zero()}; }
    static bool is_inf(const Jac& P) { return Fq::is_zero(P.Z); }
    Jac from_aff(const Aff& A) const { return A.inf ? identity() : Jac{A.x, A.y, F_.one()}; }
    Aff neg(Aff A) const { if (!A.inf) A.y = F_.neg(A.y); return A; }
    Jac neg(Jac P) const { P.Y = F_.neg(P.Y); return P; }

    // 2P (dbl-2009-l). No point of G has y = 0 (the order p is odd), so 2P = O only for P = O.
    void dbl(Jac& P) const {
        if (is_inf(P)) return;
        const Fq& F = F_;
        const Fe A = F.sqr(P.X), B = F.sqr(P.Y), C = F.sqr(B);
        Fe D = F.sub(F.sub(F.sqr(F.add(P.X, B)), A), C);
        D = F.dbl(D);
        const Fe E = F.add(F.dbl(A), A), Fv = F.sqr(E);
        const Fe X3 = F.sub(Fv, F.dbl(D));
        const Fe C8 = F.dbl(F.dbl(F.dbl(C)));
        const Fe Y3 = F.sub(F.mul(E, F.sub(D, X3)), C8);
        const Fe Z3 = F.dbl(F.mul(P.Y, P.Z));
        P = Jac{X3, Y3, Z3};
    }

    // P += Q (add-2007-bl), with the special cases.
    void add(Jac& P, const Jac& Q) const {
        if (is_inf(Q)) return;
        if (is_inf(P)) { P = Q; return; }
        const Fq& F = F_;
        const Fe Z1Z1 = F.sqr(P.Z), Z2Z2 = F.sqr(Q.Z);
        const Fe U1 = F.mul(P.X, Z2Z2), U2 = F.mul(Q.X, Z1Z1);
        const Fe S1 = F.mul(F.mul(P.Y, Q.Z), Z2Z2), S2 = F.mul(F.mul(Q.Y, P.Z), Z1Z1);
        const Fe H = F.sub(U2, U1);
        const Fe rr = F.dbl(F.sub(S2, S1));
        if (Fq::is_zero(H)) {
            if (Fq::is_zero(rr)) dbl(P);
            else P = identity();
            return;
        }
        const Fe I = F.sqr(F.dbl(H)), J = F.mul(H, I), V = F.mul(U1, I);
        const Fe X3 = F.sub(F.sub(F.sqr(rr), J), F.dbl(V));
        const Fe Y3 = F.sub(F.mul(rr, F.sub(V, X3)), F.dbl(F.mul(S1, J)));
        const Fe Z3 = F.mul(F.sub(F.sub(F.sqr(F.add(P.Z, Q.Z)), Z1Z1), Z2Z2), H);
        P = Jac{X3, Y3, Z3};
    }

    // P += A for an affine A (madd-2007-bl), with the special cases.
    void madd(Jac& P, const Aff& A) const {
        if (A.inf) return;
        if (is_inf(P)) { P = Jac{A.x, A.y, F_.one()}; return; }
        const Fq& F = F_;
        const Fe Z1Z1 = F.sqr(P.Z);
        const Fe U2 = F.mul(A.x, Z1Z1), S2 = F.mul(F.mul(A.y, P.Z), Z1Z1);
        const Fe H = F.sub(U2, P.X);
        const Fe rr = F.dbl(F.sub(S2, P.Y));
        if (Fq::is_zero(H)) {
            if (Fq::is_zero(rr)) dbl(P);
            else P = identity();
            return;
        }
        const Fe HH = F.sqr(H), I = F.dbl(F.dbl(HH)), J = F.mul(H, I), V = F.mul(P.X, I);
        const Fe X3 = F.sub(F.sub(F.sqr(rr), J), F.dbl(V));
        const Fe Y3 = F.sub(F.mul(rr, F.sub(V, X3)), F.dbl(F.mul(P.Y, J)));
        const Fe Z3 = F.sub(F.sub(F.sqr(F.add(P.Z, H)), Z1Z1), HH);
        P = Jac{X3, Y3, Z3};
    }

    Aff to_aff(const Jac& P) const {
        Aff A;
        if (is_inf(P)) return A;
        const Fe zi = F_.inv(P.Z), zi2 = F_.sqr(zi);
        A.x = F_.mul(P.X, zi2);
        A.y = F_.mul(P.Y, F_.mul(zi2, zi));
        A.inf = false;
        return A;
    }
    // Many points to affine with one inversion (Montgomery's trick).
    std::vector<Aff> to_aff(const std::vector<Jac>& P) const {
        std::vector<Aff> out(P.size());
        std::vector<Fe> pre(P.size());
        Fe acc = F_.one();
        for (size_t i = 0; i < P.size(); i++) {
            pre[i] = acc;
            if (!is_inf(P[i])) acc = F_.mul(acc, P[i].Z);
        }
        Fe inv = F_.inv(acc);
        for (size_t i = P.size(); i-- > 0;) {
            if (is_inf(P[i])) continue;
            const Fe zi = F_.mul(inv, pre[i]);
            inv = F_.mul(inv, P[i].Z);
            const Fe zi2 = F_.sqr(zi);
            out[i].x = F_.mul(P[i].X, zi2);
            out[i].y = F_.mul(P[i].Y, F_.mul(zi2, zi));
            out[i].inf = false;
        }
        return out;
    }

    // The encoding of curve.h: 1 for the identity, else 0x02 / 0x03 (y even / odd), then x.
    mpz_class encode(const Aff& A) const {
        if (A.inf) return 1;
        unsigned char buf[Curve::kEncLen];
        const mpz_class x = F_.to_mpz(A.x), y = F_.to_mpz(A.y);
        buf[0] = static_cast<unsigned char>(mpz_odd_p(y.get_mpz_t()) ? 3 : 2);
        if (!mpz_to_bytes(x, buf + 1, Curve::kEncLen - 1)) throw std::logic_error("fastcurve: encoding");
        remember(buf, A);
        return bytes_to_mpz(buf, Curve::kEncLen);
    }
    mpz_class encode(const Jac& P) const { return encode(to_aff(P)); }

    // An encoded point of G, as an affine point. Throws std::invalid_argument (as
    // Curve::decode_or_throw) if v is not one. New values are checked by curve.h.
    Aff decode(const mpz_class& v) const {
        if (v == 1) return Aff{};
        unsigned char buf[Curve::kEncLen];
        if (v <= 1 || !mpz_to_bytes(v, buf, Curve::kEncLen)) throw std::invalid_argument("not an element of G");
        auto& cache = known();
        auto it = cache.find(key(buf));
        if (it != cache.end()) return it->second;
        {
            std::shared_lock<std::shared_mutex> lk(fixed_mu_);
            auto f = fixed_.find(std::string(reinterpret_cast<const char*>(buf), Curve::kEncLen));
            if (f != fixed_.end()) return f->second->p;
        }
        Pt p = E_.decode_or_throw(v);   // all the checks of curve.h
        Bn X(BN_new()), Y(BN_new());
        if (!X || !Y || EC_POINT_get_affine_coordinates(E_.grp(), p.get(), X.get(), Y.get(), bn_ctx()) != 1)
            throw std::runtime_error("fastcurve: affine coordinates");
        Aff A;
        A.x = F_.from_mpz(from_bn(X.get()));
        A.y = F_.from_mpz(from_bn(Y.get()));
        A.inf = false;
        remember(buf, A);
        return A;
    }

    // Generators: checked once and kept for the process, with their multiples 2^(kFixedC w) P.
    static constexpr unsigned kFixedC = 10;
    static constexpr unsigned kFixedWin = (64 * L + 1 + kFixedC - 1) / kFixedC;
    struct FixedPoint { Aff p; std::vector<Aff> rows; };

    void preload(const std::vector<mpz_class>& pts) const {
        std::vector<std::string> keys;
        std::vector<Aff> aff;
        for (const mpz_class& v : pts) {
            if (v == 1) continue;
            unsigned char buf[Curve::kEncLen];
            const Aff A = decode(v);
            if (!mpz_to_bytes(v, buf, Curve::kEncLen)) throw std::invalid_argument("not an element of G");
            keys.emplace_back(reinterpret_cast<const char*>(buf), Curve::kEncLen);
            aff.push_back(A);
        }
        std::vector<std::shared_ptr<const FixedPoint>> made(aff.size());
        parallel_for(aff.size(), [&](size_t i) {
            std::vector<Jac> m(kFixedWin);
            Jac P = from_aff(aff[i]);
            for (unsigned w = 0; w < kFixedWin; w++) {
                m[w] = P;
                for (unsigned j = 0; j < kFixedC; j++) dbl(P);
            }
            auto f = std::make_shared<FixedPoint>();
            f->p = aff[i];
            f->rows = to_aff(m);
            made[i] = f;
        });
        std::unique_lock<std::shared_mutex> lk(fixed_mu_);
        for (size_t i = 0; i < keys.size(); i++) fixed_.emplace(keys[i], made[i]);
    }
    // The preloaded entry of an encoded point, or null.
    const FixedPoint* fixed(const mpz_class& v) const {
        unsigned char buf[Curve::kEncLen];
        if (v <= 1 || !mpz_to_bytes(v, buf, Curve::kEncLen)) return nullptr;
        std::shared_lock<std::shared_mutex> lk(fixed_mu_);
        auto f = fixed_.find(std::string(reinterpret_cast<const char*>(buf), Curve::kEncLen));
        return f == fixed_.end() ? nullptr : f->second.get();
    }

// sum exps[i] bases[i] + sum fexps[i] fixed[i], exponents in [0, 2^384). Pippenger with
// signed digits; fixed[] use their precomputed multiples (one set of buckets, no doublings).
    Jac msm(const std::vector<Aff>& bases, const std::vector<mpz_class>& exps,
            const std::vector<const FixedPoint*>& fixed = {}, const std::vector<mpz_class>& fexps = {}) const {
        if (bases.size() != exps.size() || fixed.size() != fexps.size()) throw std::invalid_argument("msm: size mismatch");
        Jac result = identity();
        // generic part
        {
            std::vector<size_t> live;
            unsigned bits = 1;
            for (size_t i = 0; i < bases.size(); i++)
                if (!bases[i].inf && exps[i] != 0) { live.push_back(i); bits = std::max(bits, bitlen(exps[i])); }
            const size_t n = live.size();
            if (n > 0) {
                unsigned c = 1;
                double best = -1;
                for (unsigned w = 1; w <= 16; w++) {
                    const double cost = static_cast<double>((bits + 1 + w - 1) / w) *
                                        (8.0 * static_cast<double>(n) + 27.0 * static_cast<double>(size_t(1) << (w - 1)) + 7.0 * w);
                    if (best < 0 || cost < best) { best = cost; c = w; }
                }
                const unsigned nwin = (bits + 1 + c - 1) / c;
                std::vector<int32_t> dig(static_cast<size_t>(nwin) * n);
                for (size_t k = 0; k < n; k++) recode(exps[live[k]], c, nwin, &dig[k], n);
                std::vector<Pair> pairs;
                pairs.reserve(n);
                for (long w = static_cast<long>(nwin) - 1; w >= 0; w--) {
                    for (unsigned i = 0; i < c; i++) dbl(result);
                    pairs.clear();
                    const int32_t* d = &dig[static_cast<size_t>(w) * n];
                    for (size_t k = 0; k < n; k++)
                        if (d[k]) pairs.push_back(Pair{static_cast<uint32_t>(d[k] < 0 ? -d[k] : d[k]), d[k] < 0, &bases[live[k]]});
                    if (!pairs.empty()) add(result, bucket_sum(pairs, size_t(1) << (c - 1)));
                }
            }
        }
        // fixed part
        {
            std::vector<Pair> pairs;
            std::vector<int32_t> dig(kFixedWin);
            for (size_t i = 0; i < fixed.size(); i++) {
                if (fexps[i] == 0) continue;
                recode(fexps[i], kFixedC, kFixedWin, dig.data(), 1);
                for (unsigned w = 0; w < kFixedWin; w++)
                    if (dig[w]) pairs.push_back(Pair{static_cast<uint32_t>(dig[w] < 0 ? -dig[w] : dig[w]), dig[w] < 0, &fixed[i]->rows[w]});
            }
            if (!pairs.empty()) add(result, bucket_sum(pairs, size_t(1) << (kFixedC - 1)));
        }
        return result;
    }

private:
    const Curve& E_;
    Fq F_;
    uint64_t id_;
    mutable std::shared_mutex fixed_mu_;
    mutable std::unordered_map<std::string, std::shared_ptr<const FixedPoint>> fixed_;   // preload(), by encoding

    struct Pair { uint32_t j; bool neg; const Aff* p; };   // add (neg ? -p : p) to bucket j

    // Signed digits of e in base 2^c, each in [-2^(c-1), 2^(c-1)]: out[w * stride] for w < nwin.
    static void recode(const mpz_class& e, unsigned c, unsigned nwin, int32_t* out, size_t stride) {
        u64 k[L];
        limbs_from_mpz(e, k);
        const u64 mask = (u64(1) << c) - 1, half = u64(1) << (c - 1);
        u64 carry = 0;
        for (unsigned w = 0; w < nwin; w++) {
            const unsigned pos = w * c, li = pos / 64, sh = pos % 64;
            u64 raw = 0;
            if (li < static_cast<unsigned>(L)) {
                raw = k[li] >> sh;
                if (sh + c > 64 && li + 1 < static_cast<unsigned>(L)) raw |= k[li + 1] << (64 - sh);
            }
            raw = (raw & mask) + carry;
            int32_t d;
            if (raw > half) { d = static_cast<int32_t>(raw) - static_cast<int32_t>(mask + 1); carry = 1; }
            else { d = static_cast<int32_t>(raw); carry = 0; }
            out[static_cast<size_t>(w) * stride] = d;
        }
        if (carry) throw std::logic_error("msm: exponent too large for the windows");
    }

    // sum over buckets j of j * (sum of the points put into bucket j), j = 1..nb.
    // The points of each bucket are summed as a tree: every round adds them in pairs, all
    // in affine coordinates with one inversion for the whole round (Montgomery's trick),
    // so a round halves every bucket and there are about log2(points per bucket) rounds.
    Jac bucket_sum(const std::vector<Pair>& pairs, size_t nb) const {
        const Fq& F = F_;
        // the points, grouped by bucket
        std::vector<uint32_t> cnt(nb + 2, 0), off(nb + 2, 0);
        for (const Pair& pr : pairs) cnt[pr.j]++;
        for (size_t j = 1; j <= nb + 1; j++) off[j] = off[j - 1] + cnt[j - 1];
        std::vector<Aff> cur(pairs.size()), nxt;
        {
            std::vector<uint32_t> pos(off.begin(), off.end());
            for (const Pair& pr : pairs) cur[pos[pr.j]++] = pr.neg ? neg(*pr.p) : *pr.p;
        }
        std::vector<Fe> num, den, pre;
        std::vector<uint8_t> kind;   // 0: add, 1: cancel (P = -Q)
        std::vector<uint32_t> noff(nb + 2), ncnt(nb + 2);
        for (;;) {
            bool more = false;
            for (size_t j = 0; j <= nb; j++) if (cnt[j] > 1) { more = true; break; }
            if (!more) break;
            // one addition per pair of points in a bucket; an odd last point is carried over
            size_t nops = 0;
            for (size_t j = 0; j <= nb; j++) {
                ncnt[j] = (cnt[j] + 1) / 2;
                nops += cnt[j] / 2;
            }
            noff[0] = 0;
            for (size_t j = 1; j <= nb + 1; j++) noff[j] = noff[j - 1] + ncnt[j - 1];
            nxt.assign(noff[nb + 1], Aff{});
            num.resize(nops); den.resize(nops); pre.resize(nops); kind.resize(nops);
            size_t k = 0;
            for (size_t j = 0; j <= nb; j++) {
                const Aff* in = &cur[off[j]];
                for (uint32_t i = 0; i + 1 < cnt[j]; i += 2, k++) {
                    const Aff &P = in[i], &Q = in[i + 1];
                    kind[k] = 0;
                    if (P.inf || Q.inf) { den[k] = F.one(); kind[k] = 2; }   // handled below
                    else if (!Fq::eq(P.x, Q.x)) { num[k] = F.sub(Q.y, P.y); den[k] = F.sub(Q.x, P.x); }
                    else if (Fq::eq(P.y, Q.y) && !Fq::is_zero(P.y)) {   // P = Q: doubling
                        const Fe x2 = F.sqr(P.x);
                        num[k] = F.add(F.dbl(x2), x2);
                        den[k] = F.dbl(P.y);
                    } else { den[k] = F.one(); kind[k] = 1; }            // P = -Q
                }
            }
            Fe acc = F.one();
            for (size_t i = 0; i < nops; i++) { pre[i] = acc; acc = F.mul(acc, den[i]); }
            Fe inv = F.inv(acc);
            for (size_t i = nops; i-- > 0;) {   // pre[i] becomes 1 / den[i]
                const Fe di = F.mul(inv, pre[i]);
                inv = F.mul(inv, den[i]);
                pre[i] = di;
            }
            k = 0;
            for (size_t j = 0; j <= nb; j++) {
                const Aff* in = &cur[off[j]];
                Aff* out = &nxt[noff[j]];
                uint32_t i = 0;
                for (; i + 1 < cnt[j]; i += 2, k++) {
                    const Aff &P = in[i], &Q = in[i + 1];
                    Aff& R = out[i / 2];
                    if (kind[k] == 2) { R = P.inf ? Q : P; continue; }
                    if (kind[k] == 1) { R = Aff{}; continue; }
                    const Fe lam = F.mul(num[k], pre[k]);
                    R.x = F.sub(F.sub(F.sqr(lam), P.x), Q.x);
                    R.y = F.sub(F.mul(lam, F.sub(P.x, R.x)), P.y);
                    R.inf = false;
                }
                if (i < cnt[j]) out[i / 2] = in[i];
            }
            cur.swap(nxt);
            cnt.swap(ncnt);
            off.swap(noff);
        }
        std::vector<Aff> B(nb + 1);
        for (size_t j = 1; j <= nb; j++) if (cnt[j] == 1) B[j] = cur[off[j]];
        Jac running = identity(), sum = identity();
        for (size_t j = nb; j >= 1; j--) {
            madd(running, B[j]);
            add(sum, running);
        }
        return sum;
    }

    static uint64_t next_id() {
        static std::atomic<uint64_t> n{1};
        return n++;
    }
    std::string key(const unsigned char* buf) const {
        std::string k(reinterpret_cast<const char*>(&id_), sizeof id_);
        k.append(reinterpret_cast<const char*>(buf), Curve::kEncLen);
        return k;
    }
    // Points of this curve this thread has encoded or checked, by encoding.
    static std::unordered_map<std::string, Aff>& known() {
        thread_local std::unordered_map<std::string, Aff> cache;
        return cache;
    }
    void remember(const unsigned char* buf, const Aff& A) const {
        auto& cache = known();
        if (cache.size() >= (size_t(1) << 15)) cache.clear();
        cache.emplace(key(buf), A);
    }
};

// Fixed-base table: T[i][j] = ((j + 1) 256^i) base, affine.
class FastFixedBase {
public:
    FastFixedBase(const FastCurve& C, const mpz_class& base, unsigned max_exp_bits) : C_(C), windows_((max_exp_bits + 7) / 8) {
        Jac b = C.from_aff(C.decode(base));
        std::vector<Jac> all;
        all.reserve(windows_ * 255);
        for (unsigned i = 0; i < windows_; i++) {
            Jac t = b;
            all.push_back(t);
            for (unsigned j = 2; j < 256; j++) { C.add(t, b); all.push_back(t); }
            C.add(t, b);   // 256^(i+1) base
            b = t;
        }
        T_ = C.to_aff(all);
    }
    Jac pow(const mpz_class& e) const {
        if (e < 0 || bitlen(e) > 8 * windows_) throw std::invalid_argument("FixedBase: exponent out of range");
        unsigned char bytes[64] = {0};
        size_t n = 0;
        if (e != 0) mpz_export(bytes, &n, -1, 1, 0, 0, e.get_mpz_t());
        Jac r = C_.identity();
        for (size_t i = 0; i < n; i++)
            if (bytes[i]) C_.madd(r, T_[i * 255 + bytes[i] - 1]);
        return r;
    }

private:
    const FastCurve& C_;
    unsigned windows_;
    std::vector<Aff> T_;
};

// One FastCurve per Curve object, made on first use and kept for the process.
inline std::shared_ptr<const FastCurve> fast_curve_for(const std::shared_ptr<const Curve>& E) {
    static std::mutex mu;
    static std::map<const Curve*, std::pair<std::shared_ptr<const Curve>, std::shared_ptr<const FastCurve>>> cache;
    std::lock_guard<std::mutex> lk(mu);
    auto it = cache.find(E.get());
    if (it != cache.end()) return it->second.second;
    auto f = std::make_shared<const FastCurve>(*E);
    cache[E.get()] = {E, f};   // keeps the curve alive as long as f
    return f;
}

}  // namespace fc
#endif

}  // namespace parry
