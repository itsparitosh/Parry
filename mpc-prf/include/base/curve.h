// curve.h: the commitment group G, a curve y^2 = x^3 + b over a 384-bit F_q with
// exactly p points (cofactor 1, found with tools/find_curve.py). OpenSSL does the
// arithmetic here; crypto/fastcurve.h has a faster version of the same operations.
// A point travels as an integer: 1 for the identity, else its 49-byte compressed form.
// decode() accepts only this canonical form of a point on the curve.
#pragma once
#include "base/crypto.h"
#include "base/serial.h"
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <atomic>
#include <memory>
#include <string>
#include <unordered_map>

namespace parry {

struct BnFree { void operator()(BIGNUM* b) const { BN_free(b); } };
struct PtFree { void operator()(EC_POINT* p) const { EC_POINT_free(p); } };
using Bn = std::unique_ptr<BIGNUM, BnFree>;
using Pt = std::unique_ptr<EC_POINT, PtFree>;

// One BN_CTX per thread (OpenSSL contexts are not thread-safe).
inline BN_CTX* bn_ctx() {
    struct Holder { BN_CTX* c = BN_CTX_new(); ~Holder() { BN_CTX_free(c); } };
    thread_local Holder h;
    if (!h.c) throw std::runtime_error("BN_CTX_new failed");
    return h.c;
}

inline Bn to_bn(const mpz_class& x) {
    if (x < 0) throw std::invalid_argument("to_bn: negative");
    std::vector<unsigned char> b((bitlen(x) + 7) / 8 + 1);
    size_t n = 0;
    if (x != 0) mpz_export(b.data(), &n, 1, 1, 0, 0, x.get_mpz_t());
    Bn r(BN_bin2bn(b.data(), static_cast<int>(n), nullptr));
    if (!r) throw std::runtime_error("BN_bin2bn failed");
    return r;
}
inline mpz_class from_bn(const BIGNUM* b) {
    std::vector<unsigned char> buf(static_cast<size_t>(BN_num_bytes(b)) + 1);
    const int n = BN_bn2bin(b, buf.data());
    mpz_class x = 0;
    if (n > 0) mpz_import(x.get_mpz_t(), static_cast<size_t>(n), 1, 1, 0, 0, buf.data());
    return x;
}

class Curve {
public:
    static constexpr size_t kEncLen = 49;   // compressed point: 1 + 48 bytes

    Curve(const mpz_class& q, const mpz_class& b, const mpz_class& order) : q_(q), b_(b), order_(order), id_(next_id()) {
        Bn Q = to_bn(q), A = to_bn(0), B = to_bn(b);
        grp_.reset(EC_GROUP_new_curve_GFp(Q.get(), A.get(), B.get(), bn_ctx()));
        if (!grp_) throw std::runtime_error("cannot make the curve");
    }
    Curve(const Curve&) = delete;
    Curve& operator=(const Curve&) = delete;

    const mpz_class& q() const { return q_; }
    const mpz_class& b() const { return b_; }
    const mpz_class& order() const { return order_; }
    const EC_GROUP* grp() const { return grp_.get(); }

    Pt point() const {   // the identity
        Pt r(EC_POINT_new(grp()));
        if (!r) throw std::runtime_error("EC_POINT_new failed");
        EC_POINT_set_to_infinity(grp(), r.get());
        return r;
    }
    Pt copy(const EC_POINT* a) const {
        Pt r(EC_POINT_dup(a, grp()));
        if (!r) throw std::runtime_error("EC_POINT_dup failed");
        return r;
    }
    void add(EC_POINT* r, const EC_POINT* a, const EC_POINT* b) const { check(EC_POINT_add(grp(), r, a, b, bn_ctx())); }
    void dbl(EC_POINT* r, const EC_POINT* a) const { check(EC_POINT_dbl(grp(), r, a, bn_ctx())); }
    void neg(EC_POINT* r) const { check(EC_POINT_invert(grp(), r, bn_ctx())); }
    bool is_inf(const EC_POINT* a) const { return EC_POINT_is_at_infinity(grp(), a) == 1; }
    // r = k * a, for any k >= 0 (OpenSSL reduces nothing; callers pass k mod p).
    void mul(EC_POINT* r, const EC_POINT* a, const mpz_class& k) const {
        Bn K = to_bn(k);
        check(EC_POINT_mul(grp(), r, nullptr, a, K.get(), bn_ctx()));
    }

    mpz_class encode(const EC_POINT* a) const {
        if (is_inf(a)) return 1;
        unsigned char buf[kEncLen];
        if (EC_POINT_point2oct(grp(), a, POINT_CONVERSION_COMPRESSED, buf, kEncLen, bn_ctx()) != kEncLen)
            throw std::runtime_error("point encoding failed");
        remember(buf, a);   // a later decode of this value needs no square root
        return bytes_to_mpz(buf, kEncLen);
    }

    // Reads an encoded point into out. False if v is not the encoding of a point of G.
    // Recently decoded points are kept per thread, since the same commitments and
    // generators are used again and again.
    bool decode(const mpz_class& v, EC_POINT* out) const {
        if (v == 1) { EC_POINT_set_to_infinity(grp(), out); return true; }
        unsigned char buf[kEncLen];
        if (v <= 1 || !mpz_to_bytes(v, buf, kEncLen) || (buf[0] != 2 && buf[0] != 3)) return false;
        auto& cache = known();
        auto it = cache.find(key(buf));
        if (it != cache.end()) return EC_POINT_copy(out, it->second.get()) == 1;
        if (bytes_to_mpz(buf + 1, kEncLen - 1) >= q_) return false;          // x must be canonical
        if (EC_POINT_oct2point(grp(), out, buf, kEncLen, bn_ctx()) != 1) { ERR_clear_error(); return false; }   // on the curve
        if (EC_POINT_is_on_curve(grp(), out, bn_ctx()) != 1) return false;
        remember(buf, out);
        return true;
    }
    Pt decode_or_throw(const mpz_class& v) const {
        Pt r = point();
        if (!decode(v, r.get())) throw std::invalid_argument("not an element of G");
        return r;
    }

    // A point nobody knows the discrete log of: x = H(seed, counter) until x^3 + b is a
    // square, then the root with y even. Used for g, h and the Bulletproof generators.
    mpz_class hash_to_curve(const std::string& seed) const {
        Pt r = point();
        for (int64_t ctr = 0;; ctr++) {
            Transcript t("hash-to-curve");
            t.put_str(seed);
            t.put("ctr", ctr);
            Bn X = to_bn(t.challenge_mod("x", q_));
            if (EC_POINT_set_compressed_coordinates(grp(), r.get(), X.get(), 0, bn_ctx()) == 1 && !is_inf(r.get()))
                return encode(r.get());
            ERR_clear_error();
        }
    }

private:
    struct GrpFree { void operator()(EC_GROUP* g) const { EC_GROUP_free(g); } };
    mpz_class q_, b_, order_;
    uint64_t id_;   // unique per curve object, so the point cache never mixes two curves
    std::unique_ptr<EC_GROUP, GrpFree> grp_;

    static uint64_t next_id() {
        static std::atomic<uint64_t> n{1};
        return n++;
    }
    std::string key(const unsigned char* buf) const {
        std::string k(reinterpret_cast<const char*>(&id_), sizeof id_);
        k.append(reinterpret_cast<const char*>(buf), kEncLen);
        return k;
    }

    // Points this thread encoded or decoded, by curve and encoding (only real points of
    // this curve get in: encode() of a computed point, or decode() after all checks).
    static std::unordered_map<std::string, Pt>& known() {
        thread_local std::unordered_map<std::string, Pt> cache;
        return cache;
    }
    void remember(const unsigned char* buf, const EC_POINT* a) const {
        auto& cache = known();
        if (cache.size() >= (size_t(1) << 15)) cache.clear();
        cache.emplace(key(buf), copy(a));
    }

    static void check(int ok) {
        if (ok != 1) throw std::runtime_error("curve operation failed");
    }
};

}  // namespace parry
