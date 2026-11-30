// params.h: the fixed public parameters. F_p with p = 2^128 d + 1 (Gold PRF,
// F_k(x) = (k + x)^d), the curve G with p points, and generators g, h hashed to G.
// params.txt is only a copy for reading; validate_params checks every property.
#pragma once
#include "base/curve.h"
#include <fstream>
#include <iostream>

namespace parry {

// Found by tools/find_curve.py (CM method, discriminant -3, seed 2026).
inline constexpr const char* kCurveD = "dffbf7e688460cd0ab4f701db5be7c285a4aa3b2464771b34d22c26d06728efd";
inline constexpr const char* kCurveQ =
    "dffbf7e688460cd0ab4f701db5be7c285a4aa3b2464771b5271e75aab74de3f24cbc7c8bceb6bbd616b28a426de68edb";
inline constexpr unsigned long kCurveB = 18;

struct Params {
    unsigned lambda = 0;
    mpz_class d;                    // PRF exponent
    Field F;                        // arithmetic mod p
    mpz_class q, b;                 // the curve y^2 = x^3 + b over F_q
    mpz_class g, h;                 // generators of G (encoded points, curve.h)
    std::shared_ptr<const Curve> E; // the curve itself
    const mpz_class& p() const { return F.p; }
};

inline bool is_probable_prime(const mpz_class& n) { return mpz_probab_prime_p(n.get_mpz_t(), 50) > 0; }

inline Params make_params(unsigned lambda, const mpz_class& d, const mpz_class& q, const mpz_class& b) {
    Params P;
    P.lambda = lambda;
    P.d = d;
    P.F.p = (mpz_class(1) << lambda) * d + 1;
    P.q = q;
    P.b = b;
    P.E = std::make_shared<const Curve>(q, b, P.F.p);
    P.g = P.E->hash_to_curve("generator-g");
    P.h = P.E->hash_to_curve("generator-h");
    return P;
}

// Checks every property the protocols rely on.
inline void validate_params(const Params& P) {
    const mpz_class& p = P.p();
    auto bad = [](const std::string& w) { throw std::runtime_error("invalid parameters: " + w); };
    if (P.lambda != 128 || p != (mpz_class(1) << P.lambda) * P.d + 1 || mpz_odd_p(P.d.get_mpz_t()) == 0 || !is_probable_prime(p))
        bad("p is not 2^128 d + 1, d odd, prime");
    if (!is_probable_prime(P.q) || P.q % 4 != 3 || P.q == p || !P.E || P.E->q() != P.q || P.E->b() != P.b) bad("field of the curve");
    // #E = p: [p]g = O for g != O. By Hasse #E lies in q + 1 +- 2 sqrt(q), and p is more than half
    // of that interval's top, so p is the only multiple of p there: #E = p exactly.
    mpz_class s;
    mpz_sqrt(s.get_mpz_t(), P.q.get_mpz_t());
    if (2 * p <= P.q + 1 + 2 * (s + 1)) bad("p too small for the order argument");
    Pt G = P.E->decode_or_throw(P.g), T = P.E->point();
    if (P.E->is_inf(G.get())) bad("g is the identity");
    P.E->mul(T.get(), G.get(), p);
    if (!P.E->is_inf(T.get())) bad("the curve does not have p points");
    for (unsigned k = 1; k <= 1000; k++) {   // embedding degree above 1000 (as tools/find_curve.py checks): no pairing (MOV) attack
        mpz_class t;
        mpz_powm_ui(t.get_mpz_t(), P.q.get_mpz_t(), k, p.get_mpz_t());
        if (t == 1) bad("small embedding degree");
    }
    if (P.g == P.h || P.g != P.E->hash_to_curve("generator-g") || P.h != P.E->hash_to_curve("generator-h")) bad("generators");
}

inline void save_params(const Params& P, const std::string& file) {
    std::ofstream f(file);
    f << P.lambda << "\n" << P.d.get_str(16) << "\n" << P.F.p.get_str(16) << "\n" << P.q.get_str(16) << "\n"
      << P.b.get_str(16) << "\n" << P.g.get_str(16) << "\n" << P.h.get_str(16) << "\n";
}

// params.txt: lambda, d, p, q, b, g, h (hex). It is only a copy for people to read:
// the program always uses the fixed values above, and only compares the file with them.
inline bool params_file_matches(const Params& P, const std::string& file) {
    std::ifstream f(file);
    std::string d, p, q, b, g, h;
    unsigned lambda = 0;
    if (!(f >> lambda >> d >> p >> q >> b >> g >> h)) return false;
    return lambda == P.lambda && d == P.d.get_str(16) && p == P.F.p.get_str(16) && q == P.q.get_str(16) &&
           b == P.b.get_str(16) && g == P.g.get_str(16) && h == P.h.get_str(16);
}

// The parameters: the fixed values, checked; params.txt is (re)written if it is missing or different.
inline Params get_params(const std::string& file) {
    Params P = make_params(128, mpz_class(kCurveD, 16), mpz_class(kCurveQ, 16), mpz_class(kCurveB));
    validate_params(P);
    if (!params_file_matches(P, file)) save_params(P, file);
    return P;
}

}  // namespace parry
