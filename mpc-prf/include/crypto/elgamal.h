// elgamal.h: sending a value to one party (hashed ElGamal in Ristretto255).
//   R = g^u, K = pk^u, c_j = m_j + H(label, pk, R, K, j), plus a Schnorr proof of u
//   bound to (label, pk, c).
// Complaint: the receiver posts K with a Chaum-Pedersen proof, and anyone can decrypt
// and judge. The proof of u stops the complaint from being a DH oracle (with a copied R),
// so the receiver complains with K only about ciphertexts whose proof is valid.
#pragma once
#include "base/crypto.h"
#include "crypto/ristretto.h"

namespace parry {

struct EcKeyPair {
    EcScalar sk;
    EcPoint pk;
    static EcKeyPair generate() {
        EcKeyPair k;
        k.sk = ec_random_scalar();
        k.pk = ec_base(k.sk);
        return k;
    }
};

// Fiat-Shamir challenge in E from a transcript.
inline EcScalar ec_challenge(Transcript& t) {
    mpz_class e = t.challenge_bits("e", 512);
    std::array<uint8_t, 64> h{};
    mpz_to_bytes(e, h.data(), h.size());
    return ec_scalar_from_hash(h.data());
}

// ---- Schnorr: I know x with X = g_hat^x ----
// `ctx` is everything the proof is bound to (it goes into the challenge).
struct SchnorrProof {
    EcPoint T{};
    EcScalar z{};
};

inline EcScalar schnorr_challenge(const Bytes& ctx, const EcPoint& X, const EcPoint& T) {
    Transcript t("schnorr-ristretto255");
    t.put_bytes(ctx.data(), ctx.size());
    t.put_bytes(X.data(), X.size());
    t.put_bytes(T.data(), T.size());
    return ec_challenge(t);
}

inline SchnorrProof schnorr_prove(const Bytes& ctx, const EcScalar& x, const EcPoint& X) {
    const EcScalar v = ec_random_scalar();
    SchnorrProof pf;
    pf.T = ec_base(v);
    pf.z = ec_scalar_add(v, ec_scalar_mul(schnorr_challenge(ctx, X, pf.T), x));
    return pf;
}

// Checks g_hat^z = T + e X (additive notation).
inline bool schnorr_verify(const Bytes& ctx, const EcPoint& X, const SchnorrProof& pf) {
    if (!ec_valid(X) || !ec_valid(pf.T)) return false;
    EcPoint l, eX, r;
    try { l = ec_base(pf.z); } catch (const std::invalid_argument&) { return false; }
    if (!ec_mul(eX, X, schnorr_challenge(ctx, X, pf.T)) || !ec_add(r, pf.T, eX)) return false;
    return l == r;
}

// ---- hashed ElGamal ----
struct HCipher {
    EcPoint R{};
    std::vector<mpz_class> c;   // one element of F_p per message element
    SchnorrProof pok;           // the sender knows u = log R
};

// Pad j for a message under `label`. The pad depends on pk and R as well as K, so a
// ciphertext cannot be moved to another receiver or combined with another R.
inline mpz_class hel_pad(const Field& F, const std::string& label, const EcPoint& pk, const EcPoint& R,
                         const EcPoint& K, size_t j) {
    Transcript t("hashed-elgamal");
    t.put_str(label);
    t.put_bytes(pk.data(), pk.size());
    t.put_bytes(R.data(), R.size());
    t.put_bytes(K.data(), K.size());
    t.put("j", static_cast<int64_t>(j));
    return t.challenge_mod("pad", F.p);
}

// What the proof of u is bound to: the label, the receiver and every element c_j.
inline Bytes hel_pok_context(const std::string& label, const EcPoint& pk, const std::vector<mpz_class>& c) {
    Writer w;
    w.str("parry-hel-pok");
    w.str(label);
    w.raw(pk.data(), pk.size());
    w.mpzs(c);
    return w.buf;
}

inline HCipher hel_encrypt(const Field& F, const std::string& label, const EcPoint& pk, const std::vector<mpz_class>& m) {
    if (!ec_valid(pk)) throw std::invalid_argument("hel_encrypt: invalid receiver key");
    const EcScalar u = ec_random_scalar();
    HCipher ct;
    ct.R = ec_base(u);
    EcPoint K;
    if (!ec_mul(K, pk, u)) throw std::logic_error("hel_encrypt: identity key");   // impossible for a valid pk
    for (size_t j = 0; j < m.size(); j++) ct.c.push_back(F.add(m[j], hel_pad(F, label, pk, ct.R, K, j)));
    ct.pok = schnorr_prove(hel_pok_context(label, pk, ct.c), u, ct.R);
    return ct;
}

// The shape of a ciphertext: `n` elements of F_p and a valid R (cheap: no proof).
inline bool hel_shape_ok(const Field& F, const HCipher& ct, size_t n) {
    if (ct.c.size() != n) return false;
    for (const mpz_class& x : ct.c)
        if (x < 0 || x >= F.p) return false;
    return ec_valid(ct.R);
}

// The public check of a ciphertext: its shape and a valid proof of u.
// A ciphertext that fails it is the sender's fault; nobody complains about it (a
// complaint about it could reveal a key that opens another ciphertext).
inline bool hel_well_formed(const Field& F, const std::string& label, const EcPoint& pk, const HCipher& ct, size_t n) {
    return hel_shape_ok(F, ct, n) && schnorr_verify(hel_pok_context(label, pk, ct.c), ct.R, ct.pok);
}

// Decryption with the one-time key K (the receiver gets K = R^sk; in a complaint K is public).
inline std::vector<mpz_class> hel_decrypt_with(const Field& F, const std::string& label, const EcPoint& pk,
                                               const HCipher& ct, const EcPoint& K) {
    std::vector<mpz_class> m;
    for (size_t j = 0; j < ct.c.size(); j++) m.push_back(F.sub(ct.c[j], hel_pad(F, label, pk, ct.R, K, j)));
    return m;
}

// K = R^sk. Call it only on a ciphertext of the right shape (hel_shape_ok); reveal K
// (make_complaint) only if its proof of u is valid as well (hel_well_formed).
inline bool hel_key(const EcKeyPair& kp, const HCipher& ct, EcPoint& K) {
    return ec_valid(ct.R) && ec_mul(K, ct.R, kp.sk);
}

// A ciphertext in a log record: R, T, z, then the elements c_j.
inline void hel_put(std::vector<mpz_class>& v, const HCipher& ct) {
    v.push_back(ec_to_mpz(ct.R));
    v.push_back(ec_to_mpz(ct.pok.T));
    v.push_back(ec_scalar_to_mpz(ct.pok.z));
    v.insert(v.end(), ct.c.begin(), ct.c.end());
}
inline constexpr size_t hel_size(size_t n) { return 3 + n; }
// Reads hel_size(n) values starting at v[at]. False if they are not encodings of points
// and a canonical scalar (then the ciphertext is malformed: the sender's fault).
inline bool hel_get(const std::vector<mpz_class>& v, size_t at, size_t n, HCipher& ct) {
    if (v.size() < at + hel_size(n)) return false;
    ct.c.assign(v.begin() + static_cast<long>(at + 3), v.begin() + static_cast<long>(at + 3 + n));
    return ec_from_mpz(v[at], ct.R) && ec_from_mpz(v[at + 1], ct.pok.T) && ec_scalar_from_mpz(v[at + 2], ct.pok.z);
}

// ---- without the proof of u (semi-honest mode: nobody complains, so no proof is needed) ----
inline HCipher hel_encrypt_plain(const Field& F, const std::string& label, const EcPoint& pk, const std::vector<mpz_class>& m) {
    if (!ec_valid(pk)) throw std::invalid_argument("hel_encrypt: invalid receiver key");
    const EcScalar u = ec_random_scalar();
    HCipher ct;
    ct.R = ec_base(u);
    EcPoint K;
    if (!ec_mul(K, pk, u)) throw std::logic_error("hel_encrypt: identity key");
    for (size_t j = 0; j < m.size(); j++) ct.c.push_back(F.add(m[j], hel_pad(F, label, pk, ct.R, K, j)));
    return ct;
}
// In a record: R, then the elements c_j.
inline void hel_put_plain(std::vector<mpz_class>& v, const HCipher& ct) {
    v.push_back(ec_to_mpz(ct.R));
    v.insert(v.end(), ct.c.begin(), ct.c.end());
}
inline constexpr size_t hel_size_plain(size_t n) { return 1 + n; }
inline bool hel_get_plain(const std::vector<mpz_class>& v, size_t at, size_t n, HCipher& ct) {
    if (v.size() < at + hel_size_plain(n)) return false;
    ct.c.assign(v.begin() + static_cast<long>(at + 1), v.begin() + static_cast<long>(at + 1 + n));
    return ec_from_mpz(v[at], ct.R);
}

// ---- Chaum-Pedersen: log_g_hat(pk) = log_R(K) ----
struct DleqProof {
    EcPoint T1, T2;
    EcScalar z;
};

// `bind` names the ciphertext the complaint is about, so the proof cannot be reused for another one.
inline EcScalar dleq_challenge(const std::string& bind, const EcPoint& pk, const EcPoint& R, const EcPoint& K,
                               const EcPoint& T1, const EcPoint& T2) {
    Transcript t("dleq-ristretto255");
    t.put_str(bind);
    for (const EcPoint* P : {&pk, &R, &K, &T1, &T2}) t.put_bytes(P->data(), P->size());
    return ec_challenge(t);
}

inline DleqProof prove_dleq(const std::string& bind, const EcKeyPair& kp, const EcPoint& R, const EcPoint& K) {
    const EcScalar u = ec_random_scalar();
    DleqProof pf;
    pf.T1 = ec_base(u);
    if (!ec_mul(pf.T2, R, u)) throw std::invalid_argument("prove_dleq: invalid R");
    const EcScalar e = dleq_challenge(bind, kp.pk, R, K, pf.T1, pf.T2);
    pf.z = ec_scalar_add(u, ec_scalar_mul(e, kp.sk));
    return pf;
}

// Checks g_hat^z = T1 + e pk and R^z = T2 + e K (additive notation).
inline bool verify_dleq(const std::string& bind, const EcPoint& pk, const EcPoint& R, const EcPoint& K, const DleqProof& pf) {
    for (const EcPoint* P : {&pk, &R, &K, &pf.T1, &pf.T2})
        if (!ec_valid(*P)) return false;
    const EcScalar e = dleq_challenge(bind, pk, R, K, pf.T1, pf.T2);
    EcPoint l1, l2, ePk, eK, r1, r2;
    try { l1 = ec_base(pf.z); } catch (const std::invalid_argument&) { return false; }
    if (!ec_mul(l2, R, pf.z) || !ec_mul(ePk, pk, e) || !ec_mul(eK, K, e)) return false;
    if (!ec_add(r1, pf.T1, ePk) || !ec_add(r2, pf.T2, eK)) return false;
    return l1 == r1 && l2 == r2;
}

// A complaint about one ciphertext: the one-time key and the proof that it is right.
struct HComplaint {
    EcPoint K;
    DleqProof proof;
};

inline HComplaint make_complaint(const std::string& bind, const EcKeyPair& kp, const HCipher& ct) {
    HComplaint cp;
    if (!hel_key(kp, ct, cp.K)) throw std::invalid_argument("make_complaint: malformed ciphertext");
    cp.proof = prove_dleq(bind, kp, ct.R, cp.K);
    return cp;
}

// A complaint in a log record: K, T1, T2, z.
inline void complaint_put(std::vector<mpz_class>& v, const HComplaint& cp) {
    v.push_back(ec_to_mpz(cp.K));
    v.push_back(ec_to_mpz(cp.proof.T1));
    v.push_back(ec_to_mpz(cp.proof.T2));
    v.push_back(ec_scalar_to_mpz(cp.proof.z));
}
inline constexpr size_t kComplaintSize = 4;
inline bool complaint_get(const std::vector<mpz_class>& v, size_t at, HComplaint& cp) {
    return v.size() >= at + kComplaintSize && ec_from_mpz(v[at], cp.K) && ec_from_mpz(v[at + 1], cp.proof.T1) &&
           ec_from_mpz(v[at + 2], cp.proof.T2) && ec_scalar_from_mpz(v[at + 3], cp.proof.z);
}

// Public judgement of a complaint. True if the SENDER is at fault: its ciphertext is not
// well formed, or K and its proof are right and the plaintext fails the check.
template <class Check>
inline bool judge_complaint(const Field& F, const std::string& label, const std::string& bind, const EcPoint& pk,
                            const HCipher& ct, size_t n, const HComplaint& cp, Check plaintext_ok) {
    if (!ec_valid(pk)) return false;          // senders never encrypt to an invalid key
    if (!hel_well_formed(F, label, pk, ct, n)) return true;
    if (!verify_dleq(bind, pk, ct.R, cp.K, cp.proof)) return false;
    return !plaintext_ok(hel_decrypt_with(F, label, pk, ct, cp.K));
}

}  // namespace parry
