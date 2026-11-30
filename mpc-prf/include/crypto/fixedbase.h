// fixedbase.h: base^e mod m with precomputed tables, for the few fixed bases of the
// proofs (the other server's ring-Pedersen s and t). T[k][j] = base^(j 2^(8k)), so a
// power costs one multiplication per 8 exponent bits. Gives exactly mpz_powm's value.
#pragma once
#include "base/common.h"
#include <memory>
#include <mutex>
#include <shared_mutex>

namespace parry {

class ModFixedBase {
public:
    static constexpr unsigned kW = 8;

    ModFixedBase(const mpz_class& base, const mpz_class& mod, unsigned max_bits)
        : base_(base), mod_(mod), windows_((max_bits + kW - 1) / kW) {
        if (mod <= 1 || base <= 0 || base >= mod) throw std::invalid_argument("fixed-base table: base must be in [1, mod)");
        T_.resize(windows_);
        // T[k][0] = base^(2^(w k)): the first entry of each window, in sequence (each is the
        // previous one to the power 2^w); then each window is filled in parallel.
        std::vector<mpz_class> first(windows_);
        first[0] = base % mod;
        for (size_t k = 1; k < windows_; k++) {
            mpz_class x = first[k - 1];
            for (unsigned i = 0; i < kW; i++) x = x * x % mod;
            first[k] = x;
        }
        parallel_for(windows_, [&](size_t k) {
            std::vector<mpz_class>& row = T_[k];
            row.resize((size_t(1) << kW) - 1);
            row[0] = first[k];
            for (size_t j = 1; j < row.size(); j++) row[j] = row[j - 1] * first[k] % mod;
        });
    }

    const mpz_class& base() const { return base_; }
    const mpz_class& mod() const { return mod_; }
    unsigned max_bits() const { return static_cast<unsigned>(windows_ * kW); }

    // base^e mod m for 0 <= e < 2^max_bits. False (out untouched) if e does not fit.
    bool pow(const mpz_class& e, mpz_class& out) const {
        if (e < 0 || bitlen(e) > max_bits()) return false;
        mpz_class acc = 1;
        const size_t limbs = mpz_size(e.get_mpz_t());
        const mp_limb_t* d = mpz_limbs_read(e.get_mpz_t());
        constexpr size_t per_limb = GMP_NUMB_BITS / kW;
        for (size_t k = 0; k < windows_; k++) {
            const size_t li = k / per_limb;
            if (li >= limbs) break;
            const unsigned digit = static_cast<unsigned>((d[li] >> (kW * (k % per_limb))) & ((mp_limb_t(1) << kW) - 1));
            if (digit == 0) continue;
            acc *= T_[k][digit - 1];
            acc %= mod_;
        }
        out = acc;
        return true;
    }

private:
    mpz_class base_, mod_;
    size_t windows_;
    std::vector<std::vector<mpz_class>> T_;
};

// The registered tables (a handful, made once; read from many threads).
class ModTableRegistry {
public:
    static ModTableRegistry& get() { static ModTableRegistry r; return r; }

    void add(const mpz_class& base, const mpz_class& mod, unsigned max_bits) {
        if (find(base, mod)) return;
        auto t = std::make_shared<const ModFixedBase>(base, mod, max_bits);
        std::unique_lock<std::shared_mutex> lk(mu_);
        tables_.push_back(std::move(t));
    }
    std::shared_ptr<const ModFixedBase> find(const mpz_class& base, const mpz_class& mod) const {
        std::shared_lock<std::shared_mutex> lk(mu_);
        for (const auto& t : tables_)
            if (t->base() == base && t->mod() == mod) return t;
        return nullptr;
    }
    void clear() {
        std::unique_lock<std::shared_mutex> lk(mu_);
        tables_.clear();
    }

private:
    mutable std::shared_mutex mu_;
    std::vector<std::shared_ptr<const ModFixedBase>> tables_;
};

inline void fixed_base_enable(const mpz_class& base, const mpz_class& mod, unsigned max_bits) {
    ModTableRegistry::get().add(base, mod, max_bits);
}

// base^e mod m for any integer e (a negative e needs base to be a unit mod m): with the
// registered table if there is one and e fits it, else mpz_powm. Same result either way.
inline mpz_class fixed_powm(const mpz_class& base, const mpz_class& e, const mpz_class& mod) {
    if (auto t = ModTableRegistry::get().find(base, mod)) {
        mpz_class r;
        const mpz_class ae = e < 0 ? mpz_class(-e) : e;
        if (t->pow(ae, r)) {
            if (e < 0 && mpz_invert(r.get_mpz_t(), r.get_mpz_t(), mod.get_mpz_t()) == 0)
                throw std::domain_error("fixed_powm: not a unit");
            return r;
        }
    }
    mpz_class r;
    if (e < 0) {
        mpz_class bi;
        if (mpz_invert(bi.get_mpz_t(), base.get_mpz_t(), mod.get_mpz_t()) == 0) throw std::domain_error("fixed_powm: not a unit");
        const mpz_class ne = -e;
        mpz_powm(r.get_mpz_t(), bi.get_mpz_t(), ne.get_mpz_t(), mod.get_mpz_t());
    } else {
        mpz_powm(r.get_mpz_t(), base.get_mpz_t(), e.get_mpz_t(), mod.get_mpz_t());
    }
    return r;
}

}  // namespace parry
