// dpf.h: DPFs on Remise's tree (Remise's expand, stretch_leaf, PRG and AES key, unchanged).
// Two ways to make one:
//  - dealer_gen: one party that knows the point (a writer in setup), standard BGI.
//  - dpf_prepare + dpf_gen_from: S0 and S1 together at a random point c that neither
//    knows (Doerner-shelat style, the bit-times-block products by OT). Semi-honest, as in Remise.
// Leaves are XOR shares: e_b[j] = G(s_j) xor t_j * CW, with CW = dM xor fcw_0 xor fcw_1 and
// fcw_b the XOR of all my leaf payloads, so e_0 xor e_1 is dM at c and 0 elsewhere.
#pragma once
#include "bb/ot.h"
#include "dpf_tree.hpp"   // Remise, unchanged: dpf::expand, dpf::stretch_leaf, clear_lsb, xor_if
#include <atomic>
#include <condition_variable>
#include <functional>
#include <mutex>
#include <memory>
#include <unistd.h>

namespace parry {

using block = __m128i;

inline const AES_KEY& prg_key() { static const AES_KEY k; return k; }   // Remise's fixed public AES key
inline block bxor(const block& a, const block& b) { return _mm_xor_si128(a, b); }
inline bool beq(const block& a, const block& b) { return _mm_movemask_epi8(_mm_cmpeq_epi8(a, b)) == 0xFFFF; }
inline block rand_block() {
    block b;
    random_bytes(reinterpret_cast<unsigned char*>(&b), 16);
    return b;
}
inline block rand_seed() { return ::clear_lsb(rand_block(), 0b11); }   // the form of every seed in Remise's tree

// One node -> two children (Remise's dpf::expand).
inline void expand(const block& seed, block s[2], uint8_t t[2]) { dpf::expand(prg_key(), seed, s, t); }

// Leaf payloads (Remise's dpf::stretch_leaf).
template <size_t J>
inline std::array<block, J> leaf_blocks(const block& seed) {
    std::array<block, J> out;
    dpf::stretch_leaf(prg_key(), seed, out);
    return out;
}
// The payload of a leaf: B blocks, Remise's PRG on the (cleared) leaf seed, exactly what
// Remise's stretch_leaf gives for B blocks. Leaf seeds are never expanded again, so the
// payload is independent of the tree.
inline void leaf_stream(const block& seed, uint32_t B, block* out) { dpf::PRG(prg_key(), ::clear_lsb(seed), out, B); }

namespace leaf_detail {
// Remise's PRG, blocks [q0, q0 + K) of each of 4 leaf seeds at once: the 4K AES computations
// are interleaved round by round (AES-NI then works on independent blocks instead of waiting
// on one block's latency). Exactly dpf::PRG(prg_key(), sd[i], out + K i, K, q0).
template <uint32_t K>
inline void prg4(const block sd[4], uint32_t q0, block out[4 * K]) {
    const AES_KEY& key = prg_key();   // AES-128: rounds == 10 (checked by the tests)
    block x[4 * K], ctr[K];
#pragma GCC unroll 8
    for (uint32_t q = 0; q < K; q++) ctr[q] = _mm_set_epi64x(0, static_cast<long long>(q0 + q));
#pragma GCC unroll 32
    for (uint32_t j = 0; j < 4 * K; j++) x[j] = _mm_xor_si128(_mm_xor_si128(sd[j / K], ctr[j % K]), key.rd_key[0]);
#pragma GCC unroll 9
    for (int r = 1; r < 10; r++) {
        const block rk = key.rd_key[r];
#pragma GCC unroll 32
        for (uint32_t j = 0; j < 4 * K; j++) x[j] = _mm_aesenc_si128(x[j], rk);
    }
#pragma GCC unroll 32
    for (uint32_t j = 0; j < 4 * K; j++)
        out[j] = _mm_xor_si128(_mm_xor_si128(_mm_aesenclast_si128(x[j], key.rd_key[10]), ctr[j % K]), sd[j / K]);
}
// Compile-time number of blocks K per PRG call; entries of B blocks are done in pieces of K
// (B a multiple of K), 4 leaves at a time.
template <uint32_t K>
inline void xor_many(const block* S, const uint8_t* T, size_t cnt, uint32_t B, const block* cw, block* dst) {
    block g[4 * K], sd[4];
    size_t k = 0;
    for (; k + 4 <= cnt; k += 4) {
        block mask[4];
        for (int i = 0; i < 4; i++) {
            sd[i] = ::clear_lsb(S[k + i]);
            mask[i] = cw ? _mm_set1_epi8(static_cast<char>(-(T[k + i] & 1))) : _mm_setzero_si128();
        }
        for (uint32_t q0 = 0; q0 < B; q0 += K) {
            prg4<K>(sd, q0, g);
            for (int i = 0; i < 4; i++) {
                block* out = dst + (k + i) * B + q0;
                for (uint32_t q = 0; q < K; q++) {
                    block v = g[i * K + q];
                    if (cw) v = _mm_xor_si128(v, _mm_and_si128(cw[q0 + q], mask[i]));
                    out[q] = _mm_xor_si128(out[q], v);
                }
            }
        }
    }
    for (; k < cnt; k++) {
        const block one = ::clear_lsb(S[k]);
        const block mask = cw ? _mm_set1_epi8(static_cast<char>(-(T[k] & 1))) : _mm_setzero_si128();
        block* out = dst + k * B;
        for (uint32_t q0 = 0; q0 < B; q0 += K) {
            dpf::PRG(prg_key(), one, g, K, q0);
            for (uint32_t q = 0; q < K; q++) {
                block v = g[q];
                if (cw) v = _mm_xor_si128(v, _mm_and_si128(cw[q0 + q], mask));
                out[q0 + q] = _mm_xor_si128(out[q0 + q], v);
            }
        }
    }
}
template <uint32_t K>
inline void xor_sum(const block* S, size_t cnt, uint32_t B, block* acc) {
    block g[4 * K], sd[4];
    size_t k = 0;
    for (; k + 4 <= cnt; k += 4) {
        for (int i = 0; i < 4; i++) sd[i] = ::clear_lsb(S[k + i]);
        for (uint32_t q0 = 0; q0 < B; q0 += K) {
            prg4<K>(sd, q0, g);
            for (uint32_t q = 0; q < K; q++)
                acc[q0 + q] = _mm_xor_si128(acc[q0 + q], _mm_xor_si128(_mm_xor_si128(g[q], g[K + q]), _mm_xor_si128(g[2 * K + q], g[3 * K + q])));
        }
    }
    for (; k < cnt; k++) {
        const block one = ::clear_lsb(S[k]);
        for (uint32_t q0 = 0; q0 < B; q0 += K) {
            dpf::PRG(prg_key(), one, g, K, q0);
            for (uint32_t q = 0; q < K; q++) acc[q0 + q] = _mm_xor_si128(acc[q0 + q], g[q]);
        }
    }
}
// The largest piece size in {8, 4, 2, 1} that divides B.
inline uint32_t piece(uint32_t B) { return B % 8 == 0 ? 8 : B % 4 == 0 ? 4 : B % 2 == 0 ? 2 : 1; }
}  // namespace leaf_detail

// For cnt leaves (seeds S, bits T): dst[k*B + q] ^= leaf_stream(S[k])[q] ^ (T[k] ? cw[q] : 0).
// cw == nullptr: no correction word (dst gets the payloads only; T is not read). Remise's PRG
// on the cleared leaf seed, as leaf_stream, in pieces of 8, 4, 2 or 1 blocks.
inline void leaf_xor_many(const block* S, const uint8_t* T, size_t cnt, uint32_t B, const block* cw, block* dst) {
    switch (leaf_detail::piece(B)) {
        case 8: leaf_detail::xor_many<8>(S, T, cnt, B, cw, dst); break;
        case 4: leaf_detail::xor_many<4>(S, T, cnt, B, cw, dst); break;
        case 2: leaf_detail::xor_many<2>(S, T, cnt, B, cw, dst); break;
        default: leaf_detail::xor_many<1>(S, T, cnt, B, cw, dst); break;
    }
}
// acc[q] ^= leaf_stream(S[k])[q] for all cnt leaves (fcw: the XOR of all payloads).
inline void leaf_xor_sum(const block* S, size_t cnt, uint32_t B, block* acc) {
    switch (leaf_detail::piece(B)) {
        case 8: leaf_detail::xor_sum<8>(S, cnt, B, acc); break;
        case 4: leaf_detail::xor_sum<4>(S, cnt, B, acc); break;
        case 2: leaf_detail::xor_sum<2>(S, cnt, B, acc); break;
        default: leaf_detail::xor_sum<1>(S, cnt, B, acc); break;
    }
}

// My share of a DPF over the domain [0, 2^n).
struct DpfKey {
    uint32_t n = 0;
    block root = _mm_setzero_si128();   // my root seed
    uint8_t root_t = 0;                 // S0: 0, S1: 1
    std::vector<block> cw;              // public seed correction words, one per level
    std::vector<uint8_t> tL, tR;        // public advice-bit correction words
};

inline void write_key(Writer& w, const DpfKey& k) {
    w.u64(k.n); w.block(k.root); w.u8(k.root_t); w.blocks(k.cw); w.u8s(k.tL); w.u8s(k.tR);
}
inline DpfKey read_key(Reader& r) {
    DpfKey k;
    k.n = static_cast<uint32_t>(r.u64()); k.root = r.block(); k.root_t = r.u8();
    k.cw = r.blocks(); k.tL = r.u8s(); k.tR = r.u8s();
    if (k.cw.size() != k.n || k.tL.size() != k.n || k.tR.size() != k.n) throw std::runtime_error("bad DPF key");
    return k;
}

// Worker threads made once for for_ranges (starting threads at every tree level cost more
// than the work). Used from one thread at a time, in the process that made it.
class RangePool {
public:
    static RangePool& get() { static RangePool p; return p; }

    // Runs job(k) for k = 0..parts-1 on T threads (the caller and T - 1 workers).
    // Returns false (nothing done) if the pool cannot be used now.
    bool run(size_t parts, unsigned T, const std::function<void(size_t)>& job) {
        if (in_worker() || ::getpid() != pid_) return false;
        std::unique_lock<std::mutex> busy(run_mu_, std::try_to_lock);
        if (!busy.owns_lock()) return false;
        while (workers_.size() + 1 < T) {
            const size_t id = workers_.size();
            workers_.emplace_back([this, id] { loop(id); });
        }
        {
            std::lock_guard<std::mutex> lk(mu_);
            job_ = &job; parts_ = parts; want_ = T - 1; done_ = 0; err_ = nullptr;
            next_.store(0);
            gen_++;
        }
        cv_.notify_all();
        work();
        std::unique_lock<std::mutex> lk(mu_);
        done_cv_.wait(lk, [&] { return done_ == want_; });
        job_ = nullptr;
        if (err_) std::rethrow_exception(err_);
        return true;
    }

    ~RangePool() {
        if (::getpid() != pid_) return;
        { std::lock_guard<std::mutex> lk(mu_); stop_ = true; }
        cv_.notify_all();
        for (std::thread& t : workers_) t.join();
    }

private:
    const pid_t pid_ = ::getpid();
    std::vector<std::thread> workers_;
    std::mutex run_mu_, mu_;
    std::condition_variable cv_, done_cv_;
    const std::function<void(size_t)>* job_ = nullptr;
    size_t parts_ = 0, want_ = 0, done_ = 0;
    std::atomic<size_t> next_{0};
    uint64_t gen_ = 0;
    bool stop_ = false;
    std::exception_ptr err_;

    static bool& in_worker() { thread_local bool w = false; return w; }

    void work() {
        BudgetScope one(1);   // nested parallel code runs on this thread only
        for (size_t k; (k = next_.fetch_add(1)) < parts_;) {
            try { (*job_)(k); } catch (...) {
                std::lock_guard<std::mutex> lk(mu_);
                if (!err_) err_ = std::current_exception();
            }
        }
    }

    void loop(size_t id) {
        in_worker() = true;
        uint64_t seen = 0;
        for (;;) {
            {
                std::unique_lock<std::mutex> lk(mu_);
                cv_.wait(lk, [&] { return stop_ || (gen_ != seen && id < want_); });
                if (stop_) return;
                seen = gen_;
            }
            work();
            {
                std::lock_guard<std::mutex> lk(mu_);
                done_++;
            }
            done_cv_.notify_one();
        }
    }
};

// Runs fn(lo, hi) over [0, total) in parallel chunks; small ranges run on one thread.
template <class Fn>
inline void for_ranges(size_t total, Fn fn, size_t min_chunk = 4096) {
    const size_t T = thread_budget();
    if (T <= 1 || total < 2 * min_chunk) { fn(0, total); return; }
    const size_t parts = std::min(4 * T, (total + min_chunk - 1) / min_chunk);
    const size_t step = (total + parts - 1) / parts;
    const std::function<void(size_t)> job = [&](size_t k) {
        size_t lo = k * step, hi = std::min(total, lo + step);
        if (lo < hi) fn(lo, hi);
    };
    const unsigned use = static_cast<unsigned>(std::min(T, parts));
    if (T == num_threads() && RangePool::get().run(parts, use, job)) return;
    parallel_for(parts, job);
}

// One tree level with known correction words: children of cur -> nxt.
inline void level_with_cw(const std::vector<block>& cs, const std::vector<uint8_t>& ct, std::vector<block>& ns,
                          std::vector<uint8_t>& nt, const block& cw, uint8_t cwL, uint8_t cwR) {
    const size_t nodes = cs.size();
    ns.resize(2 * nodes);
    nt.resize(2 * nodes);
    for_ranges(nodes, [&](size_t lo, size_t hi) {
        for (size_t j = lo; j < hi; j++) {
            block s[2];
            uint8_t t[2];
            expand(cs[j], s, t);
            const uint8_t pt = ct[j];
            ns[2 * j] = xor_if(s[0], cw, pt);
            nt[2 * j] = t[0] ^ (pt & cwL);
            ns[2 * j + 1] = xor_if(s[1], cw, pt);
            nt[2 * j + 1] = t[1] ^ (pt & cwR);
        }
    });
}

// All 2^n leaves of my share, the old way: one tree level at a time, a new array for
// every level. Kept as the reference that the tests compare dpf_eval_into with.
inline void dpf_eval_all_ref(const DpfKey& k, std::vector<block>& seeds, std::vector<uint8_t>& t) {
    std::vector<block> cs{k.root}, ns;
    std::vector<uint8_t> ct{k.root_t}, nt;
    for (uint32_t lv = 0; lv < k.n; lv++) {
        level_with_cw(cs, ct, ns, nt, k.cw[lv], k.tL[lv], k.tR[lv]);
        cs.swap(ns);
        ct.swap(nt);
    }
    seeds.swap(cs);
    t.swap(ct);
}

// The tree in subtrees of 2^15 leaves (they stay in cache). dpf_top expands the top
// levels once; dpf_subtree expands subtree i in place: going from the last node down,
// node j is read before 2j and 2j + 1 are written. Same leaves as the plain eval.
constexpr uint32_t kSubtreeLevels = 15;
struct DpfTop {
    uint32_t top = 0;               // levels expanded here
    std::vector<block> s;           // the 2^top subtree roots
    std::vector<uint8_t> t;
    size_t leaves_per_subtree(uint32_t n) const { return size_t(1) << (n - top); }
};
inline DpfTop dpf_top(const DpfKey& k) {
    DpfTop T;
    T.top = k.n > kSubtreeLevels ? k.n - kSubtreeLevels : 0;
    std::vector<block> cs{k.root}, ns;
    std::vector<uint8_t> ct{k.root_t}, nt;
    for (uint32_t lv = 0; lv < T.top; lv++) {
        level_with_cw(cs, ct, ns, nt, k.cw[lv], k.tL[lv], k.tR[lv]);
        cs.swap(ns);
        ct.swap(nt);
    }
    T.s = std::move(cs);
    T.t = std::move(ct);
    return T;
}
inline void dpf_subtree(const DpfKey& k, const DpfTop& T, size_t i, block* s, uint8_t* tt) {
    s[0] = T.s[i];
    tt[0] = T.t[i];
    for (uint32_t lv = T.top; lv < k.n; lv++) {
        const block cw = k.cw[lv];
        const uint8_t cwL = k.tL[lv], cwR = k.tR[lv];
        for (size_t j = size_t(1) << (lv - T.top); j-- > 0;) {
            const block sj = s[j];
            const uint8_t pt = tt[j];
            block ch[2];
            uint8_t cht[2];
            expand(sj, ch, cht);
            s[2 * j] = xor_if(ch[0], cw, pt);
            tt[2 * j] = cht[0] ^ (pt & cwL);
            s[2 * j + 1] = xor_if(ch[1], cw, pt);
            tt[2 * j + 1] = cht[1] ^ (pt & cwR);
        }
    }
}

// All 2^n leaves of my share into caller-owned arrays of 2^n seeds and 2^n bits (local, no
// communication): the subtrees, in parallel, each into its own part of the arrays.
inline void dpf_eval_into(const DpfKey& k, block* seeds, uint8_t* t) {
    const DpfTop T = dpf_top(k);
    const size_t R = T.leaves_per_subtree(k.n);
    for_ranges(T.s.size(), [&](size_t lo, size_t hi) {
        for (size_t i = lo; i < hi; i++) dpf_subtree(k, T, i, seeds + i * R, t + i * R);
    }, 1);
}

// The same into vectors (resized to 2^n).
inline void dpf_eval_all(const DpfKey& k, std::vector<block>& seeds, std::vector<uint8_t>& t) {
    seeds.resize(size_t(1) << k.n);
    t.resize(size_t(1) << k.n);
    dpf_eval_into(k, seeds.data(), t.data());
}

// ---- DPF made by ONE party that knows the point (the writer, in setup) ----
// Standard BGI generation on Remise's tree, with random roots.
// XOR leaves: e_b[j] = G(seed_j) xor t_j * fcw, and e_0 xor e_1 = value at `point`.
template <size_t J>
struct DealerDpf { DpfKey key[2]; std::array<block, J> fcw; };

template <size_t J>
inline DealerDpf<J> dealer_gen(uint32_t n, uint64_t point, const std::array<block, J>& value) {
    if (n == 0 || n > 40 || (point >> n) != 0) throw std::invalid_argument("dealer_gen: point out of range");
    DealerDpf<J> out;
    block s[2] = {rand_seed(), rand_seed()};
    uint8_t t[2] = {0, 1};
    for (int b = 0; b < 2; b++) {
        out.key[b].n = n;
        out.key[b].root = s[b];
        out.key[b].root_t = t[b];
    }
    for (uint32_t lv = 0; lv < n; lv++) {
        const uint8_t bit = (point >> (n - 1 - lv)) & 1;   // keep this side, correct the other
        block ch[2][2];
        uint8_t ct[2][2];
        expand(s[0], ch[0], ct[0]);
        expand(s[1], ch[1], ct[1]);
        const block cw = bxor(ch[0][1 - bit], ch[1][1 - bit]);
        const uint8_t cwL = ct[0][0] ^ ct[1][0] ^ bit ^ 1, cwR = ct[0][1] ^ ct[1][1] ^ bit;
        const uint8_t cwk = bit ? cwR : cwL;
        for (int b = 0; b < 2; b++) {
            out.key[b].cw.push_back(cw);
            out.key[b].tL.push_back(cwL);
            out.key[b].tR.push_back(cwR);
            const uint8_t tb = t[b];
            s[b] = xor_if(ch[b][bit], cw, tb);
            t[b] = ct[b][bit] ^ (tb & cwk);
        }
    }
    const std::array<block, J> g0 = leaf_blocks<J>(s[0]), g1 = leaf_blocks<J>(s[1]);
    for (size_t q = 0; q < J; q++) out.fcw[q] = bxor(bxor(g0[q], g1[q]), value[q]);
    return out;
}

// ---- joint DPF generation: offline (dpf_prepare) and online (dpf_gen_from) ----
// Each server picks random XOR shares of the bits of c. Every level needs one OT in each
// direction, chosen by a share of that level's bit; since c is fixed in advance these are
// random OTs made offline, and online an OT is two XORs with one-time pads. Offline, the
// bits are also turned into additive F_p shares of c.
// What one server prepares for one DPF (single use).
struct DpfPrep {
    uint32_t n = 0;
    std::vector<uint8_t> bits;                 // my XOR shares of the bits of c (bits[i] = bit i, bit 0 = least significant)
    std::vector<OTKey> recv;                   // recv[lv]: tree OT of level lv, I receive, choosing bits[n - 1 - lv]
    std::vector<std::array<OTKey, 2>> send;    // send[lv]: tree OT of level lv, I send, the peer chooses
    mpz_class c_share;                         // my additive F_p share of c (c in [0, 2^n))
};

inline void write_dpf_prep(Writer& w, const DpfPrep& p) {
    w.u64(p.n);
    for (uint8_t b : p.bits) w.u64(b);
    for (const OTKey& k : p.recv) w.raw(k.data(), k.size());
    for (const auto& k : p.send) { w.raw(k[0].data(), k[0].size()); w.raw(k[1].data(), k[1].size()); }
}
inline DpfPrep read_dpf_prep(Reader& r) {
    DpfPrep p;
    p.n = static_cast<uint32_t>(r.u64());
    if (p.n == 0 || p.n > 40) throw std::runtime_error("prep file: DPF over a wrong domain");
    p.bits.resize(p.n);
    for (uint8_t& b : p.bits) {
        const uint64_t v = r.u64();
        if (v > 1) throw std::runtime_error("prep file: malformed DPF bits");
        b = static_cast<uint8_t>(v);
    }
    p.recv.resize(p.n);
    for (OTKey& k : p.recv) r.raw(k.data(), k.size());
    p.send.resize(p.n);
    for (auto& k : p.send) { r.raw(k[0].data(), k[0].size()); r.raw(k[1].data(), k[1].size()); }
    return p;
}

// Offline: `count` DPF preparations over [0, 2^n). Three rounds for all of them.
inline std::vector<DpfPrep> dpf_prepare(Party& c, uint32_t n, size_t count) {
    if (n == 0 || n > 40) throw std::invalid_argument("dpf_prepare: domain size 2^n with 1 <= n <= 40");
    std::vector<DpfPrep> P(count);
    if (count == 0) return P;
    const int me = c.me, pe = c.peer();
    const std::string id = c.fresh_id("dpfprep");
    for (DpfPrep& p : P) {
        p.n = n;
        p.bits.resize(n);
        unsigned char rb[64];
        for (uint32_t i = 0; i < n; i++) {
            if (i % 512 == 0) random_bytes(rb, 64);
            p.bits[i] = (rb[(i % 512) / 8] >> (i % 8)) & 1;
        }
    }
    // Tree OTs: one per (DPF, level) in each direction, I choose my share of the level's bit.
    // Conversion OTs (bits -> F_p): S1 sends, S0 chooses with its bits.
    std::vector<uint8_t> choices;
    for (const DpfPrep& p : P)
        for (uint32_t lv = 0; lv < n; lv++) choices.push_back(p.bits[n - 1 - lv]);
    if (me == 0)
        for (const DpfPrep& p : P)
            for (uint32_t i = 0; i < n; i++) choices.push_back(p.bits[i]);
    const size_t tree = count * n;
    OTKeys K = ot_setup(c, choices, tree + (me == 1 ? tree : 0), id + ".ot");
    for (size_t d = 0; d < count; d++) {
        P[d].recv.assign(K.recv.begin() + static_cast<long>(d * n), K.recv.begin() + static_cast<long>((d + 1) * n));
        P[d].send.assign(K.send.begin() + static_cast<long>(d * n), K.send.begin() + static_cast<long>((d + 1) * n));
    }
    // Additive shares of c = sum 2^i (b0_i xor b1_i) = sum 2^i (b0_i + b1_i) - sum 2^(i+1) b0_i b1_i:
    // S1 offers r and r + 2^(i+1) b1_i, S0 takes the one for its bit b0_i; S0 subtracts it, S1 adds r.
    std::vector<mpz_class> va, conv_r;
    if (me == 1) {
        conv_r.resize(tree);
        for (size_t d = 0; d < count; d++)
            for (uint32_t i = 0; i < n; i++) {
                const size_t j = d * n + i;
                conv_r[j] = c.F().rand();
                const mpz_class m0 = conv_r[j];
                const mpz_class m1 = c.F().add(conv_r[j], P[d].bits[i] ? (mpz_class(1) << (i + 1)) : mpz_class(0));
                for (int which = 0; which < 2; which++) {
                    uint8_t buf[48], pad[48];
                    mpz_to_bytes(which ? m1 : m0, buf, 48);
                    ot_pad(K.send[tree + j][which], pad, 48);
                    for (int q = 0; q < 48; q++) buf[q] ^= pad[q];
                    va.push_back(bytes_to_mpz(buf, 48));
                }
            }
    }
    Round rc = c.post1(id + ".conv", va);
    const std::vector<mpz_class>& th = c.peer_values(rc);
    if (th.size() != (pe == 1 ? 2 * tree : 0)) throw Fault(pe, "DPF preparation: malformed conversion message", rc.first(pe));
    for (size_t d = 0; d < count; d++) {
        mpz_class sh = 0;
        for (uint32_t i = 0; i < n; i++) {
            const size_t j = d * n + i;
            if (P[d].bits[i]) sh += mpz_class(1) << i;
            if (me == 0) {
                uint8_t buf[48], pad[48];
                if (!mpz_to_bytes(th[2 * j + P[d].bits[i]], buf, 48))
                    throw Fault(pe, "DPF preparation: conversion ciphertext too long", rc.first(pe));
                ot_pad(K.recv[tree + j], pad, 48);
                for (int q = 0; q < 48; q++) buf[q] ^= pad[q];
                sh -= c.F().mod(bytes_to_mpz(buf, 48));
            } else {
                sh += conv_r[j];
            }
        }
        P[d].c_share = c.F().mod(sh);
    }
    return P;
}

using LeafVisitor = std::function<void(size_t d, const std::vector<block>& seeds, const std::vector<uint8_t>& t)>;

// Memory for the trees of the DPFs that are made together (they share their 2 rounds per
// level). Default 512 MiB; --dpf-mem sets it, and both servers then use the smaller of their
// two values (agree_dpf_memory, packages.h), since it decides the rounds.
inline size_t& dpf_mem_budget() {
    static size_t b = size_t(512) << 20;
    return b;
}
// Bytes of the two level arrays of one DPF in dpf_gen_from, and how many DPFs fit together.
inline size_t dpf_gen_bytes(uint32_t n, bool keep) {
    const size_t N = size_t(1) << n;
    const size_t nA = keep ? N : N / 2, nB = std::max<size_t>(1, keep ? N / 2 : N / 4);
    return (nA + nB) * (sizeof(block) + 1) + 1;
}
inline size_t dpf_gen_together(uint32_t n, size_t count, bool keep, size_t mem_budget = 0) {
    if (mem_budget == 0) mem_budget = dpf_mem_budget();
    return std::max<size_t>(1, std::min(count, mem_budget / dpf_gen_bytes(n, keep)));
}

// The DPF keys for the given preparations, 2 rounds per level for all of them together.
// visit (tests) gets my leaves; fcw gets the XOR of all my leaf payloads (B = fcw_blocks);
// leaves_out / bits_out get the corrected leaves for the update (2^n * 17 bytes each).
// Two arrays per DPF are reused for all levels. A child is corrected with its level's
// word when it is read again (the parent's t is kept in bit 1 of the child's byte).
// Without kept leaves, fcw takes the children of t = 0 nodes at the last expansion and
// re-expands only the t = 1 nodes at the end.
inline std::vector<DpfKey> dpf_gen_from(Party& c, uint32_t n, const std::vector<const DpfPrep*>& P, const LeafVisitor& visit,
                                        size_t mem_budget = 0, uint32_t fcw_blocks = 0,
                                        std::vector<std::vector<block>>* fcw = nullptr,
                                        std::vector<std::vector<block>>* leaves_out = nullptr,
                                        std::vector<std::vector<uint8_t>>* bits_out = nullptr) {
    if (n == 0 || n > 40) throw std::invalid_argument("dpf_gen_from: domain size 2^n with 1 <= n <= 40");
    const size_t count = P.size();
    std::vector<DpfKey> G(count);
    if (count == 0) return G;
    for (const DpfPrep* p : P)
        if (p->n != n || p->bits.size() != n || p->recv.size() != n || p->send.size() != n)
            throw std::runtime_error("DPF package: prepared for another domain");
    const int me = c.me, pe = c.peer();
    const size_t N = size_t(1) << n;
    if ((leaves_out == nullptr) != (bits_out == nullptr)) throw std::invalid_argument("dpf_gen_from: leaves and bits together");
    const bool keep = static_cast<bool>(visit) || leaves_out != nullptr;   // store the leaves (visitor, or for the caller)?
    const size_t nA = keep ? N : N / 2, nB = std::max<size_t>(1, keep ? N / 2 : N / 4);
    const size_t chunk = dpf_gen_together(n, count, keep, mem_budget);
    const std::string id = c.fresh_id("dpfgen");
    if (fcw) {
        if (fcw_blocks == 0) throw std::invalid_argument("dpf_gen_from: fcw needs the entry size");
        fcw->assign(count, std::vector<block>(fcw_blocks, _mm_setzero_si128()));
    }
    if (leaves_out) { leaves_out->assign(count, {}); bits_out->assign(count, {}); }

    // the trees of the DPFs of one chunk, reused by every chunk
    std::vector<std::vector<block>> Sd(std::min(chunk, count)), Sb(Sd.size());   // arrays A and B
    std::vector<std::vector<uint8_t>> Td(Sd.size()), Tb(Sd.size());
    for (size_t d = 0; d < Sd.size(); d++) { Sd[d].resize(nA); Td[d].resize(nA); Sb[d].resize(nB); Tb[d].resize(nB); }
    auto level_arrays = [&](size_t d, uint32_t lv, block*& s, uint8_t*& t) {   // where level lv of DPF d lives
        if (!keep && lv == n) { s = nullptr; t = nullptr; return; }        // the leaves are not stored
        if ((keep ? n - lv : n - 1 - lv) % 2 == 0) { s = Sd[d].data(); t = Td[d].data(); }
        else { s = Sb[d].data(); t = Tb[d].data(); }
    };

    for (size_t d0 = 0; d0 < count; d0 += chunk) {
        const size_t m = std::min(chunk, count - d0);
        const std::string cid = id + ".c" + std::to_string(d0);
        for (size_t d = 0; d < m; d++) {
            DpfKey& k = G[d0 + d];
            k.n = n;
            k.root = rand_seed();
            k.root_t = static_cast<uint8_t>(me);
            block* s0;
            uint8_t* t0;
            level_arrays(d, 0, s0, t0);
            s0[0] = k.root;
            t0[0] = k.root_t;   // bit 1 (the parent's t) is 0: the root needs no correction
        }
        for (uint32_t lv = 0; lv < n; lv++) {
            // ---- expand every node (correcting it first with the previous level's word),
            //      XOR of all left and of all right children ----
            const size_t nodes = size_t(1) << lv;
            std::vector<block> Ls(m), Rs(m);
            std::vector<uint8_t> tLs(m), tRs(m);
            for (size_t d = 0; d < m; d++) {
                const DpfKey& k = G[d0 + d];
                block *cs, *ns;
                uint8_t *ct, *nt;
                level_arrays(d, lv, cs, ct);
                level_arrays(d, lv + 1, ns, nt);
                const block pcw = lv ? k.cw[lv - 1] : _mm_setzero_si128();
                const uint8_t pL = lv ? k.tL[lv - 1] : 0, pR = lv ? k.tR[lv - 1] : 0;
                // last level, leaves not stored: the payloads of the children of t = 0 nodes go
                // into fcw now (they need no correction); the rest after the last rounds
                const bool early = fcw && !keep && lv == n - 1;
                const uint32_t FB = fcw_blocks;
                std::mutex mu;
                block accL = _mm_setzero_si128(), accR = _mm_setzero_si128();
                uint8_t aL = 0, aR = 0;
                for_ranges(nodes, [&](size_t lo, size_t hi) {
                    block l = _mm_setzero_si128(), r = _mm_setzero_si128();
                    uint8_t xl = 0, xr = 0;
                    std::vector<block> facc(early ? FB : 0, _mm_setzero_si128());
                    block fl[128];
                    size_t nf = 0;
                    for (size_t j = lo; j < hi; j++) {
                        const uint8_t flag = ct[j] >> 1;                       // the parent's corrected t
                        const block sj = xor_if(cs[j], pcw, flag);
                        const uint8_t tj = (ct[j] & 1) ^ (flag & ((j & 1) ? pR : pL));
                        block ch[2];
                        uint8_t cht[2];
                        expand(sj, ch, cht);
                        if (ns) {
                            ns[2 * j] = ch[0]; nt[2 * j] = static_cast<uint8_t>(cht[0] | (tj << 1));
                            ns[2 * j + 1] = ch[1]; nt[2 * j + 1] = static_cast<uint8_t>(cht[1] | (tj << 1));
                        }
                        l = bxor(l, ch[0]); r = bxor(r, ch[1]);
                        xl ^= cht[0]; xr ^= cht[1];
                        if (early && tj == 0) {
                            fl[nf++] = ch[0];
                            fl[nf++] = ch[1];
                            if (nf == 128) { leaf_xor_sum(fl, nf, FB, facc.data()); nf = 0; }
                        }
                    }
                    if (early && nf) leaf_xor_sum(fl, nf, FB, facc.data());
                    std::lock_guard<std::mutex> lk(mu);
                    accL = bxor(accL, l); accR = bxor(accR, r); aL ^= xl; aR ^= xr;
                    if (early) {
                        std::vector<block>& out = (*fcw)[d0 + d];
                        for (uint32_t q = 0; q < FB; q++) out[q] = bxor(out[q], facc[q]);
                    }
                });
                Ls[d] = accL; Rs[d] = accR; tLs[d] = aL; tRs[d] = aR;
            }
            // ---- round (a): OT messages (rho, rho xor Delta) for the peer, under the
            //      prepared pads (the peer's choice is its share of this level's bit) ----
            std::vector<block> rho(m);
            std::vector<mpz_class> va;
            for (size_t d = 0; d < m; d++) {
                const DpfPrep& p = *P[d0 + d];
                rho[d] = rand_block();
                block delta = bxor(Ls[d], Rs[d]);
                block p0, p1;
                ot_pad(p.send[lv][0], reinterpret_cast<uint8_t*>(&p0), 16);
                ot_pad(p.send[lv][1], reinterpret_cast<uint8_t*>(&p1), 16);
                block e0 = bxor(rho[d], p0), e1 = bxor(bxor(rho[d], delta), p1);
                va.push_back(bytes_to_mpz(reinterpret_cast<uint8_t*>(&e0), 16));
                va.push_back(bytes_to_mpz(reinterpret_cast<uint8_t*>(&e1), 16));
            }
            Round ra = c.post1(cid + ".L" + std::to_string(lv), va);
            const std::vector<mpz_class>& tha = c.peer_values(ra);
            if (tha.size() != 2 * m) throw Fault(pe, "DPF generation: malformed OT message", ra.first(pe));
            auto get_block = [&](const mpz_class& x, block& out) {
                if (!mpz_to_bytes(x, reinterpret_cast<uint8_t*>(&out), 16))
                    throw Fault(pe, "DPF generation: OT ciphertext too long", ra.first(pe));
            };
            // ---- my OT outputs, then my XOR share of cw and of the advice bits ----
            std::vector<mpz_class> vb;
            std::vector<block> w(m);
            std::vector<uint8_t> aLb(m), aRb(m);
            for (size_t d = 0; d < m; d++) {
                const DpfPrep& p = *P[d0 + d];
                const uint8_t gam = p.bits[n - 1 - lv];   // my share of the bit for this level
                block e, pad;
                get_block(tha[2 * d + gam], e);
                ot_pad(p.recv[lv], reinterpret_cast<uint8_t*>(&pad), 16);
                block o = bxor(e, pad);                            // = rho' xor (gam * Delta')
                block delta = bxor(Ls[d], Rs[d]);
                w[d] = bxor(bxor(Rs[d], gam ? delta : _mm_setzero_si128()), bxor(o, rho[d]));
                // test hook; bit 64, since an expansion ignores the two low bits of a seed
                if (c.cheat("dpf.cw")) w[d] = bxor(w[d], _mm_set_epi64x(1, 0));
                aLb[d] = tLs[d] ^ gam;
                aRb[d] = tRs[d] ^ gam;
                vb.push_back(bytes_to_mpz(reinterpret_cast<uint8_t*>(&w[d]), 16));
                vb.push_back(mpz_class(2 * aLb[d] + aRb[d]));
            }
            // ---- round (b): open cw and the advice correction bits ----
            Round rb = c.post1(cid + ".C" + std::to_string(lv), vb);
            const std::vector<mpz_class>& thb = c.peer_values(rb);
            if (thb.size() != 2 * m) throw Fault(pe, "DPF generation: malformed correction message", rb.first(pe));
            for (size_t d = 0; d < m; d++) {
                block wp;
                if (!mpz_to_bytes(thb[2 * d], reinterpret_cast<uint8_t*>(&wp), 16) || thb[2 * d + 1] < 0 || thb[2 * d + 1] > 3)
                    throw Fault(pe, "DPF generation: malformed correction message", rb.first(pe));
                const uint8_t ap = static_cast<uint8_t>(thb[2 * d + 1].get_ui());
                const block cw = bxor(w[d], wp);
                const uint8_t cwL = aLb[d] ^ (ap >> 1) ^ 1;   // tL_0 xor tL_1 xor c_k xor 1
                const uint8_t cwR = aRb[d] ^ (ap & 1);        // tR_0 xor tR_1 xor c_k
                DpfKey& k = G[d0 + d];
                k.cw.push_back(cw); k.tL.push_back(cwL); k.tR.push_back(cwR);
                // the children are corrected when they are read again (see above)
            }
        }
        // ---- the leaves kept: correct them with the last level's word, and add their
        //      payloads to fcw in the same pass ----
        for (size_t d = 0; keep && d < m; d++) {
            const DpfKey& k = G[d0 + d];
            block* sd = Sd[d].data();
            uint8_t* td = Td[d].data();
            const block pcw = k.cw[n - 1];
            const uint8_t pL = k.tL[n - 1], pR = k.tR[n - 1];
            const uint32_t FB = fcw ? fcw_blocks : 0;
            std::mutex mu;
            for_ranges(N, [&](size_t lo, size_t hi) {
                for (size_t j = lo; j < hi; j++) {
                    const uint8_t flag = td[j] >> 1;
                    sd[j] = xor_if(sd[j], pcw, flag);
                    td[j] = (td[j] & 1) ^ (flag & ((j & 1) ? pR : pL));
                }
                if (FB == 0) return;
                std::vector<block> acc(FB, _mm_setzero_si128());
                leaf_xor_sum(sd + lo, hi - lo, FB, acc.data());
                std::lock_guard<std::mutex> lk(mu);
                std::vector<block>& out = (*fcw)[d0 + d];
                for (uint32_t q = 0; q < FB; q++) out[q] = bxor(out[q], acc[q]);
            });
        }
        for (size_t d = 0; keep && visit && d < m; d++) visit(d0 + d, Sd[d], Td[d]);
        if (leaves_out)   // hand the leaves over; the next chunk gets fresh arrays
            for (size_t d = 0; d < m; d++) {
                (*leaves_out)[d0 + d] = std::move(Sd[d]);
                (*bits_out)[d0 + d] = std::move(Td[d]);
                if (d0 + chunk < count) { Sd[d].resize(nA); Td[d].resize(nA); }
            }
        // ---- leaves not kept: the rest of my fcw, from the nodes of level n - 1 with t = 1
        //      (stored as read at the last expansion: corrected with the word of level n - 2
        //      when read); their children, corrected with the last word, are the leaves ----
        for (size_t d = 0; fcw && !keep && d < m; d++) {
            const DpfKey& k = G[d0 + d];
            const uint32_t B = fcw_blocks;
            std::mutex mu;
            std::vector<block>& out = (*fcw)[d0 + d];
            block* cs;
            uint8_t* ct;
            level_arrays(d, n - 1, cs, ct);
            const block pcw = n >= 2 ? k.cw[n - 2] : _mm_setzero_si128();
            const uint8_t pL = n >= 2 ? k.tL[n - 2] : 0, pR = n >= 2 ? k.tR[n - 2] : 0;
            const block lcw = k.cw[n - 1];
            for_ranges(N / 2, [&](size_t lo, size_t hi) {
                std::vector<block> acc(B, _mm_setzero_si128());
                block leaves[128];
                size_t nl = 0;
                for (size_t j = lo; j < hi; j++) {
                    const uint8_t flag = ct[j] >> 1;
                    const uint8_t tj = (ct[j] & 1) ^ (flag & ((j & 1) ? pR : pL));
                    if (tj == 0) continue;   // done at the last expansion
                    const block sj = xor_if(cs[j], pcw, flag);
                    block ch[2];
                    uint8_t cht[2];
                    expand(sj, ch, cht);
                    leaves[nl++] = bxor(ch[0], lcw);
                    leaves[nl++] = bxor(ch[1], lcw);
                    if (nl == 128) { leaf_xor_sum(leaves, nl, B, acc.data()); nl = 0; }
                }
                if (nl) leaf_xor_sum(leaves, nl, B, acc.data());
                std::lock_guard<std::mutex> lk(mu);
                for (uint32_t q = 0; q < B; q++) out[q] = bxor(out[q], acc[q]);
            });
        }
    }
    return G;
}

// Result of a whole joint generation (both parts at once), for one DPF (tests).
struct DpfGen {
    DpfKey key;
    std::vector<uint8_t> bits;   // my XOR shares of the bits of c (bits[i] = bit i, bit 0 = least significant)
    mpz_class c_share;           // my additive F_p share of c (c in [0, 2^n))
    std::vector<block> fcw;      // my fcw for entries of fcw_blocks blocks (if fcw_blocks > 0)
};

inline std::vector<DpfGen> dpf_gen(Party& c, uint32_t n, size_t count, const LeafVisitor& visit, size_t mem_budget = 0,
                                   uint32_t fcw_blocks = 0) {
    const std::vector<DpfPrep> P = dpf_prepare(c, n, count);
    std::vector<const DpfPrep*> pp;
    for (const DpfPrep& p : P) pp.push_back(&p);
    std::vector<std::vector<block>> fcw;
    std::vector<DpfKey> K = dpf_gen_from(c, n, pp, visit, mem_budget, fcw_blocks, fcw_blocks ? &fcw : nullptr);
    std::vector<DpfGen> G(count);
    for (size_t d = 0; d < count; d++) G[d] = {std::move(K[d]), P[d].bits, P[d].c_share, fcw_blocks ? fcw[d] : std::vector<block>{}};
    return G;
}

}  // namespace parry
