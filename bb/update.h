// update.h: the local update of my share of D (one XOR pass).
// For an accepted write (key k, shift o, correction word CW) entry i gets
// G(s_j) xor t_j * CW with j = (i - o) mod N. The keys are expanded subtree by subtree
// (2^15 leaves) while D is walked in blocks, all writes of an epoch in one pass.
// Semi-honest, as in Remise. On an exception D is half updated: the caller drops it.
#pragma once
#include "bb/dpf.h"
#include <chrono>
#include <mutex>

namespace parry {

struct UpdateJob {
    const DpfKey* key = nullptr;
    uint64_t o = 0;               // the shift: leaf j goes to entry (j + o) mod N
    const block* cw = nullptr;    // the correction word, B blocks
    const block* leaves = nullptr;  // if set: all 2^n leaves of the key, kept from its generation
    const uint8_t* bits = nullptr;  //   (dpf_gen_from), and their bits: no expansion here
};

namespace update_detail {

using clk = std::chrono::steady_clock;

// The last two subtrees of one key that a worker expanded.
struct SubtreeCache {
    size_t id[2] = {SIZE_MAX, SIZE_MAX};
    std::vector<block> s[2];
    std::vector<uint8_t> t[2];
    // The slot that holds subtree `want` (expanded now if needed, never into slot `keep`).
    int get(const DpfKey& k, const DpfTop& T, size_t R, size_t want, int keep, double& expand) {
        for (int q = 0; q < 2; q++)
            if (id[q] == want) return q;
        const int q = keep == 0 ? 1 : 0;
        if (s[q].size() != R) { s[q].resize(R); t[q].resize(R); }
        const auto t0 = clk::now();
        dpf_subtree(k, T, want, s[q].data(), t[q].data());
        expand += std::chrono::duration<double>(clk::now() - t0).count();
        id[q] = want;
        return q;
    }
};

// The leaves of job for the entries i0 .. i0 + R - 1 (i0 a multiple of R), as at most two
// runs of consecutive leaves: fn(k0, seeds, bits, cnt) gives the leaves of entries
// i0 + k0 .. i0 + k0 + cnt - 1, first k0 = 0, then (if any) k0 = R - r.
template <class Fn>
inline void block_leaves(const UpdateJob& job, const DpfTop& T, SubtreeCache& cache, uint64_t N, size_t R, uint64_t i0,
                         double& expand, Fn&& fn) {
    const size_t nsub = N / R;
    const uint64_t x = (i0 + N - job.o) & (N - 1);   // the leaf for entry i0
    if (job.leaves) {   // kept leaves: [x, x + R) mod N, at most two runs
        const size_t first = static_cast<size_t>(std::min<uint64_t>(R, N - x));
        fn(size_t(0), job.leaves + x, job.bits + x, first);
        if (first < R) fn(first, job.leaves, job.bits, R - first);
        return;
    }
    const size_t s1 = x / R, r = x % R, s2 = (s1 + 1) % nsub;
    const int q1 = cache.get(*job.key, T, R, s1, -1, expand);
    fn(size_t(0), cache.s[q1].data() + r, cache.t[q1].data() + r, R - r);
    if (r == 0) return;
    const int q2 = cache.get(*job.key, T, R, s2, q1, expand);   // the same subtree if nsub == 1
    fn(R - r, cache.s[q2].data(), cache.t[q2].data(), r);
}

inline size_t subtree_leaves(uint32_t nw) { return size_t(1) << std::min<uint32_t>(nw, kSubtreeLevels); }
constexpr size_t kPassGroup = 64;   // writes per pass over D: bounds the subtree caches (1.1 MB per write and worker)
constexpr size_t kMinBlocks = 4;    // blocks of D per worker range at least

}  // namespace update_detail

// The update for all jobs (the accepted writes of an epoch) at once, into my share db
// (2^nw entries of B blocks).
inline void update_xor(uint32_t nw, uint32_t B, const std::vector<UpdateJob>& jobs, std::vector<block>& db,
                       double* expand_cpu = nullptr) {
    using namespace update_detail;
    const uint64_t N = uint64_t(1) << nw;
    const size_t J = jobs.size();
    if (db.size() != N * B) throw std::runtime_error("update: database share has the wrong size");
    if (J == 0) return;
    std::vector<DpfTop> tops(J);
    for (size_t a = 0; a < J; a++) {
        if (jobs[a].key->n != nw) throw std::runtime_error("write package: DPF over the wrong domain");
        if (jobs[a].o >= N) throw std::runtime_error("update: shift out of range");
        if (!jobs[a].cw) throw std::runtime_error("update: no correction word");
        if ((jobs[a].leaves == nullptr) != (jobs[a].bits == nullptr)) throw std::runtime_error("update: leaves without bits");
        if (!jobs[a].leaves) tops[a] = dpf_top(*jobs[a].key);
    }
    const size_t R = subtree_leaves(nw), nblocks = N / R;
    double expand_total = 0;
    std::mutex mu;
    for (size_t g0 = 0; g0 < J; g0 += kPassGroup) {
        const size_t g1 = std::min(J, g0 + kPassGroup), G = g1 - g0;
        for_ranges(nblocks, [&](size_t lo, size_t hi) {
            std::vector<SubtreeCache> cache(G);
            double expand = 0;
            for (size_t b = lo; b < hi; b++) {
                const uint64_t i0 = uint64_t(b) * R;
                block* dst = &db[i0 * B];
                for (size_t g = 0; g < G; g++) {
                    const size_t a = g0 + g;
                    block_leaves(jobs[a], tops[a], cache[g], N, R, i0, expand,
                                 [&](size_t k0, const block* S, const uint8_t* Tb, size_t cnt) {
                        leaf_xor_many(S, Tb, cnt, B, jobs[a].cw, dst + k0 * B);
                    });
                }
            }
            std::lock_guard<std::mutex> lk(mu);
            expand_total += expand;
        }, kMinBlocks);
    }
    if (expand_cpu) *expand_cpu += expand_total;
}

}  // namespace parry
