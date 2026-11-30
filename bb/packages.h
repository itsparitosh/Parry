// packages.h: preprocessing packages and the prep file (<dir>/s<b>.prep).
//   SetupPackage (one per index):    setup mask <r> with r^d = 1, one triple.
//   AuthPackage (one per request):   write mask (<r>, <v> = <r^-d>), <zeta>, 3 triples.
//   DpfPackage (one per accepted write, "write package"): the random point c (bit shares,
//       <c>), the shift mask <mu>, and either the DPF at c with my fcw (--dpf-mode pre) or
//       the random OTs to make it online (--dpf-mode online).
// All packages are single use: take_* moves a counter and saves the file before use.
// The DPF material is semi-honest, as in Remise.
#pragma once
#include "bb/dpf.h"
#include "prep/mta.h"
#include <mutex>

namespace parry {

struct SetupPackage { CShared r; Triple t; };
struct AuthPackage {
    WriteMask mask;
    Triple t_prf, t_u, t_z;
    CShared zeta;
};
struct DpfPackage {
    bool ready = false;           // preprocessed: the DPF is made (key, fcw); else made online from prep
    DpfPrep prep;                 // online: my shares of the bits of c and the OT pads (single use)
    DpfKey key;                   // preprocessed: my key of the DPF at c
    std::vector<block> fcw;       // preprocessed: my fcw (B blocks)
    CShared c, mu;
};

struct Prep {
    std::vector<SetupPackage> sp;
    std::vector<AuthPackage> ap;
    std::vector<DpfPackage> dp;
    uint64_t sp_next = 0, ap_next = 0, dp_next = 0;   // first unused package of each kind
    uint32_t B = 0;                                   // entry size (blocks) the write packages were made for
};

// My part of the shift mask mu: the opened offset is i* + N - c + N*mu, and mu
// (kappa + 1 bits after adding both parts) is 2^kappa times larger than the index
// range, so it hides whether i* >= c up to 2^-kappa.
inline mpz_class rand_shift_mask() { return rand_below(mpz_class(1) << kStatBits); }

// n setup packages: one batch with n setup masks and n triples.
inline std::vector<SetupPackage> gen_setup_packages(Party& c, size_t n, PrepStats* stats = nullptr) {
    std::vector<SetupPackage> out(n);
    if (n == 0) return out;
    PrepBatch B = gen_prep_batch(c, n, 0, n, 0, stats);
    for (size_t i = 0; i < n; i++) { out[i].r = B.smasks[i]; out[i].t = B.triples[i]; }
    return out;
}

// n authorization packages: one batch with n write masks, n zetas and 3n triples.
inline std::vector<AuthPackage> gen_auth_packages(Party& c, size_t n, PrepStats* stats = nullptr) {
    std::vector<AuthPackage> out(n);
    if (n == 0) return out;
    PrepBatch B = gen_prep_batch(c, 3 * n, n, 0, n, stats);
    for (size_t i = 0; i < n; i++) {
        AuthPackage& a = out[i];
        a.mask = B.wmasks[i];
        a.t_prf = B.triples[3 * i];
        a.t_u = B.triples[3 * i + 1];
        a.t_z = B.triples[3 * i + 2];
        a.zeta = B.zetas[i];
    }
    return out;
}

// Seconds and bytes of a write package's parts (for the report). gen: the random OTs and the
// F_p shares of the point c; commit: the sharings of c and mu; dpf: making the DPF and its
// fcw (preprocessed packages only).
struct DpfStats { double gen = 0, commit = 0, dpf = 0; uint64_t b_gen = 0, b_commit = 0, b_dpf = 0; };

enum class DpfMode { Pre, Online };
inline DpfMode& dpf_mode() {   // --dpf-mode; both servers must use the same (checked where it matters)
    static DpfMode m = DpfMode::Pre;
    return m;
}

// n write packages: random points c with their OTs, <c> and <mu>, and (pre mode) the DPF
// at c with my fcw. The OT pads of a preprocessed package are used up and not kept.
inline std::vector<DpfPackage> gen_dpf_packages(Party& c, size_t n, uint32_t nw, uint32_t B, DpfMode mode,
                                                DpfStats* dstats = nullptr) {
    using clk = std::chrono::steady_clock;
    std::vector<DpfPackage> out(n);
    if (n == 0) return out;
    if (B == 0) throw std::invalid_argument("gen_dpf_packages: B >= 1");
    auto bytes = [&] { return c.ch ? c.ch->stats.total() : 0; };
    uint64_t b0 = bytes();
    auto t0 = clk::now();
    std::vector<DpfPrep> G = dpf_prepare(c, nw, n);
    const double t_gen = std::chrono::duration<double>(clk::now() - t0).count();
    const uint64_t b_gen = bytes() - b0;
    b0 = bytes();
    t0 = clk::now();
    std::vector<mpz_class> mine(2 * n);
    for (size_t i = 0; i < n; i++) { mine[2 * i] = G[i].c_share; mine[2 * i + 1] = rand_shift_mask(); }
    std::vector<CShared> cs = share_fresh(c, mine, c.fresh_id("dpfshares"));
    const double t_commit = std::chrono::duration<double>(clk::now() - t0).count();
    const uint64_t b_commit = bytes() - b0;
    b0 = bytes();
    t0 = clk::now();
    if (mode == DpfMode::Pre) {
        std::vector<const DpfPrep*> pp(n);
        for (size_t i = 0; i < n; i++) pp[i] = &G[i];
        std::vector<std::vector<block>> fcw;
        std::vector<DpfKey> K = dpf_gen_from(c, nw, pp, LeafVisitor{}, 0, B, &fcw);
        for (size_t i = 0; i < n; i++) {
            out[i].ready = true;
            out[i].key = std::move(K[i]);
            out[i].fcw = std::move(fcw[i]);
        }
    }
    if (dstats) {
        dstats->gen += t_gen;
        dstats->commit += t_commit;
        dstats->dpf += std::chrono::duration<double>(clk::now() - t0).count();
        dstats->b_gen += b_gen;
        dstats->b_commit += b_commit;
        dstats->b_dpf += bytes() - b0;
    }
    for (size_t i = 0; i < n; i++) {
        DpfPackage& w = out[i];
        w.c = cs[2 * i];
        w.mu = cs[2 * i + 1];
        if (!w.ready) {
            w.prep = std::move(G[i]);
        } else {   // used up: keep only the domain (the pads must never be used again)
            w.prep = DpfPrep{};
            w.prep.n = nw;
        }
    }
    return out;
}

// Both servers make DPFs (offline for preprocessed write packages, or online in the write
// phase) with the smaller of their two memory settings (dpf.h): the setting decides how many
// DPFs share their rounds, which must be the same on both sides. One round, once per run,
// before the first DPF is made.
inline void agree_dpf_memory(Party& c) {
    Round r = c.post1("dpf.mem", {mpz_class(static_cast<unsigned long>(dpf_mem_budget() >> 20))});
    const std::vector<mpz_class>& th = c.peer_values(r);
    if (th.size() != 1 || th[0] < 1) throw std::runtime_error("the other server sent no valid --prep-mem");
    if (th[0] < static_cast<unsigned long>(dpf_mem_budget() >> 20)) dpf_mem_budget() = size_t(th[0].get_ui()) << 20;
}

// ---- Many packages, in chunks ----
// A batch keeps its proofs on the log, so packages are made kPrepChunk at a time and
// the log is moved to its file after each chunk (Log::spill).
constexpr size_t kPrepChunk = 64;

template <class Pkg, class Gen>
inline std::vector<Pkg> gen_chunked(Party& c, size_t n, const Gen& gen) {
    std::vector<Pkg> out;
    out.reserve(n);
    for (size_t done = 0; done < n;) {
        const size_t k = std::min(kPrepChunk, n - done);
        for (Pkg& x : gen(k)) out.push_back(std::move(x));
        done += k;
        c.log.spill();
    }
    return out;
}
inline std::vector<SetupPackage> gen_setup_packages_chunked(Party& c, size_t n, PrepStats* stats = nullptr) {
    return gen_chunked<SetupPackage>(c, n, [&](size_t k) { return gen_setup_packages(c, k, stats); });
}
inline std::vector<AuthPackage> gen_auth_packages_chunked(Party& c, size_t n, PrepStats* stats = nullptr) {
    return gen_chunked<AuthPackage>(c, n, [&](size_t k) { return gen_auth_packages(c, k, stats); });
}
inline std::vector<DpfPackage> gen_dpf_packages_chunked(Party& c, size_t n, uint32_t nw, uint32_t B, DpfMode mode,
                                                        DpfStats* dstats = nullptr) {
    return gen_chunked<DpfPackage>(c, n, [&](size_t k) { return gen_dpf_packages(c, k, nw, B, mode, dstats); });
}

// ---- prep file ----
inline std::string prep_path(const std::string& dir, int b) { return dir + "/s" + std::to_string(b) + ".prep"; }

inline void save_prep(const std::string& dir, int b, const Prep& p) {
    Writer w;
    w.str("parry-bb-prep-v6");
    w.u64(p.B);
    w.u64(p.sp_next); w.u64(p.ap_next); w.u64(p.dp_next);
    w.u64(p.sp.size());
    for (const SetupPackage& s : p.sp) { write_cs(w, s.r); write_triple(w, s.t); }
    w.u64(p.ap.size());
    for (const AuthPackage& a : p.ap) {
        write_cs(w, a.mask.r); write_cs(w, a.mask.v);
        write_triple(w, a.t_prf); write_triple(w, a.t_u); write_triple(w, a.t_z);
        write_cs(w, a.zeta);
    }
    w.u64(p.dp.size());
    for (const DpfPackage& x : p.dp) {
        w.u8(x.ready ? 1 : 0);
        if (x.ready) { write_key(w, x.key); w.blocks(x.fcw); }
        else write_dpf_prep(w, x.prep);
        write_cs(w, x.c); write_cs(w, x.mu);
    }
    save_file(prep_path(dir, b), w.buf);
}

inline Prep load_prep(const std::string& dir, int b) {
    Prep p;
    if (!file_exists(prep_path(dir, b))) return p;
    Bytes buf = load_file(prep_path(dir, b));
    Reader r(buf);
    if (r.str() != "parry-bb-prep-v6") throw std::runtime_error("unknown prep file format (run prep again)");
    p.B = static_cast<uint32_t>(r.u64());
    p.sp_next = r.u64(); p.ap_next = r.u64(); p.dp_next = r.u64();
    p.sp.resize(r.u64());
    for (SetupPackage& s : p.sp) { s.r = read_cs(r); s.t = read_triple(r); }
    p.ap.resize(r.u64());
    for (AuthPackage& a : p.ap) {
        a.mask.r = read_cs(r); a.mask.v = read_cs(r);
        a.t_prf = read_triple(r); a.t_u = read_triple(r); a.t_z = read_triple(r);
        a.zeta = read_cs(r);
    }
    p.dp.resize(r.u64());
    for (DpfPackage& x : p.dp) {
        const uint8_t ready = r.u8();
        if (ready > 1) throw std::runtime_error("prep file: malformed write package");
        x.ready = ready == 1;
        if (x.ready) {
            x.key = read_key(r);
            x.fcw = r.blocks();
            if (x.fcw.size() != p.B) throw std::runtime_error("prep file: write package for another entry size");
            x.prep.n = x.key.n;
        } else {
            x.prep = read_dpf_prep(r);
        }
        x.c = read_cs(r); x.mu = read_cs(r);
        if (!x.ready) x.prep.c_share = x.c.x;
    }
    if (p.sp_next > p.sp.size() || p.ap_next > p.ap.size() || p.dp_next > p.dp.size()) throw std::runtime_error("prep file: bad counters");
    return p;
}

// The packages of one server, as used by the online phases. take_* reserve packages
// and save the prep file at once, before any value of them is opened, so a package is
// never used twice, even if the phase is cancelled later.
struct PrepStore {
    Prep p;
    std::string dir;   // empty: in memory only (tests, benchmark)
    int me = 0;
    // The experiment with --dpf-mode online: no write package is made offline; run_write makes
    // each accepted write's whole package (OTs, c, mu, the DPF) after the audit, timed as eval.
    bool dpf_now = false;

    size_t setup_left() const { return p.sp.size() - p.sp_next; }
    size_t auth_left() const { return p.ap.size() - p.ap_next; }
    size_t dpf_left() const { return p.dp.size() - p.dp_next; }
    size_t dpf_ready_left() const {   // unused write packages with a preprocessed DPF
        size_t k = 0;
        for (size_t i = p.dp_next; i < p.dp.size(); i++) k += p.dp[i].ready;
        return k;
    }
    // Which of the unused write packages are preprocessed, in order, as a hash: both servers
    // must make the same DPFs online (compared in the write phase's first round).
    mpz_class dpf_ready_pattern() const {
        Writer w;
        w.str("parry-dpf-ready");
        for (size_t i = p.dp_next; i < p.dp.size(); i++) w.u8(p.dp[i].ready ? 1 : 0);
        const Bytes h = sha256(w.buf);
        return bytes_to_mpz(h.data(), h.size());
    }
    size_t take_setup(size_t n) { return take(n, setup_left(), p.sp_next, "setup packages: run prep with more --indices"); }
    size_t take_auth(size_t n) { return take(n, auth_left(), p.ap_next, "authorization packages: run prep with more --writes"); }
    size_t take_dpf(size_t n) { return take(n, dpf_left(), p.dp_next, "write packages (one per accepted write): run prep with more --dpfs"); }

private:
    size_t take(size_t n, size_t left, uint64_t& next, const char* what) {
        if (n > left) throw std::runtime_error(std::string("not enough ") + what);
        const size_t first = next;
        next += n;
        if (!dir.empty()) save_prep(dir, me, p);
        return first;
    }
};

}  // namespace parry
