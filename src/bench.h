// bench.h: the experiment, run and reported like Remise's
//   ./parry p0 <log_nitems> <leafsize> <auth_frac> <num_requests> [batch]   (and p1)
// Keys and board init, then OFFLINE packages, SETUP of the writers, and the ONLINE
// requests (audit, then a write for the accepted ones). Remise's summary is printed
// unchanged; the offline and setup numbers come after it, separately.
// The writers are played by S0's process and are not timed.
#pragma once
#include "bb/write.h"
#include <algorithm>
#include <cmath>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <map>
#include <random>
#include <cstdlib>

namespace parry {

struct BenchOptions {
    uint32_t log_nitems = 0, leafsize = 0, ns = 0;
    double auth_frac = 0;
    size_t num_requests = 0;
    bool batch = false, check = false, fixed_base = true;
    bool detail = false;              // --detail: print the full breakdown before the short report
    // --semi-honest: both servers trusted: no commitments, proofs, signatures or checks
    // (net/party.h, Party::semi_honest; docs/IMPLEMENTATION.md, section 9)
    bool semi_honest = false;
    size_t batch_size = 64;           // Remise's sixth argument (default 64): requests per epoch
    size_t writes = 0, dpfs = 0, indices = 0;   // authorization / DPF / setup packages to make (0: exactly as many as needed)
    // Requests per epoch: Remise's batch_size (its parallel lanes), at most num_requests;
    // --batch puts all requests into one epoch.
    size_t epoch_size() const { return std::max<size_t>(1, std::min(batch ? num_requests : batch_size, num_requests)); }
    std::string dir = "run";
};

// The writers' side of the experiment, for the report.
struct WriterStats {
    double t_reg = 0, t_finish = 0, t_req = 0;   // seconds, all writers / all requests
    uint64_t b_reg = 0;       // one registration to one server
    uint64_t b_entry = 0;     // one ACCESSDB entry (both servers' records): what a writer fetches
    uint64_t b_req = 0;       // one write request (both servers get it)
};

// Remise's choice of authorized and unauthorized requests (remise.cpp, run_online).
inline std::vector<bool> remise_request_kinds(double auth_frac, size_t n) {
    std::mt19937 rng(12345);
    std::bernoulli_distribution auth_dist(auth_frac);
    std::vector<bool> out(n);
    for (size_t i = 0; i < n; i++) out[i] = auth_dist(rng);
    return out;
}

// Keys: reuse <dir>/bench/s<b>.state if BOTH servers have the same cached keys,
// otherwise make new ones (init). Returns the seconds init took (0 if cached).
inline double bench_keys(Party& c, ServerState& st, const std::string& kdir) {
    std::system(("mkdir -p '" + kdir + "'").c_str());
    Bytes mine;   // digest of the cached public keys, or empty
    if (file_exists(state_path(kdir, c.me))) {
        try {
            st = load_state(kdir, c.me);
            Writer w;
            w.bytes(st.sig_pub[0]);
            w.bytes(st.sig_pub[1]);
            mine = sha256(w.buf);
        } catch (const std::exception&) { mine.clear(); }
    }
    const Bytes theirs = c.swap_raw(mine);
    if (!mine.empty() && mine == theirs) {
        install(c, st);
        c.start_session("bench");
        return 0;
    }
    const auto t = std::chrono::steady_clock::now();
    st = run_init(c);
    save_state(kdir, st);
    return secs_since(t);
}

inline int run_bench(Party& c, const BenchOptions& o) {
    using clk = std::chrono::steady_clock;
    const int me = c.me;
    const Field& F = c.F();
    const std::string tag = "[S" + std::to_string(me) + "] ";
    auto bytes = [&] { return c.ch->stats.total(); };

    // ---- 1. keys and board (not measured) ----
    ServerState st;
    const double t_init = bench_keys(c, st, o.dir + "/bench");
    {   // both servers must run the same experiment; a difference is a mistake in starting them, not cheating
        const unsigned long frac = static_cast<unsigned long>(std::llround(o.auth_frac * 1e9));
        const std::vector<mpz_class> mine = {o.log_nitems, o.leafsize, mpz_class(frac), mpz_class(static_cast<unsigned long>(o.num_requests)),
                                             mpz_class(static_cast<unsigned long>(o.writes)), mpz_class(static_cast<unsigned long>(o.indices)),
                                             o.ns, mpz_class(static_cast<unsigned long>(o.epoch_size())),
                                             mpz_class(static_cast<unsigned long>(o.dpfs)),
                                             mpz_class(dpf_mode() == DpfMode::Pre ? 1 : 0),
                                             mpz_class(o.semi_honest ? 1 : 0)};
        // (--no-fixed-base is not compared: it changes only how fast a server computes, not what it sends)
        Round r = c.post1("bench.options", mine);
        const std::vector<mpz_class>& th = c.peer_values(r);
        if (th != mine) {
            auto show = [](const std::vector<mpz_class>& v) {
                if (v.size() != 11) return std::string("(unreadable)");
                std::ostringstream t;
                t << v[0] << " " << v[1] << " " << v[2].get_ui() / 1e9 << " " << v[3];
                if (v[4] != 0) t << " --writes " << v[4];
                if (v[5] != 0) t << " --indices " << v[5];
                if (v[8] != 0) t << " --dpfs " << v[8];
                if (v[6] != 0) t << " --ns " << v[6];
                t << " --dpf-mode " << (v[9] == 1 ? "pre" : "online");
                if (v[10] != 0) t << " --semi-honest";
                t << " (batch size " << v[7] << ")";
                return t.str();
            };
            throw std::runtime_error("the two servers were started with different options: S" + std::to_string(me) + " has '" + show(mine) +
                                     "', S" + std::to_string(c.peer()) + " has '" + show(th) + "'. Start both with the same numbers.");
        }
    }
    double t_tables = 0;   // fixed-base tables for the other server's ring-Pedersen (once; not part of any package)
    if (o.fixed_base && !o.semi_honest) {   // (semi-honest mode makes no proofs)
        const auto tf = clk::now();
        enable_fast_proofs(c);
        bp_gens(c.P, 512);   // the Bulletproof generators and their tables
        t_tables = secs_since(tf);
    }
    const std::vector<bool> authorized = remise_request_kinds(o.auth_frac, o.num_requests);
    const size_t A = static_cast<size_t>(std::count(authorized.begin(), authorized.end(), true));
    const uint32_t ns = o.ns ? o.ns : std::max<uint32_t>(4, static_cast<uint32_t>(std::ceil(std::log2(2.0 * A + 2))));
    BoardState bs = run_board_init(c, o.log_nitems, ns, o.leafsize);
    // Keys and board init always run in full (not measured); from here on, the chosen mode.
    // Both servers have the same mode (compared in bench.options above).
    c.semi_honest = o.semi_honest;
    const std::string mode = o.semi_honest ? "SEMI-HONEST (no commitments, proofs, signatures or checks)" : "accountable (full Parry)";
    const uint32_t EB = bs.leafsize;   // blocks per entry
    const uint64_t N = uint64_t(1) << bs.nw;
    if (A > N) throw std::runtime_error("more authorized requests than entries of D");
    std::cout << tag << "mode: " << mode << "\n";
    std::cout << tag << (t_init > 0 ? "keys made (init, " + std::to_string(static_cast<long>(t_init * 1000)) + " ms; cached for later runs)"
                                    : "keys: cached from an earlier run")
              << (o.semi_honest ? std::string("; no proofs, so no fixed-base tables")
                  : o.fixed_base ? "; fixed-base tables for the proofs: " + std::to_string(static_cast<long>(t_tables * 1000)) + " ms (once)"
                                 : "; no fixed-base tables (--no-fixed-base)")
              << "; D: 2^" << bs.nw << " entries of " << 16 * bs.leafsize << " bytes (XOR-shared)" << std::endl;

    // ---- 2. OFFLINE ----
    // Both servers agree on the DPF memory (it decides how many DPFs are made together), then
    // meet (an empty exchange, not part of the protocol, as before each epoch), so the first
    // package's time does not include waiting for the other server to finish its start-up.
    PrepStore prep;
    prep.p.B = EB;
    const bool pre = dpf_mode() == DpfMode::Pre;
    // --dpf-mode online: nothing is made offline for the writes; each accepted write's whole
    // write package (OTs, c, mu, the DPF) is made in the write phase, after the audit, and timed
    // as eval (as Remise makes its DPFs). Eval is reported on its own, outside online, and the
    // throughput leaves it out.
    prep.dpf_now = !pre;
    agree_dpf_memory(c);
    c.swap_raw(Bytes{});
    auto t0 = clk::now();
    uint64_t b0 = bytes();
    // packages: by default exactly what the run needs; --writes / --dpfs / --indices can ask for more
    if (o.writes && o.writes < o.num_requests) throw std::runtime_error("--writes must be at least num_requests");
    if (o.dpfs && o.dpfs < A) throw std::runtime_error("--dpfs must be at least the number of authorized requests (" + std::to_string(A) + ")");
    if (o.dpfs && !pre) throw std::runtime_error("--dpfs makes write packages offline; with --dpf-mode online none are made offline");
    if (o.indices && o.indices < A) throw std::runtime_error("--indices must be at least the number of real writers (" + std::to_string(A) + ")");
    const size_t W = std::max(o.writes, o.num_requests), Dn = pre ? std::max(o.dpfs, A) : 0, S = std::max(o.indices, A);
    PrepStats ps_setup, ps_auth;
    DpfStats ds;
    prep.p.sp = gen_setup_packages_chunked(c, S, &ps_setup);
    const double t_off_setup = secs_since(t0);
    const uint64_t b_off_setup = bytes() - b0;
    t0 = clk::now();
    b0 = bytes();
    prep.p.ap = gen_auth_packages_chunked(c, W, &ps_auth);
    const double t_off_auth = secs_since(t0);
    const uint64_t b_off_auth = bytes() - b0;
    t0 = clk::now();
    b0 = bytes();
    prep.p.dp = gen_dpf_packages_chunked(c, Dn, bs.nw, EB, dpf_mode(), &ds);
    const double t_off_dpf = secs_since(t0);
    const uint64_t b_off_dpf = bytes() - b0;

    // ---- 3. SETUP ----
    // the writers (S0's process, not measured): distinct locations, one registration each
    WriterStats ws;   // the writers' side (measured in S0's process, then sent to S1 for the report)
    std::vector<EcKeyPair> wkeys(A);
    std::vector<uint64_t> wloc(A);
    Bytes regs_for_peer;
    std::vector<SetupShareIn> regs;
    if (me == 0) {
        std::vector<uint64_t> locs(uint64_t(1) << ns);
        for (uint64_t l = 0; l < locs.size(); l++) locs[l] = l;
        for (size_t i = locs.size(); i > 1; i--) std::swap(locs[i - 1], locs[mpz_class(rand_below(mpz_class(std::to_string(i)))).get_ui()]);
        std::vector<SetupShare> s0(A), s1(A);
        const auto tw = clk::now();
        for (size_t w = 0; w < A; w++) {
            wkeys[w] = EcKeyPair::generate();
            wloc[w] = locs[w];
            DealerDpf<kSlotBlocks> d = dealer_gen<kSlotBlocks>(ns, wloc[w], slot_of_key(wkeys[w].pk));
            s0[w] = {d.key[0], d.fcw};
            s1[w] = {d.key[1], d.fcw};
            regs.push_back({s0[w], true});
        }
        ws.t_reg = secs_since(tw);
        if (A) {   // what one writer sends to one server: its DPF key and the final correction word
            Writer one;
            write_key(one, s0[0].key);
            one.blocks(std::vector<block>(s0[0].fcw.begin(), s0[0].fcw.end()));
            ws.b_reg = one.buf.size();
        }
        const std::string tmp = o.dir + "/bench/regs.tmp0";
        save_setup_shares(tmp, s1);
        regs_for_peer = load_file(tmp);
        std::remove(tmp.c_str());
    }
    const Bytes got = c.swap_raw(regs_for_peer);
    if (me == 1) {
        const std::string tmp = o.dir + "/bench/regs.tmp1";
        save_file(tmp, got);
        regs = load_setup_shares(tmp);
        std::remove(tmp.c_str());
    }
    t0 = clk::now();
    b0 = bytes();
    SetupResult sr = run_setup(c, st, bs, prep, regs);
    const double t_setup = secs_since(t0);
    const uint64_t b_setup = bytes() - b0;
    if (sr.assigned != A) throw std::runtime_error("setup gave out " + std::to_string(sr.assigned) + " of " + std::to_string(A) + " indices");
    // the writers read ACCESSDB and compute WP(i*) (not measured)
    std::vector<uint64_t> wi(A);
    std::vector<mpz_class> wp(A);
    {   // ACCESSDB is public; each writer fetches only its own entry (at its location)
        if (A) {
            Writer one;
            write_record(one, sr.access[0].rec[0]);
            write_record(one, sr.access[0].rec[1]);
            ws.b_entry = one.buf.size() + 8 + 8 + 32;   // + location, index, key
        }
    }
    if (me == 0) {
        const auto tw = clk::now();
        std::map<uint64_t, const AccessEntry*> by_loc;
        for (const AccessEntry& e : sr.access) by_loc[e.loc] = &e;
        for (size_t w = 0; w < A; w++) {
            const AccessEntry& e = *by_loc.at(wloc[w]);
            HCipher ct[2];
            DeliveryResult d;
            if (o.semi_honest) {
                for (int b = 0; b < 2; b++)
                    if (!hel_get_plain(e.rec[b].values, 3, kDeliverySizeSH, ct[b])) throw std::runtime_error("bad ACCESSDB record");
                d = delivery_finish_sh(c.P, wkeys[w], ct, delivery_place(c.log.session(), e.loc));
            } else {
                for (int b = 0; b < 2; b++)
                    if (!hel_get(e.rec[b].values, 5, kDeliverySize, ct[b])) throw std::runtime_error("bad ACCESSDB record");
                d = delivery_finish(c.P, c.ped, wkeys[w], e.istar, ct, e.Comega, delivery_place(c.log.session(), e.loc));
            }
            if (!d.ok) throw std::runtime_error("a writer got a wrong share from S" + std::to_string(d.bad_server));
            wi[w] = e.istar.get_ui();
            wp[w] = d.wp;
        }
        ws.t_finish = secs_since(tw);
    }

    // ---- the requests (S0's process as the writers, not measured) ----
    std::vector<std::vector<mpz_class>> reqs;
    std::vector<std::vector<block>> want;   // what each writer's entry must hold (for --check)
    if (me == 0) {
        size_t w = 0;
        const auto tw = clk::now();
        for (size_t q = 0; q < o.num_requests; q++) {
            const uint64_t epoch = q / o.epoch_size();   // epoch e holds requests e*B .. e*B + B - 1
            if (authorized[q]) {
                std::vector<block> M(EB);   // a random message of the entry size, as Remise's target value
                random_bytes(reinterpret_cast<unsigned char*>(M.data()), M.size() * sizeof(block));   // the entry is 0 before, so dM = M
                reqs.push_back(o.semi_honest ? make_request_sh(c.P, bs.ek_pub, epoch, wi[w], M, wp[w])
                                             : make_request(c.P, c.ped, bs.ek_pub, epoch, wi[w], M, wp[w]));
                want.push_back(M);
                w++;
            } else {
                // unauthorized, as in Remise: a forged request that fails the authorization check.
                // It tries to overwrite a real writer's entry (any entry if there are no writers)
                // with a random nonzero message and a random write proof, so Z != 0 and it is rejected.
                const uint64_t i = A ? wi[mpz_class(rand_below(mpz_class(std::to_string(A)))).get_ui()]
                                     : mpz_class(rand_below(mpz_class(std::to_string(N)))).get_ui();
                std::vector<block> M(EB);
                random_bytes(reinterpret_cast<unsigned char*>(M.data()), M.size() * sizeof(block));
                M[0] = _mm_or_si128(M[0], _mm_set_epi64x(0, 1));   // never all zero: dM = 0 would be cover traffic, which is accepted
                reqs.push_back(o.semi_honest ? make_request_sh(c.P, bs.ek_pub, epoch, i, M, F.rand())
                                             : make_request(c.P, c.ped, bs.ek_pub, epoch, i, M, F.rand()));
            }
        }
        ws.t_req = secs_since(tw);
        Writer one;
        one.mpzs(reqs[0]);
        ws.b_req = one.buf.size();
    }
    {   // S1 gets the writers' numbers for its report (not measured)
        Writer w;
        w.u64(ws.b_reg); w.u64(ws.b_entry); w.u64(ws.b_req);
        for (double t : {ws.t_reg, ws.t_finish, ws.t_req}) w.u64(static_cast<uint64_t>(t * 1e9));
        const Bytes th = c.swap_raw(w.buf);
        if (me == 1) {
            Reader r(th);
            ws.b_reg = r.u64(); ws.b_entry = r.u64(); ws.b_req = r.u64();
            ws.t_reg = r.u64() / 1e9; ws.t_finish = r.u64() / 1e9; ws.t_req = r.u64() / 1e9;
        }
    }
    const Bytes rb = c.swap_raw(me == 0 ? encode_requests(reqs) : Bytes{});
    if (me == 1) reqs = decode_requests(rb);

    // ---- 4. ONLINE: the requests one after the other, as in Remise ----
    std::vector<block> db(N * EB, _mm_setzero_si128());   // my XOR share; made before the clock starts
    WriteResult tot;
    size_t accepted = 0, rejected = 0;
    // One epoch per batch of B requests (Remise's batch_size). Before each epoch the two servers
    // meet (an empty exchange, not part of the protocol), so that the step timers inside the
    // epoch measure the epoch's work and not the time one server waits for the other to finish
    // the previous epoch. The total time below still includes any such wait.
    const size_t B = o.epoch_size();
    const auto t_start = clk::now();
    for (size_t base = 0; base < o.num_requests; base += B) {
        c.swap_raw(Bytes{});
        const std::vector<std::vector<mpz_class>> batch(reqs.begin() + static_cast<long>(base),
                                                        reqs.begin() + static_cast<long>(std::min(o.num_requests, base + B)));
        WriteResult r = run_write(c, st, bs, prep, batch, db);   // moves bs.epoch on
        tot.t_eval += r.t_eval; tot.t_audit += r.t_audit; tot.t_write += r.t_write;
        tot.b_eval += r.b_eval; tot.b_audit += r.b_audit; tot.b_write += r.b_write;
        tot.t_check += r.t_check; tot.t_prf += r.t_prf; tot.t_wround += r.t_wround; tot.t_update += r.t_update;
        tot.b_check += r.b_check; tot.b_prf += r.b_prf;
        tot.cpu_expand += r.cpu_expand;
        accepted += r.accepted;
        rejected += r.rejected;
    }
    // Throughput and goodput: requests (allowed writes) over the time of the write epochs. With
    // --dpf-mode online the DPF making (eval) is in that time and is taken out: eval is
    // reported on its own. (Pre mode: unchanged, the whole time.)
    const double clock_sec = secs_since(t_start);
    const double total_runtime_sec = pre ? clock_sec : clock_sec - tot.t_eval;
    if (accepted != A || rejected != o.num_requests - A)
        throw std::runtime_error("expected " + std::to_string(A) + " authorized requests accepted and " + std::to_string(o.num_requests - A) +
                                 " unauthorized rejected, got " + std::to_string(accepted) + " accepted and " + std::to_string(rejected) +
                                 " rejected");

    // ---- the report: one row per step, in the order the steps happen ----
    const double n = static_cast<double>(o.num_requests);
    const double nA = static_cast<double>(std::max<size_t>(1, A));
    const double nW = static_cast<double>(W), nD = static_cast<double>(std::max<size_t>(1, Dn)), nS = static_cast<double>(std::max<size_t>(1, S));
    const std::string big(88, '='), small(84, '-');
    // one row: who, what, time (ms), data (KB); "-" where a row has no time or no bytes
    auto row = [](const std::string& who, const std::string& what, double secs, double b, bool has_bytes = true, bool has_time = true) {
        std::cout << "  " << std::left << std::setw(14) << who << std::setw(48) << what << std::right << std::fixed << std::setprecision(2);
        if (has_time) std::cout << std::setw(11) << secs * 1000;
        else std::cout << std::setw(11) << "-";
        if (has_bytes) std::cout << std::setprecision(3) << std::setw(11) << b / 1e3;
        else std::cout << std::setw(11) << "-";
        std::cout << "\n";
    };
    auto title = [&](const std::string& t) {
        std::cout << big << "\n" << std::left << std::setw(64) << t << std::right << std::setw(11) << "time (ms)" << std::setw(11)
                  << "data (KB)" << "\n" << big << "\n";
    };
    auto sum = [&](const std::string& what, double secs, double b) {
        std::cout << "  " << small << "\n";
        row("", what, secs, b);
    };
    // an offline row (no "who" column)
    auto prow = [](const std::string& what, double secs, double b) {
        std::cout << "    " << std::left << std::setw(60) << what << std::right << std::fixed << std::setprecision(2) << std::setw(11)
                  << secs * 1000 << std::setprecision(3) << std::setw(11) << b / 1e3 << "\n";
    };

    if (o.detail) {   // the full breakdown (--detail)
    std::cout << "\n" << tag << "Parry [" << mode << "]: D = 2^" << bs.nw << " entries of " << 16 * bs.leafsize << " bytes; " << o.num_requests
              << " requests (" << A << " authorized, " << o.num_requests - A << " unauthorized); " << num_threads() << " core(s); DPFs "
              << (pre ? "preprocessed" : "made online") << "; "
              << (B == 1 ? std::string("one request per epoch") : "epochs of up to " + std::to_string(B) + " requests") << "\n"
              << "time = wall-clock ms per item; data = KB (10^3 bytes) sent + received on that link.\n\n";

    // ---- offline: one block per kind of package, per package ----
    auto pkg_block = [&](const std::string& head, const PrepStats& ps, double items,
                         const std::vector<std::tuple<std::string, double, double>>& extra, double t_all, double b_all) {
        std::cout << "  " << head << "\n";
        const std::tuple<const char*, Op> ops[] = {
            {"MtA: Paillier encrypt, combine, decrypt", Op::MtA},
            {"Pedersen commitments", Op::Commit},
            {"pi^enc: encryption is in range (make + check)", Op::ProofEnc},
            {"pi^aff: affine step is right (make + check)", Op::ProofAff},
            {"pi^dec: decryption is right (make + check)", Op::ProofDec},
            {"pi^prod: local products (make + check)", Op::ProofProd},
            {"pi^pow: mask powers, Bulletproof (make + check)", Op::ProofPow},
            {"pok: knowledge of zeta (make + check)", Op::ProofPok}};
        double t_rows = 0, b_rows = 0;
        for (const auto& [what, op] : ops)
            if (ps.get_bytes(op) > 0) {
                prow(what, ps.get(op) / items, ps.get_bytes(op) / items);
                t_rows += ps.get(op);
                b_rows += ps.get_bytes(op);
            }
        for (const auto& [what, secs, bytes] : extra) {
            prow(what, secs / items, bytes / items);
            t_rows += secs;
            b_rows += bytes;
        }
        prow(o.semi_honest ? "rounds: framing, waiting" : "rounds: signing, framing, waiting", (t_all - t_rows) / items, (b_all - b_rows) / items);
        std::cout << "  " << small << "\n";
        prow("total per package", t_all / items, b_all / items);
        std::cout << "\n";
    };
    auto ul = [](size_t x) { return std::to_string(x); };
    title("OFFLINE: preprocessing (per package)");
    pkg_block("Authorization package, one per request (" + ul(W) + "): write mask, zeta, 3 triples = 8 MtA runs", ps_auth, nW, {},
              t_off_auth, static_cast<double>(b_off_auth));
    if (!pre) {
        std::cout << "  Write package: none offline (--dpf-mode online: made in the write phase, as eval)\n\n";
    } else {
        const PrepStats none;
        std::vector<std::tuple<std::string, double, double>> rows = {
            {"random OTs for the DPF; c in F_p", ds.gen, static_cast<double>(ds.b_gen)},
            {o.semi_honest ? "share c and mu (no commitments)" : "commit to c and mu", ds.commit, static_cast<double>(ds.b_commit)}};
        if (pre) rows.push_back({"make the DPF jointly (" + ul(2 * bs.nw) + " rounds), my fcw", ds.dpf, static_cast<double>(ds.b_dpf)});
        pkg_block("Write package, one per authorized request (" + ul(Dn) + "): point c" + (pre ? ", its DPF and fcw" : " and its OTs"),
                  none, nD, rows, t_off_dpf, static_cast<double>(b_off_dpf));
    }
    pkg_block("Setup package, one per writer (" + ul(S) + "): setup mask, 1 triple = 3 MtA runs", ps_setup, nS, {}, t_off_setup,
              static_cast<double>(b_off_setup));

    // ---- online: setup, per writer ----
    title("ONLINE A: setup (per writer)");
    row("[writer]", "make a registration (DPF key per server)", ws.t_reg / nA, 0, false);
    row("writer->S_b", "registration, to each server", 0, static_cast<double>(ws.b_reg), true, false);
    row("S0<->S1", "agree on registrations, build SETUPDB", sr.t_write / nA, sr.b_write / nA);
    row("S0<->S1", o.semi_honest ? "open SETUPDB (swap the shares), ASSIGN" : "open SETUPDB (hash, then share), ASSIGN", sr.t_open / nA, sr.b_open / nA);
    row("S0<->S1", "MPC-PRF in delivery mode", sr.t_prf / nA, sr.b_prf / nA);
    row("S0<->S1", o.semi_honest ? "encrypt omega shares to the writer" : "encrypt omega shares to the writer, sign", sr.t_deliver / nA, sr.b_deliver / nA);
    row("S->writer", "its ACCESSDB entry (both servers' records)", 0, static_cast<double>(ws.b_entry), true, false);
    row("[writer]", o.semi_honest ? "decrypt, add both shares, compute WP" : "decrypt, check both shares, compute WP", ws.t_finish / nA, 0, false);
    sum("servers, per writer", t_setup / nA, b_setup / nA);

    // ---- online: write; audit per request, the rest per authorized request ----
    // online = audit + write; eval (--dpf-mode online) is shown, but not counted here
    const double t_on = tot.t_audit + tot.t_write;
    const uint64_t b_on = tot.b_audit + tot.b_write;
    std::cout << "\n";
    title("ONLINE B: write (audit per request, the rest per write)");
    row("[writer]", o.semi_honest ? "make the request (encrypt)" : "make the request (commit, encrypt)", ws.t_req / n, 0, false);
    row("writer->S0,S1", "the request (same to both servers)", 0, static_cast<double>(ws.b_req), true, false);
    row("S0<->S1", o.semi_honest ? "audit: requests, decrypt" : "audit: check requests, decrypt, complaints", tot.t_check / n, tot.b_check / n);
    row("S0<->S1", "audit: PRF + authorization check (Z = 0)", tot.t_prf / n, tot.b_prf / n);
    if (!pre) row("S0<->S1", "eval (not in the total): write package, DPF", tot.t_eval / nA, tot.b_eval / nA);
    row("S0<->S1", "write: shift and correction word (1 round)", tot.t_wround / nA, tot.b_write / nA);
    row("local", "write: XOR into all 2^" + std::to_string(bs.nw) + " entries of my share", tot.t_update / nA, 0, false);
    sum("servers, per request (all " + std::to_string(o.num_requests) + ")", t_on / n, b_on / n);
    std::cout << std::fixed << std::setprecision(2) << "  speed: " << n / total_runtime_sec << " requests/s, " << double(A) / total_runtime_sec
              << " authorized writes/s\n";
    std::cout.unsetf(std::ios::fixed);
    std::cout << std::setprecision(6);
    }

    // ---- the short report: one line per package and per online step, then totals ----
    {
        // per item: time (s), data (bytes)
        const double off_w_t = t_off_dpf / nD, off_w_b = static_cast<double>(b_off_dpf) / nD;
        const double off_s_t = t_off_setup / nS, off_s_b = static_cast<double>(b_off_setup) / nS;
        const double off_a_t = t_off_auth / nW, off_a_b = static_cast<double>(b_off_auth) / nW;
        const double on_s_t = t_setup / nA, on_s_b = b_setup / nA;
        const double on_a_t = tot.t_audit / n, on_a_b = static_cast<double>(tot.b_audit) / n;
        const double on_e_t = tot.t_eval / nA, on_e_b = static_cast<double>(tot.b_eval) / nA;
        const double on_w_t = tot.t_write / nA, on_w_b = static_cast<double>(tot.b_write) / nA;
        // a run of n requests: n authorization packages and checks, A writes, A writers
        const double nAa = static_cast<double>(A);
        const double off_t = n * off_a_t + nAa * (off_w_t + off_s_t), off_b = n * off_a_b + nAa * (off_w_b + off_s_b);
        // online = setup + audit + write; eval (--dpf-mode online) has its own section
        const double on_t = n * on_a_t + nAa * (on_s_t + on_w_t), on_b = n * on_a_b + nAa * (on_s_b + on_w_b);
        const double ev_t = nAa * on_e_t, ev_b = nAa * on_e_b;
        const std::string line(67, '-');
        auto r = [](const std::string& what, double secs, double bytes) {
            std::cout << "  " << std::left << std::setw(45) << what << std::right << std::fixed << std::setprecision(1) << std::setw(10)
                      << secs * 1000 << std::setw(11) << bytes / 1e3 << "\n";
        };
        auto head = [](const std::string& t) {
            std::cout << std::left << std::setw(47) << t << std::right << std::setw(10) << "time (ms)" << std::setw(11) << "data (KB)" << "\n";
        };
        const std::string all = "Total for all " + std::to_string(o.num_requests) + " requests";
        std::cout << "\n" << tag << (o.semi_honest ? "Parry (SEMI-HONEST): 2^" : "Parry: 2^") << bs.nw << " entries x " << 16 * bs.leafsize << " bytes, " << o.num_requests << " requests ("
                  << A << " allowed), " << num_threads() << " core(s)" << (pre ? "" : ", DPFs made online") << "\n\n";
        head("OFFLINE PHASE");
        r("Write package          (per allowed write)", off_w_t, off_w_b);
        r("Setup package          (per writer)", off_s_t, off_s_b);
        r("Authorization package  (per request)", off_a_t, off_a_b);
        std::cout << "  " << line << "\n";
        r(all, off_t, off_b);
        r("Total per request", off_t / n, off_b / n);
        std::cout << "\n";
        if (!pre) {   // the write packages, made in the write phase after the audit (not in online)
            head("EVAL PHASE");
            r("Build the DPF          (per allowed write)", on_e_t, on_e_b);
            std::cout << "  " << line << "\n";
            r(all, ev_t, ev_b);
            r("Total per request", ev_t / n, ev_b / n);
            std::cout << "\n";
        }
        head("ONLINE PHASE");
        r("Setup                  (per writer)", on_s_t, on_s_b);
        r("Authorization check    (per request)", on_a_t, on_a_b);
        r("Write                  (per allowed write)", on_w_t, on_w_b);
        std::cout << "  " << line << "\n";
        r(all, on_t, on_b);
        r("Total per request", on_t / n, on_b / n);
        std::cout << std::setprecision(2) << "\nRESULT" << (pre ? "" : " (without eval)") << "\n"
                  << "  Throughput:  " << n / total_runtime_sec << " requests/s\n"
                  << "  Goodput:     " << nAa / total_runtime_sec << " allowed writes/s\n";
        std::cout.unsetf(std::ios::fixed);
        std::cout << std::setprecision(6);
    }

    // ---- Remise's summary, line for line (Script/run_sweep.sh parses it) ----
    // audit per request; eval and write per authorized request (as remise.cpp). Online
    // throughput leaves out eval, as Remise's does.
    const double online_runtime_sec = tot.t_audit + tot.t_write;
    std::cout << "\n========== Experiment Summary ==========\n";
    std::cout << "Batch size               : " << B << std::endl;
    std::cout << "Total requests           : " << o.num_requests << std::endl;
    std::cout << "Authorized requests      : " << A << std::endl;
    std::cout << "Unauthorized requests           : " << o.num_requests - A << std::endl;   // Remise's exact line (remise.cpp)
    std::cout << "Authorized fraction      : " << double(A) / n << std::endl;
    std::cout << "\n--- Latency ---\n";
    std::cout << "Average audit latency    : " << tot.t_audit * 1000 / n << " ms\n";
    std::cout << "Average eval latency     : " << tot.t_eval * 1000 / nA << " ms\n";
    std::cout << "Average write latency    : " << tot.t_write * 1000 / nA << " ms\n";
    // The write in two parts, per authorized request: the local update of D (expanding the
    // DPF keys) and the write's one round (shift and correction word). They add up to the
    // write latency.
    std::cout << "Average update latency (local) : " << tot.t_update * 1000 / nA << " ms\n";
    std::cout << "Average write-round latency    : " << tot.t_wround * 1000 / nA << " ms\n";
    std::cout << "\n--- Bandwidth ---\n";
    std::cout << "Audit bandwidth          : " << tot.b_audit << " bytes\n";
    std::cout << "Eval bandwidth           : " << tot.b_eval << " bytes\n";
    std::cout << "Write bandwidth          : " << tot.b_write << " bytes\n";
    std::cout << "Total bandwidth          : " << tot.b_eval + tot.b_audit + tot.b_write << " bytes\n";
    std::cout << "\n--- Throughput ---\n";
    std::cout << "Throughput               : " << n / total_runtime_sec << " req/sec\n";
    std::cout << "Goodput                  : " << double(A) / total_runtime_sec << " authorized req/sec\n";
    std::cout << "\n--- Online Throughput ---\n";
    std::cout << "Online throughput        : " << n / online_runtime_sec << " req/sec\n";
    std::cout << "Online goodput           : " << double(A) / online_runtime_sec << " authorized req/sec\n";
    std::cout << "========================================\n";

    // ---- optional check (not measured): open D, compare with what the writers wrote ----
    if (o.check) {
        const std::vector<block> D = publish_bb(c, db);
        bool ok = true;
        if (me == 0) {
            std::map<uint64_t, size_t> at;
            for (size_t w = 0; w < A; w++) at[wi[w]] = w;
            for (uint64_t j = 0; j < N && ok; j++) {
                auto it = at.find(j);
                for (uint32_t k = 0; k < EB && ok; k++) {
                    const block want_k = it == at.end() ? _mm_setzero_si128() : want[it->second][k];
                    ok = beq(D[j * EB + k], want_k);
                }
            }
        }
        std::cout << (me == 1 ? "CHECK: done by S0" : ok ? "CHECK OK: every authorized write is in D, nothing else changed" : "CHECK FAILED")
                  << std::endl;
        if (!ok) return 1;
    }
    return 0;
}

}  // namespace parry
