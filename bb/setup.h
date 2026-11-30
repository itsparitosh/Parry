// setup.h: the setup phase.
//  1. Registration (Riposte-style): each writer's DPF puts its slot (pk, H(pk)) at a random
//     location of SETUPDB. Stands for the anonymous broadcast; not accountable.
//  2. Open SETUPDB (hash first, then share), ASSIGN fresh indices, MPC-PRF in delivery mode.
//  3. Delivery: each S_b encrypts (i*, omega_b, rho_b) to pk; the two signed records are
//     ACCESSDB[l]. The writer gets WP(i*) = omega^d, or complains (prf/mpc_prf.h).
#pragma once
#include "bb/packages.h"
#include "bb/requests.h"
#include "bb/state.h"
#include <set>

namespace parry {

inline double secs_since(std::chrono::steady_clock::time_point t) {
    return std::chrono::duration<double>(std::chrono::steady_clock::now() - t).count();
}

// Commit-then-open of a large share: a signed hash, then the data (received straight into
// `theirs`; a share of D can be GBs). Throws Fault if the data does not match the hash.
inline void open_large_share_into(Party& c, const uint8_t* mine, size_t n, uint8_t* theirs, const std::string& label,
                                  Bytes* hashes = nullptr, long* peer_rec = nullptr) {
    if (c.semi_honest) {   // semi-honest: a plain swap, no hash round and no check
        if (!c.swap_into(mine, n, theirs, n)) throw std::runtime_error("the other server sent a share of another size: " + label);
        if (hashes) hashes->clear();
        return;
    }
    Bytes h = sha256(mine, n);
    Round r = c.post1(label + ".hash", {bytes_to_mpz(h.data(), h.size())});
    const std::vector<mpz_class>& th = c.peer_values(r);
    if (th.size() != 1) throw Fault(c.peer(), "malformed hash record: " + label, r.first(c.peer()));
    if (peer_rec) *peer_rec = r.first(c.peer());
    const uint8_t* sent = mine;
    Bytes changed;
    if (c.cheat(label + ".swap") && n > 0) {   // test hook: data differs from the signed hash
        changed.assign(mine, mine + n);
        changed[0] ^= 1;
        sent = changed.data();
    }
    const bool size_ok = c.swap_into(sent, n, theirs, n);
    Bytes hp = size_ok ? sha256(theirs, n) : Bytes{};
    if (!size_ok || bytes_to_mpz(hp.data(), hp.size()) != th[0])
        throw Fault(c.peer(), "published share does not match its signed hash: " + label, r.first(c.peer()));
    if (hashes) {
        const Bytes& h0 = c.me == 0 ? h : hp;
        const Bytes& h1 = c.me == 0 ? hp : h;
        hashes->assign(h0.begin(), h0.end());
        hashes->insert(hashes->end(), h1.begin(), h1.end());
    }
}

// Public rule ASSIGN: `count` indices drawn uniformly, without repetition, from the
// indices of [0, 2^nw) not in `used`, with a PRG (SHA-256 in counter mode) on `seed`.
inline std::vector<uint64_t> assign_indices(const Bytes& seed, size_t count, uint32_t nw, const std::vector<uint64_t>& used) {
    const uint64_t Nw = uint64_t(1) << nw;
    std::set<uint64_t> taken(used.begin(), used.end());
    if (count > Nw - taken.size()) throw std::runtime_error("ASSIGN: not enough unused indices");
    std::vector<uint64_t> out;
    const uint64_t lim = (~uint64_t(0) / Nw) * Nw;   // rejection bound against modulo bias
    for (uint64_t ctr = 0; out.size() < count; ctr++) {
        Writer w;
        w.str("parry-assign");
        w.bytes(seed);
        w.u64(ctr);
        Bytes h = sha256(w.buf);
        for (int k = 0; k < 4 && out.size() < count; k++) {
            uint64_t x = 0;
            for (int q = 0; q < 8; q++) x = (x << 8) | h[8 * k + q];
            if (x >= lim) continue;
            if (taken.insert(x % Nw).second) out.push_back(x % Nw);
        }
    }
    return out;
}

// Digest of the list of indices given out so far (both servers must agree on it).
inline mpz_class used_digest(const std::vector<uint64_t>& used) {
    Writer w;
    w.str("parry-used-indices");
    w.u64(used.size());
    for (uint64_t i : used) w.u64(i);
    Bytes h = sha256(w.buf);
    return bytes_to_mpz(h.data(), h.size());
}

// The label under which S_b's delivery record is signed, and the context of a complaint about it.
inline const std::string kDeliverRound = "setup.deliver";
// The run and slot of a delivery ciphertext (prf/mpc_prf.h, delivery_label).
inline std::string delivery_place(const Bytes& session, uint64_t loc) { return hex(session) + "/loc" + std::to_string(loc); }
inline std::string delivery_bind(const Bytes& session, const Record& r) {
    return hex(session) + "/" + std::to_string(r.round) + "/" + std::to_string(r.pos);
}

struct SetupResult {
    std::vector<AccessEntry> access;
    size_t requests = 0, malformed = 0, valid_keys = 0, assigned = 0, unserved = 0;
    double t_write = 0, t_open = 0, t_prf = 0, t_deliver = 0;   // seconds per stage
    uint64_t b_write = 0, b_open = 0, b_prf = 0, b_deliver = 0; // bytes per stage (sent + received)
};

inline SetupResult run_setup(Party& c, const ServerState& st, BoardState& bs, PrepStore& prep,
                             const std::vector<SetupShareIn>& reqs, std::vector<block>* setupdb_out = nullptr) {
    using clk = std::chrono::steady_clock;
    SetupResult res;
    const int me = c.me, pe = c.peer();
    const uint32_t ns = bs.ns;
    const uint64_t Ns = uint64_t(1) << ns;
    const size_t R = reqs.size();
    res.requests = R;

    auto bytes = [&] { return c.ch ? c.ch->stats.total() : 0; };
    uint64_t b0 = bytes();
    // ---------------- Stage 1: registration (Riposte-style write) ----------------
    auto t0 = clk::now();
    Round r0 = c.post1("setup.start", {mpz_class(static_cast<unsigned long>(R)), used_digest(bs.used),
                                       mpz_class(static_cast<unsigned long>(prep.setup_left()))});
    if (c.peer_values(r0) != c.my_values(r0))
        throw std::runtime_error("the two servers got a different number of registrations, or their board or prep files differ");
    // A malformed DPF key is the writer's fault. Both servers must skip the same
    // registrations, so each one reports the malformed keys it got.
    std::vector<char> skip(R, 0);
    std::vector<mpz_class> bad;
    for (size_t q = 0; q < R; q++)
        if (!reqs[q].fcw_ok || reqs[q].s.key.n != ns || reqs[q].s.key.root_t != me)
            bad.push_back(mpz_class(static_cast<unsigned long>(q)));
    Round rb = c.post1("setup.malformed", bad);
    for (const std::vector<mpz_class>* L : {&c.my_values(rb), &c.peer_values(rb)})
        for (const mpz_class& q : *L) {
            if (q < 0 || q >= static_cast<unsigned long>(R)) throw Fault(pe, "setup: malformed list", rb.first(pe));
            skip[q.get_ui()] = 1;
        }
    for (char s : skip) res.malformed += s;
    // Each server adds its DPF output of every registration to its share of SETUPDB.
    std::vector<block> sdb(Ns * kSlotBlocks, _mm_setzero_si128());
    std::vector<block> seeds;
    std::vector<uint8_t> tb;
    for (size_t q = 0; q < R; q++) {
        if (skip[q]) continue;
        dpf_eval_all(reqs[q].s.key, seeds, tb);
        const Slot& fcw = reqs[q].s.fcw;
        for_ranges(Ns, [&](size_t lo, size_t hi) {
            for (size_t j = lo; j < hi; j++) {
                const Slot x = leaf_blocks<kSlotBlocks>(seeds[j]);
                block* dst = &sdb[j * kSlotBlocks];
                for (size_t k = 0; k < kSlotBlocks; k++) dst[k] = bxor(dst[k], xor_if(x[k], fcw[k], tb[j]));
            }
        });
    }
    res.t_write = secs_since(t0);
    res.b_write = bytes() - b0;
    b0 = bytes();

    // ---------------- Stage 2: open SETUPDB, assign indices ----------------
    t0 = clk::now();
    Bytes hashes;
    std::vector<block> theirs(sdb.size());
    open_large_share_into(c, reinterpret_cast<const uint8_t*>(sdb.data()), sdb.size() * 16, reinterpret_cast<uint8_t*>(theirs.data()),
                          "setup.db", &hashes);
    for (size_t k = 0; k < sdb.size(); k++) sdb[k] = bxor(sdb[k], theirs[k]);
    if (setupdb_out) *setupdb_out = sdb;
    std::vector<char> valid(Ns, 0);
    std::vector<EcPoint> pks(Ns);
    for_ranges(Ns, [&](size_t lo, size_t hi) {
        for (size_t l = lo; l < hi; l++) valid[l] = key_of_slot(&sdb[l * kSlotBlocks], pks[l]);
    }, 64);
    std::vector<uint64_t> locs;
    for (uint64_t l = 0; l < Ns; l++)
        if (valid[l]) locs.push_back(l);
    res.valid_keys = locs.size();
    // Locations beyond the packages (or the free indices) get nothing now; those writers register again.
    const uint64_t free_idx = (uint64_t(1) << bs.nw) - bs.used.size();
    const size_t A = static_cast<size_t>(std::min<uint64_t>({locs.size(), prep.setup_left(), free_idx}));
    res.unserved = locs.size() - A;
    locs.resize(A);
    // ASSIGN's seed is the opened SETUPDB with both hashes: each share was fixed by its hash
    // first, so a rushing server cannot steer the seed. (Semi-honest mode: no hashes.)
    Writer sw;
    sw.bytes(c.log.session());
    sw.bytes(hashes);
    sw.bytes(sha256(reinterpret_cast<const uint8_t*>(sdb.data()), sdb.size() * 16));
    const std::vector<uint64_t> idx = assign_indices(sha256(sw.buf), A, bs.nw, bs.used);
    std::vector<mpz_class> asg;
    for (size_t a = 0; a < A; a++) {
        asg.push_back(mpz_class(static_cast<unsigned long>(locs[a])));
        asg.push_back(mpz_class(static_cast<unsigned long>(idx[a])));
    }
    std::vector<mpz_class> asg_sent = asg;
    if (c.cheat("setup.assign") && !asg_sent.empty()) asg_sent[1] += 1;   // test hook
    Round r2 = c.post1("setup.assign", asg_sent);
    if (c.peer_values(r2) != asg) throw Fault(pe, "setup: signed assignment differs from the public rule ASSIGN", r2.first(pe));
    // The indices are used up now, before the PRF and the delivery, even if this run is
    // cancelled later: a cancelled run may already have handed a writer its records (a server
    // can publish them), so the same index must never go to another writer.
    bs.used.insert(bs.used.end(), idx.begin(), idx.end());
    std::sort(bs.used.begin(), bs.used.end());
    if (!prep.dir.empty()) save_board(prep.dir, prep.me, bs);
    res.t_open = secs_since(t0);
    res.b_open = bytes() - b0;
    b0 = bytes();

    // ---------------- Stage 2, step 3: MPC-PRF in delivery mode ----------------
    t0 = clk::now();
    const size_t first = prep.take_setup(A);   // marked used on disk before anything is opened
    std::vector<MulJob> jobs(A);
    parallel_for(A, [&](size_t a) {
        const SetupPackage& P = prep.p.sp[first + a];
        // public input x = i*: S0's share is i*, S1's is 0; C_{x,0} = g^{i*}, C_{x,1} = 1
        jobs[a] = prf_begin(c, st.key, share_public(c, idx[a]), P.r, P.t);
    });
    Opener op;
    for (const MulJob& j : jobs) op.add(j);
    const std::vector<mpz_class> ev = op.run(c, "setup.prf.mul");
    std::vector<CShared> omega(A);
    // omega = r (k + i*), not opened. The delivery record and the writer's check name both
    // commitments, so mine is filled in (sharing.h: it is not derived by local operations).
    parallel_for(A, [&](size_t a) { omega[a] = with_both_commitments(c, mul_end(c, jobs[a], ev[2 * a], ev[2 * a + 1])); });
    res.t_prf = secs_since(t0);
    res.b_prf = bytes() - b0;
    b0 = bytes();

    // ---------------- Stage 3: delivery ----------------
    // Each S_b encrypts (i*, omega_b, rho_{omega,b}) to the key at the location and posts it.
    t0 = clk::now();
    std::vector<std::vector<mpz_class>> recs(A);
    if (c.semi_honest) {
        // Semi-honest mode: (l, i*, pk) and omega_b encrypted to pk, without commitments or
        // the proof of u; the peer's record is checked only for its shape.
        parallel_for(A, [&](size_t a) {
            const EcPoint& pk = pks[locs[a]];
            recs[a] = {mpz_class(static_cast<unsigned long>(locs[a])), mpz_class(static_cast<unsigned long>(idx[a])), ec_to_mpz(pk)};
            hel_put_plain(recs[a], delivery_encrypt_sh(c, pk, omega[a], delivery_place(c.log.session(), locs[a])));
        });
        Round r3 = c.post(kDeliverRound, recs, A);
        std::vector<char> bad_rec(A, 0);
        parallel_for(A, [&](size_t a) {
            const std::vector<mpz_class>& v = c.peer_values(r3, a);
            HCipher ct;
            bad_rec[a] = v.size() != kDeliveryRecordSH || !std::equal(v.begin(), v.begin() + 3, recs[a].begin()) ||
                         !hel_get_plain(v, 3, kDeliverySizeSH, ct) || !hel_shape_ok(c.F(), ct, kDeliverySizeSH);
        });
        for (size_t a = 0; a < A; a++)
            if (bad_rec[a]) throw std::runtime_error("setup: malformed delivery record from the other server");
        for (size_t a = 0; a < A; a++) {
            AccessEntry e;
            e.loc = locs[a];
            e.istar = idx[a];
            e.pk = pks[locs[a]];
            e.rec[0] = c.rec(r3.ids[0][a]);
            e.rec[1] = c.rec(r3.ids[1][a]);
            res.access.push_back(std::move(e));
        }
        res.assigned = A;
        res.t_deliver = secs_since(t0);
        res.b_deliver = bytes() - b0;
        return res;
    }
    parallel_for(A, [&](size_t a) {
        const EcPoint& pk = pks[locs[a]];
        recs[a] = {mpz_class(static_cast<unsigned long>(locs[a])), mpz_class(static_cast<unsigned long>(idx[a])),
                   ec_to_mpz(pk), omega[a].C[0], omega[a].C[1]};
        hel_put(recs[a], delivery_encrypt(c, pk, idx[a], omega[a], delivery_place(c.log.session(), locs[a])));
    });
    Round r3 = c.post(kDeliverRound, recs, A);
    // The peer's record must name the same location, index, key and commitments, and its
    // ciphertext must be well formed (both public), else the peer is blamed right away.
    // Whether the encrypted share is right only the writer can see (its complaint, client.cpp).
    std::vector<char> bad_rec(A, 0);
    parallel_for(A, [&](size_t a) {
        const std::vector<mpz_class>& v = c.peer_values(r3, a);
        HCipher ct;
        bad_rec[a] = v.size() != kDeliveryRecord || !std::equal(v.begin(), v.begin() + 5, recs[a].begin()) ||
                     !hel_get(v, 5, kDeliverySize, ct) ||
                     !hel_well_formed(c.F(), delivery_label(delivery_place(c.log.session(), locs[a]), pe), pks[locs[a]], ct,
                                      kDeliverySize);
    });
    for (size_t a = 0; a < A; a++)
        if (bad_rec[a]) throw Fault(pe, "setup: malformed delivery record", r3.ids[pe][a]);
    for (size_t a = 0; a < A; a++) {
        AccessEntry e;
        e.loc = locs[a];
        e.istar = idx[a];
        e.pk = pks[locs[a]];
        e.Comega[0] = omega[a].C[0];
        e.Comega[1] = omega[a].C[1];
        e.rec[0] = c.rec(r3.ids[0][a]);
        e.rec[1] = c.rec(r3.ids[1][a]);
        res.access.push_back(std::move(e));
    }
    res.assigned = A;
    res.t_deliver = secs_since(t0);
    res.b_deliver = bytes() - b0;
    return res;
}

}  // namespace parry
