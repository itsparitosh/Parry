// write.h: one write epoch.
// Rounds: r0 (same requests on both sides), a1 (complaints, eps/del of omega and U),
// a2 (omega; then y = omega^d v and B = y - WP), a3 (eps/del of Z = U * B), a4 (Z).
// Accepted (Z = 0) requests are then written: w0 opens chat = i* + N - c + N mu and
// carries fcw_b xor m_b, and each server updates its share (update.h).
// x = H(m_0) - H(m_1) is 0 only for cover traffic, so Z = 0 iff cover or a valid WP.
// The DPF, fcw and the update are semi-honest (as in Remise); everything else is
// checked and a cheater is blamed from signed records. With --semi-honest (benchmark
// only) nothing is checked: requests carry no commitments, openings no randomness.
#pragma once
#include "bb/setup.h"
#include "bb/update.h"
#include <set>

namespace parry {

enum WriteStatus : int { kDropped = -1, kRejected = 0, kAccepted = 1 };

struct WriteResult {
    uint64_t epoch = 0;          // the epoch of the requests (the board now has epoch + 1)
    std::vector<int> status;
    size_t accepted = 0, rejected = 0, dropped = 0, complaints = 0;
    // seconds and bytes (sent + received) of the stages, as in Remise. eval = making the DPFs
    // online (accepted requests only); the write expands the keys inside the update (update.h).
    double t_eval = 0, t_audit = 0, t_write = 0, t_publish = 0;
    uint64_t b_eval = 0, b_audit = 0, b_write = 0;
    // the same, in finer steps: audit = check (step 1) + prf (PRF and Z); write = rounds + update
    double t_check = 0, t_prf = 0, t_wround = 0, t_update = 0;
    uint64_t b_check = 0, b_prf = 0;
    double cpu_expand = 0;       // CPU seconds spent expanding DPF keys inside the update (all cores)
};

// The openings of S_b's values, decrypted: (i_b, rho, w_b, rho, rho_x, m_b packed). They
// are valid if they open S_b's commitments, with x_b recomputed from m_b. m gets m_b.
inline bool openings_ok(const Field& F, const Pedersen& ped, const WriteRequest& q, int b, uint32_t B, const std::vector<mpz_class>& o,
                        std::vector<block>* m = nullptr) {
    if (o.size() != open_size(B) || !ped.opens(q.Ci[b], o[0], o[1]) || !ped.opens(q.Cw[b], o[2], o[3])) return false;
    std::vector<block> mb;
    if (!unpack_blocks(o.data() + 5, B, mb) || !ped.opens(q.Cx[b], msg_share_value(F, mb, b), o[4])) return false;
    if (m) *m = std::move(mb);
    return true;
}

// What a complaint about request q is bound to: this run, the epoch, the position, the label.
inline std::string complaint_bind(const Bytes& session, uint64_t epoch, size_t q, const std::string& label) {
    return hex(session) + "/write/" + std::to_string(epoch) + "/" + std::to_string(q) + "/" + label;
}

inline WriteResult run_write(Party& c, const ServerState& st, BoardState& bs, PrepStore& prep,
                             const std::vector<std::vector<mpz_class>>& reqs, std::vector<block>& db) {
    using clk = std::chrono::steady_clock;
    WriteResult res;
    const int me = c.me, pe = c.peer();
    const size_t Q = reqs.size();
    const uint32_t EB = bs.leafsize;   // blocks per entry
    const uint64_t Nw = uint64_t(1) << bs.nw;
    const mpz_class Nz(static_cast<unsigned long>(Nw));
    if (db.size() != Nw * EB) throw std::runtime_error("database share has the wrong size");
    if (prep.dpf_left() && prep.p.B != EB) throw std::runtime_error("the write packages were made for another entry size");
    res.status.assign(Q, kRejected);
    auto bytes = [&] { return c.ch->stats.total(); };
    const uint64_t epoch = bs.epoch;   // the epoch of these requests
    res.epoch = epoch;

    // ================= AUDIT =================
    // ---------------- Step 1: the same requests on both sides ----------------
    auto t0 = clk::now();
    uint64_t b0 = bytes();
    const Bytes dg = sha256(encode_requests(reqs));
    Round r0 = c.post1("write.requests", {mpz_class(static_cast<unsigned long>(epoch)), mpz_class(static_cast<unsigned long>(Q)),
                                          bytes_to_mpz(dg.data(), dg.size()),
                                          mpz_class(static_cast<unsigned long>(prep.auth_left())),
                                          mpz_class(static_cast<unsigned long>(prep.dpf_left())),
                                          prep.dpf_ready_pattern(),
                                          mpz_class(static_cast<unsigned long>(dpf_mem_budget() >> 20))});
    if (c.peer_values(r0) != c.my_values(r0))
        throw std::runtime_error("the two servers got different write requests, or their board or prep files or DPF memory differ");
    // Use up the epoch before anything is opened, so a request of a cancelled epoch
    // can never be replayed next to its writer's new one.
    bs.epoch = epoch + 1;
    if (!prep.dir.empty()) {
        save_board(prep.dir, prep.me, bs);
        save_epoch_pub(prep.dir, bs.epoch);   // public: the epoch writers must use next
    }

    // public checks (the same result on both sides)
    // Semi-honest mode (c.semi_honest): requests without commitments (requests.h, make_request_sh);
    // a repeat is a request with the same values (there is no label naming commitments).
    const bool shm = c.semi_honest;
    std::vector<WriteRequest> rq(Q);
    std::vector<std::string> label(Q), same(Q);   // same: requests with equal `same` are repeats
    std::vector<char> drop(Q, 0);
    const size_t nopen = shm ? open_size_sh(EB) : open_size(EB);
    parallel_for(Q, [&](size_t q) {
        WriteRequest& x = rq[q];
        if (shm) {
            if (!parse_request_sh(reqs[q], EB, x.epoch, x.ct) || x.epoch != epoch) { drop[q] = 1; return; }
            label[q] = write_label_sh(epoch);
            Writer w;
            w.mpzs(reqs[q]);
            same[q] = hex(sha256(w.buf));
            for (int b = 0; b < 2; b++)
                if (!hel_shape_ok(c.F(), x.ct[b], nopen)) drop[q] = 1;
            return;
        }
        if (!parse_request(reqs[q], EB, x) || x.epoch != epoch || !c.ped.all_in_group(request_commitments(x))) {
            drop[q] = 1;
            return;
        }
        label[q] = write_label(x);
        same[q] = label[q];
        // Only the shape here: the proof of u is checked before a complaint reveals K.
        for (int b = 0; b < 2; b++)
            if (!hel_shape_ok(c.F(), x.ct[b], nopen)) drop[q] = 1;
    });

    // private check: my openings. On a mismatch I complain: with K and its proof if the
    // proof of u is valid (kind 1), else without K, pointing at the failed proof (kind 0).
    std::vector<std::vector<mpz_class>> open(Q);
    std::vector<std::vector<block>> msg(Q);   // my share m_b of each request's update
    std::vector<char> wrong(Q, 0), nopok(Q, 0);
    std::vector<HComplaint> cps(Q);
    parallel_for(Q, [&](size_t q) {
        if (drop[q]) return;
        EcPoint K;
        if (!hel_key(bs.ek, rq[q].ct[me], K)) { wrong[q] = 1; nopok[q] = shm; return; }   // cannot happen: R was checked
        open[q] = hel_decrypt_with(c.F(), label[q], bs.ek.pk, rq[q].ct[me], K);
        if (shm) {   // (i_b, w_b, m_b): only m_b can be malformed; then a plain complaint (kind 0)
            wrong[q] = open[q].size() != nopen || !unpack_blocks(open[q].data() + 2, EB, msg[q]);
            nopok[q] = wrong[q];
            return;
        }
        wrong[q] = !openings_ok(c.F(), c.ped, rq[q], me, EB, open[q], &msg[q]) || c.cheat("write.complain");   // test hook: false complaint
        if (!wrong[q]) return;
        nopok[q] = !hel_well_formed(c.F(), label[q], bs.ek_pub[me], rq[q].ct[me], nopen) || c.cheat("write.nopok");   // test hook
        if (!nopok[q]) cps[q] = make_complaint(complaint_bind(c.log.session(), epoch, q, label[q]), bs.ek, rq[q].ct[me]);
    });
    // My complaints, as plain values for the first audit round: per complaint (q, kind, the
    // complaint's values for kind 1).
    std::vector<mpz_class> mine;
    size_t my_complaints = 0;
    for (size_t q = 0; q < Q; q++)
        if (wrong[q]) {
            mine.push_back(mpz_class(static_cast<unsigned long>(q)));
            mine.push_back(mpz_class(nopok[q] ? 0 : 1));
            if (!nopok[q]) complaint_put(mine, cps[q]);
            my_complaints++;
        }

    // The candidates: the requests that passed the public checks (the same on both sides).
    // Each takes an authorization package now, before anything is opened; a candidate that is
    // dropped after the complaints has used up its package (it opened only masked values).
    std::vector<size_t> Cn;
    for (size_t q = 0; q < Q; q++)
        if (!drop[q]) Cn.push_back(q);
    const size_t nc = Cn.size();
    const size_t first = prep.take_auth(nc);   // marked used on disk before anything is opened
    res.t_check = secs_since(t0);
    res.b_check = bytes() - b0;

// ---------------- Steps 2-3: PRF and authorization check (4 rounds) ----------------
// a1 also carries the complaints. A server opens eps/del only for candidates it does not
// complain about; they are masked by fresh triples, so a candidate dropped later leaks nothing.
    const std::string id = c.fresh_id("epoch" + std::to_string(epoch));
    struct Job {
        CShared I, W;
        MulJob j_prf, j_u, j_z;
        CShared omega, U, y, B, Z;
    };
    std::vector<Job> jc(nc);   // one per candidate; for one I complain about, only the peer's commitments matter
    parallel_for(nc, [&](size_t k) {
        const size_t q = Cn[k];
        const AuthPackage& P = prep.p.ap[first + k];
        const WriteRequest& x = rq[q];
        const bool ok = !wrong[q];
        const std::vector<mpz_class>& o = open[q];
        auto val = [&](size_t i) { return ok ? o[i] : mpz_class(0); };
        Job& r = jc[k];
        if (shm) {   // no commitments: rho = 0, C = {1, 1}
            r.I = CShared{val(0), 0, {1, 1}};
            r.W = CShared{val(1), 0, {1, 1}};
            const CShared X{ok ? msg_share_value(c.F(), msg[q], me) : mpz_class(0), 0, {1, 1}};
            r.j_prf = prf_begin(c, st.key, r.I, P.mask.r, P.t_prf);
            r.j_u = mul_begin(c, P.zeta, X, P.t_u);
            return;
        }
        r.I = CShared{val(0), val(1), {x.Ci[0], x.Ci[1]}};
        r.W = CShared{val(2), val(3), {x.Cw[0], x.Cw[1]}};
        // x = H(m_0) - H(m_1): my share recomputed from my m_b (openings_ok checked it opens Cx[me])
        const CShared X{ok ? msg_share_value(c.F(), msg[q], me) : mpz_class(0), val(4), {x.Cx[0], x.Cx[1]}};
        r.j_prf = prf_begin(c, st.key, r.I, P.mask.r, P.t_prf);   // (k + i*) * r
        r.j_u = mul_begin(c, P.zeta, X, P.t_u);                   // zeta * x
    });
    auto job_items = [&](size_t k, std::vector<const CShared*>& v) {
        v.push_back(&jc[k].j_prf.eps_in); v.push_back(&jc[k].j_prf.del_in);
        v.push_back(&jc[k].j_u.eps_in); v.push_back(&jc[k].j_u.del_in);
    };
    std::vector<const CShared*> my_items;
    for (size_t k = 0; k < nc; k++)
        if (!wrong[Cn[k]]) job_items(k, my_items);
    // The peer's complaints (parsed from its plain values) say which candidates it opened.
    struct PeerComplaint { size_t q = 0; std::vector<mpz_class> v; };
    std::vector<PeerComplaint> pcs;
    std::vector<char> peer_skip(Q, 0);
    const PeerOpening op1 = open_lists(c, id + ".r1", mine, my_items, [&](const std::vector<mpz_class>& pre, std::vector<const CShared*>& items) {
        pcs.clear();
        std::fill(peer_skip.begin(), peer_skip.end(), 0);
        for (size_t i = 0; i < pre.size();) {
            if (i + 2 > pre.size() || pre[i] < 0 || pre[i] >= static_cast<unsigned long>(Q)) return false;
            const size_t q = pre[i].get_ui();
            const size_t len = pre[i + 1] == 0 ? 2 : pre[i + 1] == 1 && !shm ? 2 + kComplaintSize : 0;
            if (len == 0 || i + len > pre.size() || drop[q] || peer_skip[q]) return false;   // a kind, length, candidate, once
            peer_skip[q] = 1;
            pcs.push_back({q, std::vector<mpz_class>(pre.begin() + static_cast<long>(i), pre.begin() + static_cast<long>(i + len))});
            i += len;
        }
        for (size_t k = 0; k < nc; k++)
            if (!peer_skip[Cn[k]]) job_items(k, items);
        return true;
    });
    // Judge the peer's complaints from public data: true -> the writer's fault, drop;
    // false -> the peer lied to drop a valid request: blame.
    const size_t np = pcs.size();
    std::vector<char> verdict(np, 0);   // 0 malformed, 1 upheld, 2 false
    parallel_for(np, [&](size_t k) {
        const std::vector<mpz_class>& v = pcs[k].v;
        const size_t q = pcs[k].q;
        if (shm) { verdict[k] = 1; return; }   // semi-honest: a complaint is the writer's fault
        if (v[1] == 0) {   // "its proof of u fails": the writer's fault if it does, else a false complaint
            verdict[k] = hel_well_formed(c.F(), label[q], bs.ek_pub[pe], rq[q].ct[pe], nopen) ? 2 : 1;
            return;
        }
        HComplaint cp;
        if (!complaint_get(v, 2, cp)) return;   // verdict stays 0
        const bool writer_fault = judge_complaint(
            c.F(), label[q], complaint_bind(c.log.session(), epoch, q, label[q]), bs.ek_pub[pe], rq[q].ct[pe], nopen, cp,
            [&](const std::vector<mpz_class>& o) { return openings_ok(c.F(), c.ped, rq[q], pe, EB, o); });
        verdict[k] = writer_fault ? 1 : 2;
    });
    for (size_t k = 0; k < np; k++) {
        if (verdict[k] == 0) throw Fault(pe, "write: malformed complaint", op1.rec);
        if (verdict[k] == 2) throw Fault(pe, "write: false complaint about a valid request", op1.rec);
        drop[pcs[k].q] = 1;
    }
    for (size_t q = 0; q < Q; q++)
        if (wrong[q]) drop[q] = 1;
    res.complaints = my_complaints + np;
// Repeats (same label): keep only the first one still in. Done after the complaints, so a
// copy of someone's commitments with a garbage ciphertext, sent first, cannot push it out.
    {
        std::set<std::string> seen;
        for (size_t q = 0; q < Q; q++)
            if (!drop[q] && !seen.insert(same[q]).second) drop[q] = 1;
    }
    // The opened eps, del of the requests that stay: my share + the peer's (from the shares the
    // peer posted, in its order: candidates it did not complain about).
    std::vector<size_t> V, kof;   // V: request numbers that stay; kof: their candidate position
    {
        std::vector<size_t> peer_pos(nc, SIZE_MAX);
        for (size_t k = 0, j = 0; k < nc; k++)
            if (!peer_skip[Cn[k]]) peer_pos[k] = j++;
        for (size_t k = 0; k < nc; k++) {
            const size_t q = Cn[k];
            if (drop[q]) { res.status[q] = kDropped; continue; }
            V.push_back(q);
            kof.push_back(k);
        }
        for (size_t q = 0; q < Q; q++)
            if (drop[q]) res.status[q] = kDropped;
        const size_t n = V.size();
        std::vector<Job> jb(n);
        parallel_for(n, [&](size_t i) {
            const size_t k = kof[i];
            const size_t at = 4 * peer_pos[k];   // a request that stays was opened by both
            Job& r = jc[k];
            const mpz_class e1 = c.F().add(r.j_prf.eps_in.x, op1.shares[at]), d1 = c.F().add(r.j_prf.del_in.x, op1.shares[at + 1]);
            const mpz_class e2 = c.F().add(r.j_u.eps_in.x, op1.shares[at + 2]), d2 = c.F().add(r.j_u.del_in.x, op1.shares[at + 3]);
            r.omega = mul_end(c, r.j_prf, e1, d1);
            r.U = mul_end(c, r.j_u, e2, d2);
            jb[i] = std::move(r);
        });
        jc = std::move(jb);
    }
    const size_t n = V.size();
    std::vector<Job>& jb = jc;
    Opener a2;
    for (const Job& r : jb) a2.add(r.omega);
    const std::vector<mpz_class> v2 = a2.run(c, id + ".r2");
    std::vector<char> omega_zero(n, 0);
    parallel_for(n, [&](size_t k) {
        Job& r = jb[k];
        const AuthPackage& P = prep.p.ap[first + kof[k]];
        omega_zero[k] = v2[k] == 0;                          // k + i* = 0: negligible, the request is rejected
        r.y = omega_zero[k] ? share_public(c, 0) : prf_shared_end(c, P.mask.v, v2[k]);   // y = F_k(i*)
        r.B = sub(c, r.y, r.W);                              // B = y - WP
        r.j_z = mul_begin(c, r.U, r.B, P.t_z);               // Z = U * B
    });
    Opener a3;
    for (const Job& r : jb) a3.add(r.j_z);
    const std::vector<mpz_class> v3 = a3.run(c, id + ".r3");
    parallel_for(n, [&](size_t k) { jb[k].Z = mul_end(c, jb[k].j_z, v3[2 * k], v3[2 * k + 1]); });
    Opener a4;
    for (const Job& r : jb) a4.add(r.Z);
    const std::vector<mpz_class> Z = a4.run(c, id + ".r4");
    std::vector<size_t> acc;   // positions k (in V) of the accepted requests
    for (size_t k = 0; k < n; k++) {
        const bool ok = Z[k] == 0 && !omega_zero[k];
        res.status[V[k]] = ok ? kAccepted : kRejected;
        if (ok) acc.push_back(k);
    }
    res.t_audit = secs_since(t0);
    res.b_audit = bytes() - b0;
    res.t_prf = res.t_audit - res.t_check;
    res.b_prf = res.b_audit - res.b_check;

    // ================= WRITE (accepted requests only) =================
    const size_t A = acc.size();
    if (A > 0) {
        // ---- eval: make the DPFs that are not preprocessed (online mode), 2 rounds per level ----
        t0 = clk::now();
        b0 = bytes();
        // prep.dpf_now (the experiment's --dpf-mode online): nothing was made offline for the
        // writes, so the whole write package of every accepted write (OTs, c, mu) is made here,
        // in eval; its DPF is then made below like any online package.
        if (prep.dpf_now)
            for (DpfPackage& x : gen_dpf_packages(c, A, bs.nw, EB, DpfMode::Online)) prep.p.dp.push_back(std::move(x));
        // Write packages: accepted request a (in order) uses package fd + a. Reserved on disk
        // before anything of them is used; the label of w0 names the first one, so the log shows
        // which DPF every write used.
        const size_t fd = prep.take_dpf(A);
        auto dpkg = [&](size_t a) -> const DpfPackage& { return prep.p.dp[fd + a]; };
        const std::string wid = id + ".dpf" + std::to_string(fd);
        std::vector<const DpfKey*> key(A);
        std::vector<const std::vector<block>*> fcw(A);
        std::vector<size_t> online;
        for (size_t a = 0; a < A; a++) {
            if (dpkg(a).ready) { key[a] = &dpkg(a).key; fcw[a] = &dpkg(a).fcw; }
            else online.push_back(a);
        }
        std::vector<DpfKey> okeys;
        std::vector<std::vector<block>> ofcw, oleaves;
        std::vector<std::vector<uint8_t>> obits;
        // Keep the leaves of the DPFs made here for the update (no second expansion), if all of
        // them fit in the DPF memory together (both servers decide alike: same budget, sizes).
        const bool keep_leaves = !online.empty() && online.size() * dpf_gen_bytes(bs.nw, true) <= dpf_mem_budget();
        if (!online.empty()) {
            std::vector<const DpfPrep*> preps(online.size());
            for (size_t i = 0; i < online.size(); i++) preps[i] = &dpkg(online[i]).prep;
            okeys = dpf_gen_from(c, bs.nw, preps, LeafVisitor{}, 0, EB, &ofcw, keep_leaves ? &oleaves : nullptr,
                                 keep_leaves ? &obits : nullptr);
            for (size_t i = 0; i < online.size(); i++) { key[online[i]] = &okeys[i]; fcw[online[i]] = &ofcw[i]; }
        }
        for (size_t a = 0; a < A; a++)
            if (key[a]->n != bs.nw || fcw[a]->size() != EB) throw std::runtime_error("write package for another board size");
        res.t_eval = secs_since(t0);
        res.b_eval = bytes() - b0;

        t0 = clk::now();
        b0 = bytes();

        // ---- w0, one round: open the masked shifts chat = i* + N - c + N*mu (checked), and
        //      send fcw_b xor m_b for every write as plain values; CW = both XORed =
        //      fcw_0 xor fcw_1 xor dM. The two do not depend on each other. ----
        std::vector<CShared> ch(A);
        parallel_for(A, [&](size_t a) {
            const DpfPackage& P = dpkg(a);
            ch[a] = add_const(c, add(c, sub(c, jb[acc[a]].I, P.c), scale(c, P.mu, Nz)), Nz);
        });
        std::vector<const CShared*> chp(A);
        for (size_t a = 0; a < A; a++) chp[a] = &ch[a];
        std::vector<block> cw(A * size_t(EB));
        std::vector<mpz_class> u;
        u.reserve(A * EB);
        for (size_t a = 0; a < A; a++) {
            const std::vector<block>& m = msg[V[acc[a]]];
            for (uint32_t q = 0; q < EB; q++) {
                block v = _mm_xor_si128((*fcw[a])[q], m[q]);
                if (c.cheat("write.cw") && a == 0 && q == 0) v = _mm_xor_si128(v, _mm_set_epi64x(0, 1));   // test hook: a wrong fcw
                cw[a * EB + q] = v;
                u.push_back(bytes_to_mpz(reinterpret_cast<const uint8_t*>(&v), 16));
            }
        }
        const PeerOpening op = open_lists(c, wid + ".w0", u, chp, [&](const std::vector<mpz_class>& pre, std::vector<const CShared*>& items) {
            if (pre.size() != u.size()) return false;
            items = chp;
            return true;
        });
        std::vector<mpz_class> chat(A);
        for (size_t a = 0; a < A; a++) chat[a] = c.F().add(ch[a].x, op.shares[a]);
        for (size_t i = 0; i < u.size(); i++) {
            block v;
            if (!mpz_to_bytes(op.pre[i], reinterpret_cast<uint8_t*>(&v), 16))
                throw Fault(pe, "write: correction-word message: value too long", op.rec);
            cw[i] = _mm_xor_si128(cw[i], v);
        }
        res.t_wround = secs_since(t0);

        // ---- the update: one pass over my share ----
        auto tu = clk::now();
        std::vector<UpdateJob> jobs(A);
        for (size_t a = 0; a < A; a++) jobs[a] = {key[a], mpz_class(chat[a] % Nz).get_ui(), &cw[a * EB]};
        for (size_t i = 0; keep_leaves && i < online.size(); i++) {
            jobs[online[i]].leaves = oleaves[i].data();
            jobs[online[i]].bits = obits[i].data();
        }
        update_xor(bs.nw, EB, jobs, db, &res.cpu_expand);
        res.t_update = secs_since(tu);

        res.t_write = secs_since(t0);
        res.b_write = bytes() - b0;
    }
    for (int s : res.status) {
        if (s == kAccepted) res.accepted++;
        else if (s == kRejected) res.rejected++;
        else res.dropped++;
    }
    return res;
}

// Publishes the bulletin board: commit-then-open of both database shares (XOR shares, as
// in Remise). Memory: my share and the result only. The peer's share is received straight
// into the result, checked against its signed hash there, and my share is XORed in place.
inline std::vector<block> publish_bb(Party& c, const std::vector<block>& db) {
    long rec = -1;
    std::vector<block> out(db.size());
    open_large_share_into(c, reinterpret_cast<const uint8_t*>(db.data()), db.size() * sizeof(block),
                          reinterpret_cast<uint8_t*>(out.data()), "bb.publish", nullptr, &rec);
    for_ranges(db.size(), [&](size_t lo, size_t hi) {
        for (size_t j = lo; j < hi; j++) out[j] = _mm_xor_si128(out[j], db[j]);
    });
    return out;
}

}  // namespace parry
