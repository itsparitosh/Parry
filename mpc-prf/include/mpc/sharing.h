// sharing.h: committed sharings <x>: x = x_0 + x_1 mod p, S_b holds (x_b, rho_b), and
// the log holds C_b = Com(x_b; rho_b). Local operations derive the PEER's commitment
// (C[me] = 0 marks "not derived"); openings are checked against it; Beaver multiplication.
#pragma once
#include <functional>
#include "net/party.h"

namespace parry {

struct CShared {
    mpz_class x = 0, rho = 0;   // my share and my randomness
    mpz_class C[2] = {1, 1};    // public commitments of S_0's and S_1's share (C[me] = 0: see above)
};

// Semi-honest mode (Party::semi_honest): sharings carry no commitments (C stays {1, 1}),
// openings send the shares only and are not checked.
inline bool sh(const Party& c) { return c.semi_honest; }

// My own commitment of a sharing, Com(x; rho): equal to what derivation would give.
inline mpz_class own_commitment(const Party& c, const CShared& s) { return c.ped.commit(s.x, s.rho); }
// The sharing with both commitments filled in (for a record that names both).
inline CShared with_both_commitments(const Party& c, CShared s) {
    if (sh(c)) return s;
    s.C[c.me] = own_commitment(c, s);
    return s;
}

// Checks that every commitment the peer posted lies in G. A value outside G could
// break the binding argument, so it counts as cheating.
inline void check_peer_commitments(Party& c, const std::vector<mpz_class>& Cs, long rec, const std::string& what) {
    if (!c.ped.all_in_group(Cs)) throw Fault(c.peer(), "commitment not in G: " + what, rec);
}

// k fresh sharings in which each server picks its own shares (mine[i] is my share
// of the i-th value) and commits to them. One round.
inline std::vector<CShared> share_fresh(Party& c, const std::vector<mpz_class>& mine, const std::string& label) {
    std::vector<CShared> out(mine.size());
    if (sh(c)) {   // nothing to commit to: no round
        for (size_t i = 0; i < mine.size(); i++) out[i].x = c.F().mod(mine[i]);
        return out;
    }
    std::vector<mpz_class> Cs(mine.size());
    parallel_for(mine.size(), [&](size_t i) {
        out[i].x = c.F().mod(mine[i]);
        out[i].rho = c.F().rand();
        Cs[i] = c.ped.commit(out[i].x, out[i].rho);
    });
    Round r = c.post1(label, Cs);
    const std::vector<mpz_class>& theirs = c.peer_values(r);
    if (theirs.size() != mine.size()) throw Fault(c.peer(), "wrong number of commitments: " + label, r.first(c.peer()));
    check_peer_commitments(c, theirs, r.first(c.peer()), label);
    for (size_t i = 0; i < mine.size(); i++) {
        out[i].C[c.me] = Cs[i];
        out[i].C[c.peer()] = theirs[i];
    }
    return out;
}

// A value known only to S_owner, seen as a sharing: the other server's share is 0
// with randomness 0, whose commitment is Com(0; 0) = 1.
inline CShared share_of_one(const Party& c, int owner, const mpz_class& x, const mpz_class& rho, const mpz_class& Cx) {
    CShared s;
    if (c.me == owner) { s.x = x; s.rho = rho; }
    s.C[owner] = Cx;
    s.C[1 - owner] = 1;
    return s;
}

// A public value v: S_0 holds v, S_1 holds 0, both with randomness 0.
// So C_0 = g^v and C_1 = 1, which anyone can compute.
inline CShared share_public(const Party& c, const mpz_class& v) {
    mpz_class m = c.F().mod(v);
    return share_of_one(c, 0, m, 0, sh(c) ? mpz_class(1) : c.ped.g_pow(m));
}

// ---- Local operations ----

// <x + y>: C_{x+y,b} = C_{x,b} * C_{y,b}
inline CShared add(const Party& c, const CShared& A, const CShared& B) {
    CShared R;
    R.x = c.F().add(A.x, B.x);
    R.rho = c.F().add(A.rho, B.rho);
    if (sh(c)) return R;
    R.C[c.peer()] = c.ped.mul(A.C[c.peer()], B.C[c.peer()]);
    R.C[c.me] = 0;
    return R;
}

// <x - y>: C_{x-y,b} = C_{x,b} / C_{y,b}
inline CShared sub(const Party& c, const CShared& A, const CShared& B) {
    CShared R;
    R.x = c.F().sub(A.x, B.x);
    R.rho = c.F().sub(A.rho, B.rho);
    if (sh(c)) return R;
    R.C[c.peer()] = c.ped.mul(A.C[c.peer()], c.ped.inv(B.C[c.peer()]));
    R.C[c.me] = 0;
    return R;
}

// <k * x> for a public k: C_{kx,b} = C_{x,b}^k
inline CShared scale(const Party& c, const CShared& A, const mpz_class& k) {
    CShared R;
    R.x = c.F().mul(A.x, k);
    R.rho = c.F().mul(A.rho, k);
    if (sh(c)) return R;
    R.C[c.peer()] = c.ped.pow(A.C[c.peer()], k);
    R.C[c.me] = 0;
    return R;
}

// <x + k> for a public k: only S_0 adds k, so C_{x+k,0} = C_{x,0} * g^k.
inline CShared add_const(const Party& c, const CShared& A, const mpz_class& k) {
    CShared R = A;
    if (c.me == 0) {
        R.x = c.F().add(A.x, k);
        if (!sh(c)) R.C[0] = 0;   // mine: not derived
    } else if (!sh(c)) {
        R.C[0] = c.ped.mul(A.C[0], c.ped.g_pow(k));
    }
    return R;
}

// ---- Checked opening ----
// Each server posts its shares and checks the peer's against the peer's commitments.
// Fewer than kCombineMin items: (x_b, rho_b) per item. More: the shares and one
// rho* = sum e_i rho_i, with weights hashed after the shares; the check is
// prod C_i^e_i == Com(sum e_i x_i; rho*). If it fails, the checker asks for the single
// rho_i to name the item (the blame does not depend on the answer).
constexpr size_t kCombineMin = 32;

inline std::vector<mpz_class> opening_weights(const Party& c, uint64_t round, int sender, const std::string& label,
                                              const std::vector<mpz_class>& x, size_t n) {
    Writer w;
    w.str("parry-open-v1");
    w.bytes(c.log.session());
    w.u64(round);
    w.u64(static_cast<uint64_t>(sender));
    w.str(label);
    for (size_t i = 0; i < n; i++) w.mpz(x[i]);
    const Bytes seed = sha256(w.buf);
    std::vector<mpz_class> e(n);
    for (size_t i = 0; i < n; i++) {
        Writer q;
        q.bytes(seed);
        q.u64(i);
        const Bytes h = sha256(q.buf);
        e[i] = bytes_to_mpz(h.data(), 16);
    }
    return e;
}

namespace open_detail {
// My part of an opening round: my shares of `items` (with each rho, or with one combined rho*),
// appended to `out`. The weights depend on the round this post will get. Returns my rhos
// (to keep for a later reveal) if combined, else nothing.
inline std::vector<mpz_class> my_part(Party& c, const std::vector<const CShared*>& items, const std::string& label,
                                      std::vector<mpz_class>& out) {
    const size_t n = items.size();
    if (sh(c)) {   // semi-honest: the shares only
        for (const CShared* s : items) out.push_back(s->x);
        return {};
    }
    const bool combined = n >= kCombineMin;
    std::vector<mpz_class> shares;
    shares.reserve(n);
    for (const CShared* s : items) {
        mpz_class v = s->x;
        if (c.cheat(label)) v = c.F().add(v, 1);   // test hook: wrong share
        shares.push_back(v);
        out.push_back(v);
        if (!combined) out.push_back(s->rho);
    }
    std::vector<mpz_class> my_rho;
    if (combined) {
        const uint64_t rnd = c.next_round();
        const std::vector<mpz_class> e = opening_weights(c, rnd, c.me, label, shares, n);
        mpz_class rs = 0;
        my_rho.resize(n);
        for (size_t i = 0; i < n; i++) { my_rho[i] = items[i]->rho; rs += e[i] * items[i]->rho; }
        rs = c.F().mod(rs);
        if (c.cheat("open.combined")) rs = c.F().add(rs, 1);   // test hook: wrong rho*
        out.push_back(rs);
    }
    return my_rho;
}

// Checks the peer's part, th[at ..], for its items (their commitments C[peer]); throws Fault
// (with the record) on anything wrong, naming the item if the peer's single openings tell.
// Returns the peer's shares.
inline std::vector<mpz_class> check_peer(Party& c, const std::vector<const CShared*>& items, const std::string& label, uint64_t rnd,
                                         long rec, const std::vector<mpz_class>& th, size_t at) {
    const size_t n = items.size();
    const mpz_class& p = c.P.p();
    if (sh(c)) {   // semi-honest: the peer's shares, not checked against anything
        if (th.size() != at + n) throw Fault(c.peer(), "malformed opening record: " + label, rec);
        std::vector<mpz_class> sh_(th.begin() + static_cast<long>(at), th.end());
        for (const mpz_class& v : sh_)
            if (v < 0 || v >= p) throw Fault(c.peer(), "opened share outside F_p: " + label, rec);
        return sh_;
    }
    const bool combined = n >= kCombineMin;
    if (th.size() != at + (combined ? n + 1 : 2 * n)) throw Fault(c.peer(), "malformed opening record: " + label, rec);
    std::vector<mpz_class> sh(n);
    for (size_t i = 0; i < n; i++) {
        sh[i] = combined ? th[at + i] : th[at + 2 * i];
        if (sh[i] < 0 || sh[i] >= p) throw Fault(c.peer(), "opened share outside F_p: " + label + " item " + std::to_string(i), rec);
    }
    if (!combined) {
        std::vector<char> bad(n, 0);
        parallel_for(n, [&](size_t i) {
            const mpz_class& r = th[at + 2 * i + 1];
            bad[i] = r < 0 || r >= p || !c.ped.opens(items[i]->C[c.peer()], sh[i], r);
        });
        for (size_t i = 0; i < n; i++)
            if (bad[i]) throw Fault(c.peer(), "opening does not match commitment: " + label + " item " + std::to_string(i), rec);
        return sh;
    }
    const mpz_class& rs = th[at + n];
    const std::vector<mpz_class> e = opening_weights(c, rnd, c.peer(), label, sh, n);
    std::vector<mpz_class> Cs(n);
    mpz_class sx = 0;
    for (size_t i = 0; i < n; i++) { Cs[i] = items[i]->C[c.peer()]; sx += e[i] * sh[i]; }
    const bool ok = rs >= 0 && rs < p && c.ped.multi_pow(Cs, e) == c.ped.commit(c.F().mod(sx), rs);
    if (!ok) {
        std::string why = "combined opening does not match the commitments: " + label;
        std::vector<mpz_class> rho;
        if (!c.ask_reveal(rnd, label, n, rho)) {
            why += " (S" + std::to_string(c.peer()) + " gave no single openings when asked)";
        } else {
            std::vector<char> bad(n, 0);
            parallel_for(n, [&](size_t i) { bad[i] = rho[i] < 0 || rho[i] >= p || !c.ped.opens(Cs[i], sh[i], rho[i]); });
            size_t first = n;
            for (size_t i = 0; i < n && first == n; i++)
                if (bad[i]) first = i;
            mpz_class sr = 0;
            for (size_t i = 0; i < n; i++) sr += e[i] * rho[i];
            if (first < n) why += " item " + std::to_string(first) + " (named by its single opening, signed)";
            else if (c.F().mod(sr) != rs) why += " (rho* is not the sum of the single openings, signed)";
            else why += " (single openings check: inconsistent answer, signed)";
        }
        throw Fault(c.peer(), why, rec);
    }
    return sh;
}
}  // namespace open_detail

inline std::vector<mpz_class> open_many(Party& c, const std::vector<CShared>& items, const std::string& label) {
    const size_t n = items.size();
    std::vector<const CShared*> ptr(n);
    for (size_t i = 0; i < n; i++) ptr[i] = &items[i];
    std::vector<mpz_class> mine;
    std::vector<mpz_class> my_rho = open_detail::my_part(c, ptr, label, mine);
    Round r = c.post1(label, mine);
    const long rec = r.first(c.peer());
    const uint64_t rnd = c.rec(rec).round;
    if (n >= kCombineMin && !sh(c)) c.keep_opening(rnd, label, std::move(my_rho));
    const std::vector<mpz_class> shp = open_detail::check_peer(c, ptr, label, rnd, rec, c.peer_values(r), 0);
    std::vector<mpz_class> out(n);
    for (size_t i = 0; i < n; i++) out[i] = c.F().add(items[i].x, shp[i]);
    return out;
}

// ---- Checked openings of DIFFERENT lists, with plain values in front ----
// I post [k, k plain values, my shares as in open_many]. From the peer's plain values,
// peer_items must give the items the peer opened (or false: malformed, the peer is blamed).
// Used for the complaints in audit round a1 and the correction word in w0.
struct PeerOpening {
    std::vector<mpz_class> pre;      // the peer's plain values
    std::vector<mpz_class> shares;   // the peer's shares of its items, checked
    long rec = -1;                   // the peer's record
};
inline PeerOpening open_lists(Party& c, const std::string& label, const std::vector<mpz_class>& pre,
                              const std::vector<const CShared*>& mine,
                              const std::function<bool(const std::vector<mpz_class>&, std::vector<const CShared*>&)>& peer_items) {
    std::vector<mpz_class> msg;
    msg.reserve(1 + pre.size() + 2 * mine.size() + 1);
    msg.push_back(mpz_class(static_cast<unsigned long>(pre.size())));
    msg.insert(msg.end(), pre.begin(), pre.end());
    std::vector<mpz_class> my_rho = open_detail::my_part(c, mine, label, msg);
    Round r = c.post1(label, msg);
    PeerOpening out;
    out.rec = r.first(c.peer());
    const uint64_t rnd = c.rec(out.rec).round;
    if (mine.size() >= kCombineMin && !sh(c)) c.keep_opening(rnd, label, std::move(my_rho));
    const std::vector<mpz_class>& th = c.peer_values(r);
    if (th.empty() || th[0] < 0 || !th[0].fits_ulong_p() || th[0].get_ui() > th.size() - 1)
        throw Fault(c.peer(), "malformed opening record: " + label, out.rec);
    const size_t k = th[0].get_ui();
    out.pre.assign(th.begin() + 1, th.begin() + 1 + static_cast<long>(k));
    std::vector<const CShared*> items;
    if (!peer_items(out.pre, items)) throw Fault(c.peer(), "malformed plain values in opening record: " + label, out.rec);
    out.shares = open_detail::check_peer(c, items, label, rnd, out.rec, th, 1 + k);
    return out;
}

inline mpz_class open1(Party& c, const CShared& s, const std::string& label) { return open_many(c, {s}, label)[0]; }

// ---- Beaver multiplication ----
struct Triple { CShared a, b, c; };   // (alpha, beta, gamma) with gamma = alpha * beta

// Beaver multiplication in two halves, so many share one round: begin gives eps = x - alpha
// and del = y - beta to open; end gives z_b = gamma_b + eps beta_b + del alpha_b (+ eps del
// for S0), with the peer's commitment derived, so z = x y needs no proof.
struct MulJob { CShared eps_in, del_in; const Triple* t = nullptr; };

inline MulJob mul_begin(const Party& c, const CShared& X, const CShared& Y, const Triple& t) {
    return {sub(c, X, t.a), sub(c, Y, t.b), &t};
}

inline CShared mul_end(const Party& c, const MulJob& j, const mpz_class& eps, const mpz_class& del) {
    // gamma + eps*beta + del*alpha: the same values and commitments as add(gamma, add(scale(beta,
    // eps), scale(alpha, del))), but the peer's commitment with one double scalar multiple
    // (pow2, Shamir's trick: about 0.6 of the cost of two).
    const Triple& t = *j.t;
    const Field& F = c.F();
    CShared Z;
    Z.x = F.add(t.c.x, F.add(F.mul(eps, t.b.x), F.mul(del, t.a.x)));
    Z.rho = F.add(t.c.rho, F.add(F.mul(eps, t.b.rho), F.mul(del, t.a.rho)));
    if (sh(c)) return add_const(c, Z, F.mul(eps, del));
    const int pe = c.peer();
    Z.C[pe] = c.ped.mul(t.c.C[pe], c.ped.pow2(t.b.C[pe], eps, t.a.C[pe], del));
    Z.C[c.me] = 0;
    return add_const(c, Z, F.mul(eps, del));
}

// Collects values to open in one round.
struct Opener {
    std::vector<CShared> items;
    size_t add(const CShared& s) { items.push_back(s); return items.size() - 1; }
    size_t add(const MulJob& j) { items.push_back(j.eps_in); items.push_back(j.del_in); return items.size() - 2; }
    std::vector<mpz_class> run(Party& c, const std::string& label) { return open_many(c, items, label); }
};

// n multiplications in one round.
inline std::vector<CShared> mul_many(Party& c, const std::vector<CShared>& X, const std::vector<CShared>& Y,
                                     const std::vector<Triple>& T, const std::string& label) {
    if (X.size() != Y.size() || X.size() > T.size()) throw std::invalid_argument("mul_many: sizes");
    std::vector<MulJob> jobs(X.size());
    parallel_for(X.size(), [&](size_t i) { jobs[i] = mul_begin(c, X[i], Y[i], T[i]); });
    Opener op;
    for (const MulJob& j : jobs) op.add(j);
    std::vector<mpz_class> v = op.run(c, label);
    std::vector<CShared> Z(X.size());
    parallel_for(X.size(), [&](size_t i) { Z[i] = mul_end(c, jobs[i], v[2 * i], v[2 * i + 1]); });
    return Z;
}

// ---- saving sharings and triples (prep files, state files) ----
inline void write_cs(Writer& w, const CShared& s) { w.mpz(s.x); w.mpz(s.rho); w.mpz(s.C[0]); w.mpz(s.C[1]); }
inline CShared read_cs(Reader& r) {
    CShared s;
    s.x = r.mpz(); s.rho = r.mpz(); s.C[0] = r.mpz(); s.C[1] = r.mpz();
    return s;
}
inline void write_triple(Writer& w, const Triple& t) { write_cs(w, t.a); write_cs(w, t.b); write_cs(w, t.c); }
inline Triple read_triple(Reader& r) {
    Triple t;
    t.a = read_cs(r); t.b = read_cs(r); t.c = read_cs(r);
    return t;
}

}  // namespace parry
