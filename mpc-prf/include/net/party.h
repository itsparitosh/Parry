// party.h: one server and its copy of the public log. In every round both servers
// sign their records (with session, round and position), swap them and append them in
// the same order, so a record that fails a check is signed evidence against its sender.
#pragma once
#include "net/net.h"
#include "zk/cggmp.h"
#include <deque>
#include <set>

namespace parry {

constexpr unsigned kPaillierBits = 3072;   // Paillier modulus size (N_A)
constexpr unsigned kStatBits = 80;
constexpr size_t kSigLen = 64;              // an Ed25519 signature         // kappa: statistical hiding of the shift mask (MtA sizes are in ZkSizes)

struct Record {
    int sender = -1;
    uint64_t round = 0, pos = 0;          // where the record was posted
    std::string label;
    std::vector<mpz_class> values;
    Bytes sig;
};

inline std::string hex(const Bytes& b, size_t max = 64) {
    static const char* d = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < b.size() && i < max; i++) { s += d[b[i] >> 4]; s += d[b[i] & 15]; }
    return s;
}

// The bytes a server signs for one record.
inline Bytes record_encoding(const Bytes& session, const Record& r) {
    Writer w;
    w.str("parry-log-v1");
    w.bytes(session);
    w.u64(r.round);
    w.u64(static_cast<uint64_t>(r.sender));
    w.u64(r.pos);
    w.str(r.label);
    w.mpzs(r.values);
    return w.buf;
}

inline bool record_authentic(const Bytes& session, const Record& r, const Bytes& sender_pub) {
    return ed25519_verify(sender_pub, record_encoding(session, r), r.sig);
}

// One record in a log file (also used for the evidence of a reveal, below).
inline void write_log_record(Writer& w, const Record& r) {
    w.u64(static_cast<uint64_t>(r.sender)); w.u64(r.round); w.u64(r.pos);
    w.str(r.label); w.mpzs(r.values); w.bytes(r.sig);
}

// The log: records get ids 0, 1, 2, ... in order. spill() appends the records so far to the
// log file and frees them (ids stay valid, at() on them throws), for long preprocessing runs.
class Log {
public:
    void reset(const Bytes& session) { session_ = session; recs_.clear(); base_ = 0; spilled_ = false; }
    long append(Record r) { recs_.push_back(std::move(r)); return static_cast<long>(base_ + recs_.size()) - 1; }
    const Record& at(long id) const {
        if (id < 0 || static_cast<uint64_t>(id) < base_) throw std::logic_error("log record " + std::to_string(id) + " is no longer in memory");
        return recs_.at(static_cast<size_t>(id) - base_);
    }
    size_t size() const { return base_ + recs_.size(); }
    const Bytes& session() const { return session_; }

    // The file that spill() and save() write to (kept across sessions).
    void set_file(const std::string& path) { file_ = path; }

    // Moves the records in memory to the log file.
    void spill() {
        if (file_.empty() || recs_.empty()) return;
        write_out(file_);
        base_ += recs_.size();
        recs_.clear();
    }

    // Saves the whole log, e.g. as evidence after a blame.
    void save(const std::string& path) {
        if (spilled_ && path != file_) throw std::logic_error("log: saved to " + path + " but spilled to " + file_);
        write_out(path);
    }

private:
    Bytes session_;
    std::deque<Record> recs_;
    uint64_t base_ = 0;       // id of recs_[0]
    std::string file_;
    bool spilled_ = false;    // the file already holds this session's first records

    void write_out(const std::string& path) {
        Writer w;
        if (!spilled_) { w.str("parry-log-v2"); w.bytes(session_); }
        for (const Record& r : recs_) write_log_record(w, r);
        if (!spilled_) {
            save_file(path, w.buf);
        } else {
            std::ofstream f(path, std::ios::binary | std::ios::app);
            f.write(reinterpret_cast<const char*>(w.buf.data()), static_cast<std::streamsize>(w.buf.size()));
            if (!f) throw std::runtime_error("cannot append to " + path);
        }
        if (path == file_) spilled_ = true;
    }
};

// TEST HOOK ONLY. A server started with --cheat <point> deviates at every step
// whose label ends with <point>. Honest runs never set it. The tests use it to
// check that each kind of cheating is caught and blamed on the right server.
struct Adversary {
    std::set<std::string> points;
    bool at(const std::string& label) const {
        for (const std::string& pt : points)
            if (label.size() >= pt.size() && label.compare(label.size() - pt.size(), pt.size(), pt) == 0) return true;
        return false;
    }
};

// Record ids of one round: ids[b] are the records of S_b, in order.
struct Round {
    std::vector<long> ids[2];
    long first(int b) const { return ids[b].at(0); }
};

class Party {
public:
    const int me;                 // 0 or 1
    const Params& P;
    Pedersen ped;
    SigningKey sig;               // my signing key
    Bytes sig_pub[2];             // both servers' public signing keys
    PaillierKey pal_key;          // my Paillier key (secret)
    PaillierPub pal[2];           // both public Paillier keys; pal[me] = pal_key.pub
    RingPedersen rp[2];           // both ring-Pedersen parameters (modulus = that server's Paillier N)
    mpz_class rp_lam;             // my ring-Pedersen trapdoor lambda = log_t s (secret)
    ZkSizes Z;                    // sizes of the range proofs
    Channel* ch = nullptr;
    Log log;
    Adversary adv;
    // Semi-honest mode (benchmark only, --semi-honest): both servers are trusted, so nothing
    // is signed, committed, proven or checked. Rounds that only carry commitments or proofs
    // are left out (preprocessing: MtA round C and the commitment round of a write package;
    // setup: the hash round before SETUPDB is opened); the online audit and write rounds are
    // the same. Set by the benchmark after init and board init, which always run in full.
    bool semi_honest = false;

    Party(int b, const Params& prm) : me(b), P(prm), ped(prm), Z(prm) {}
    Party(const Party&) = delete;
    Party& operator=(const Party&) = delete;

    int peer() const { return 1 - me; }

    // My ring-Pedersen parameters with the trapdoor, for checking the peer's range proofs.
    RpVerifier rp_verifier() const { return RpVerifier{rp[me], rp_lam, &pal_key}; }
    const Field& F() const { return P.F; }
    bool cheat(const std::string& label) const { return adv.at(label); }

    // Unique name for one protocol instance. Both servers create names in the same
    // order, so they get the same names. The session id makes them unique across runs,
    // which also binds every Fiat-Shamir proof to this run.
    std::string fresh_id(const std::string& what) {
        return hex(log.session(), 8) + "/" + what + "#" + std::to_string(ctr_++);
    }

    // Starts a run: both servers agree on a fresh session id and check that the
    // peer is the server they set up with at init time.
    void start_session(const std::string& phase) {
        unsigned char nonce[16];
        random_bytes(nonce, 16);
        Writer w;
        w.str(phase);
        w.raw(nonce, 16);
        w.bytes(sig_pub[me]);
        Bytes theirs = ch->exchange(w.buf);
        Reader r(theirs);
        std::string phase_peer = r.str();
        unsigned char nonce_peer[16];
        r.raw(nonce_peer, 16);
        Bytes pub_peer = r.bytes();
        if (phase_peer != phase)
            throw std::runtime_error("the peer runs '" + phase_peer + "' but we run '" + phase + "'");
        if (!sig_pub[peer()].empty() && pub_peer != sig_pub[peer()])
            throw std::runtime_error("the peer's signing key differs from the one stored at init");
        sig_pub[peer()] = pub_peer;
        Writer s;
        s.str("parry-session");
        s.str(phase);
        const unsigned char* n0 = me == 0 ? nonce : nonce_peer;
        const unsigned char* n1 = me == 0 ? nonce_peer : nonce;
        s.raw(n0, 16);
        s.raw(n1, 16);
        log.reset(sha256(s.buf));
        kept_.clear();
        round_ = 0;
        ctr_ = 0;
    }

    // One round of the public log: I post `mine` (one record per entry), the peer
    // posts its records, both append S0's records and then S1's.
    // If expect_peer is given, the peer must post exactly that many records.
    Round post(const std::string& label, const std::vector<std::vector<mpz_class>>& mine,
               size_t expect_peer = static_cast<size_t>(-1)) {
        const uint64_t rnd = round_++;
        // On the wire: the records' values and signatures; label, round and position are
        // implied (and signed).
        // In semi-honest mode the records are not signed (no signature on the wire either).
        std::vector<Record> my_recs;
        Writer w;
        w.uv(mine.size());
        for (size_t i = 0; i < mine.size(); i++) {
            Record r;
            r.sender = me; r.round = rnd; r.pos = i; r.label = label; r.values = mine[i];
            w.mpzs_c(r.values);
            if (!semi_honest) {
                r.sig = sig.sign(record_encoding(log.session(), r));
                if (r.sig.size() != kSigLen) throw std::logic_error("signature size");
                w.raw(r.sig.data(), kSigLen);
            }
            my_recs.push_back(std::move(r));
        }
        Bytes theirs = ch->exchange(w.buf);
        std::vector<Record> peer_recs;
        try {
            Reader rd(theirs);
            const uint64_t k = rd.uv();
            if (k > theirs.size()) throw std::runtime_error("bad count");
            for (uint64_t i = 0; i < k; i++) {
                Record r;
                r.sender = peer(); r.round = rnd; r.pos = i; r.label = label;
                r.values = rd.mpzs_c();
                if (!semi_honest) {
                    r.sig.resize(kSigLen);
                    rd.raw(r.sig.data(), kSigLen);
                }
                peer_recs.push_back(std::move(r));
            }
            if (!rd.done()) throw std::runtime_error("trailing bytes");
        } catch (const std::runtime_error&) {
            throw Fault(peer(), "unreadable message in round '" + label + "'", -1);
        }
        // An unsigned or misplaced message is not evidence against anyone, so it
        // counts as the peer not sending the required message (record -1).
        for (const Record& r : peer_recs)
            if (!semi_honest && !record_authentic(log.session(), r, sig_pub[peer()]))
                throw Fault(peer(), "bad signature in round '" + label + "' (or a message for another round)", -1);
        if (expect_peer != static_cast<size_t>(-1) && peer_recs.size() != expect_peer)
            throw Fault(peer(), "wrong number of records in round '" + label + "'", -1);
        Round out;
        auto add = [&](std::vector<Record>& recs, int b) {
            for (Record& r : recs) out.ids[b].push_back(log.append(std::move(r)));
        };
        if (me == 0) { add(my_recs, 0); add(peer_recs, 1); }
        else { add(peer_recs, 0); add(my_recs, 1); }
        return out;
    }

    // The number the next round will get (for values that must be bound to it).
    uint64_t next_round() const { return round_; }

    // Shorthand: one record per server.
    Round post1(const std::string& label, const std::vector<mpz_class>& mine) { return post(label, {mine}, 1); }

    const Record& rec(long id) const { return log.at(id); }
    const std::vector<mpz_class>& peer_values(const Round& r, size_t i = 0) const {
        return log.at(r.ids[peer()].at(i)).values;
    }
    const std::vector<mpz_class>& my_values(const Round& r, size_t i = 0) const {
        return log.at(r.ids[me].at(i)).values;
    }

    // ---- Reveal of combined openings (sharing.h, open_many) ----
    // A combined opening posts only rho* = sum e_i rho_i. If its check fails, the
    // other server asks for the single rho_i, to name the exact item. I keep the
    // single rho_i of my last few combined openings for that.
    void keep_opening(uint64_t round, const std::string& label, std::vector<mpz_class> rhos) {
        kept_.push_back({round, label, std::move(rhos)});
        if (kept_.size() > 4) kept_.pop_front();
    }
    static std::string reveal_request(uint64_t round) { return "reveal " + std::to_string(round); }
    static std::string reveal_label(const std::string& label) { return label + ".reveal"; }

    // The peer asked for the single rho_i of round `request` (see reveal_request).
    // Sends them as one signed record; it is not on the log of this run, but the
    // signature binds it to this session, round and label. Never throws.
    void answer_reveal(const std::string& request) noexcept {
        try {
            if (request.rfind("reveal ", 0) != 0 || cheat("open.noreveal")) return;
            const uint64_t round = std::stoull(request.substr(7));
            for (const Kept& k : kept_) {
                if (k.round != round) continue;
                Record r;
                r.sender = me; r.round = round; r.pos = 0; r.label = reveal_label(k.label); r.values = k.rhos;
                r.sig = sig.sign(record_encoding(log.session(), r));
                Writer w;
                w.mpzs_c(r.values); w.raw(r.sig.data(), kSigLen);
                ch->send(w.buf);
                return;
            }
        } catch (...) {}
    }

    // My side: asks the peer for the single rho_i of `round` and waits for them (until
    // the round deadline). Returns false if the peer sends nothing readable and signed.
    // The answer is appended to my log as evidence.
    bool ask_reveal(uint64_t round, const std::string& label, size_t n, std::vector<mpz_class>& rhos) {
        ch->send_abort(reveal_request(round));
        // The peer may already have sent its message for the next round; it answers
        // only when it reads our request. So skip up to a few frames that are not the answer.
        bool answered = false;
        for (int frames = 0; frames < 4; frames++) {
            Bytes b;
            try {
                b = ch->recv();
            } catch (const PeerGone& g) {
                // both of us found a bad opening at once: answer the peer, then keep waiting
                if (!answered && g.reason.rfind("reveal ", 0) == 0) { answer_reveal(g.reason); answered = true; continue; }
                return false;
            } catch (const std::exception&) {
                return false;
            }
            try {
                Reader rd(b);
                Record r;
                r.sender = peer(); r.round = round; r.pos = 0; r.label = reveal_label(label);
                r.values = rd.mpzs_c();
                r.sig.resize(kSigLen);
                rd.raw(r.sig.data(), kSigLen);
                if (!rd.done() || r.values.size() != n || !record_authentic(log.session(), r, sig_pub[peer()])) continue;
                rhos = r.values;
                log.append(std::move(r));
                return true;
            } catch (const std::exception&) {
                continue;
            }
        }
        return false;
    }

    // Raw bytes swap outside the log (used only for large data that is bound by
    // a signed hash on the log first, e.g. a database share being published).
    Bytes swap_raw(const Bytes& mine) { return ch->exchange(mine); }
    // Large data without copies (net.h, exchange_into): false if the peer did not send exactly m bytes.
    bool swap_into(const uint8_t* mine, size_t n, uint8_t* theirs, size_t m) { return ch->exchange_into(mine, n, theirs, m); }

private:
    uint64_t round_ = 0, ctr_ = 0;
    struct Kept { uint64_t round; std::string label; std::vector<mpz_class> rhos; };
    std::deque<Kept> kept_;
};

// Fixed-base tables for the preprocessing proofs (the peer's s, t; my t mod P, Q).
// Same values, faster.
inline void enable_fast_proofs(const Party& c) {
    enable_fast_rp(c.rp[c.peer()]);
    c.pal_key.enable_fixed_base(c.rp[c.me].t);
}

// What a server prints when the peer stops (used by both programs and the tests).
// If the peer stopped to ask for single openings (open_many), they are sent first.
inline std::string peer_gone_message(Party& c, const PeerGone& e, unsigned deadline) {
    const std::string S = "S" + std::to_string(c.peer());
    if (e.reason.rfind("reveal ", 0) == 0) {
        c.answer_reveal(e.reason);
        return S + " found that one of our combined openings does not check (" + e.reason + "); sent the single openings";
    }
    if (e.deadline)
        return S + " sent nothing within the round deadline (" + std::to_string(deadline) +
               " s). A missing message counts as cheating: BLAME " + S + ".";
    if (e.reason.empty())
        return S + " stopped answering. Not sending a required message counts as cheating: BLAME " + S + ".";
    return S + " stopped the run: " + e.reason;
}

}  // namespace parry
