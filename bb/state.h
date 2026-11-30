// state.h: the bulletin board's part of a server's state, and board init.
//   <dir>/s<b>.board   sizes, next epoch, indices given out, my key pair in E (private)
//   <dir>/servers.pub  both servers' signing and E keys, and the sizes (for writers)
// Board init is one round: sizes, my E key and a Schnorr proof for it.
#pragma once
#include "init/keys.h"

namespace parry {

struct BoardState {
    uint32_t nw = 0;             // D has 2^nw entries
    uint32_t ns = 0;             // SETUPDB has 2^ns locations
    uint32_t leafsize = 0;       // entry size in 16-byte blocks (as in Remise)
    uint64_t epoch = 0;          // next write epoch
    EcKeyPair ek;                // my key pair in E (requests are encrypted to it)
    EcPoint ek_pub[2]{};         // both servers' keys in E
    std::vector<uint64_t> used;  // indices of D given out in earlier setups (sorted); never given again
};

inline std::string board_path(const std::string& dir, int b) { return dir + "/s" + std::to_string(b) + ".board"; }

inline void save_board(const std::string& dir, int me, const BoardState& s) {
    Writer w;
    w.str("parry-board-v2");
    w.u64(static_cast<uint64_t>(me));
    w.u64(s.nw); w.u64(s.ns); w.u64(s.leafsize); w.u64(s.epoch);
    w.raw(s.ek.sk.data(), s.ek.sk.size());
    for (const EcPoint& P : s.ek_pub) w.raw(P.data(), P.size());
    w.u64(s.used.size());
    for (uint64_t i : s.used) w.u64(i);
    save_file(board_path(dir, me), w.buf);
}

inline BoardState load_board(const std::string& dir, int me) {
    Bytes buf = load_file(board_path(dir, me));
    Reader r(buf);
    if (r.str() != "parry-board-v2") throw std::runtime_error("unknown board file format (run init again)");
    if (r.u64() != static_cast<uint64_t>(me)) throw std::runtime_error("board file belongs to the other server");
    BoardState s;
    s.nw = static_cast<uint32_t>(r.u64()); s.ns = static_cast<uint32_t>(r.u64());
    s.leafsize = static_cast<uint32_t>(r.u64());
    s.epoch = r.u64();
    r.raw(s.ek.sk.data(), s.ek.sk.size());
    for (EcPoint& P : s.ek_pub) r.raw(P.data(), P.size());
    s.used.resize(r.u64());
    for (uint64_t& i : s.used) i = r.u64();
    s.ek.pk = ec_base(s.ek.sk);
    if (s.ek.pk != s.ek_pub[me]) throw std::runtime_error("board file: E key does not match");
    return s;
}

struct ServersPub {
    Bytes sig_pub[2];
    EcPoint ek_pub[2]{};
    uint32_t nw = 0, ns = 0, leafsize = 0;
};

inline void save_servers_pub(const std::string& dir, const ServerState& st, const BoardState& bs) {
    Writer w;
    w.str("parry-servers-v2");
    w.bytes(st.sig_pub[0]); w.bytes(st.sig_pub[1]);
    for (const EcPoint& P : bs.ek_pub) w.raw(P.data(), P.size());
    w.u64(bs.nw); w.u64(bs.ns); w.u64(bs.leafsize);
    save_file(dir + "/servers.pub", w.buf);
}

// The epoch the next write requests must carry (public; the servers write it when an
// epoch starts, so after a cancelled epoch the writers move on to the next one too).
inline void save_epoch_pub(const std::string& dir, uint64_t epoch) {
    Writer w;
    w.str("parry-epoch-v1");
    w.u64(epoch);
    save_file(dir + "/epoch.pub", w.buf);
}
inline bool load_epoch_pub(const std::string& dir, uint64_t& epoch) {
    if (!file_exists(dir + "/epoch.pub")) return false;
    const Bytes b = load_file(dir + "/epoch.pub");
    Reader r(b);
    if (r.str() != "parry-epoch-v1") return false;
    epoch = r.u64();
    return true;
}

inline ServersPub load_servers_pub(const std::string& dir) {
    Bytes buf = load_file(dir + "/servers.pub");
    Reader r(buf);
    if (r.str() != "parry-servers-v2") throw std::runtime_error("unknown servers.pub format");
    ServersPub s;
    s.sig_pub[0] = r.bytes(); s.sig_pub[1] = r.bytes();
    for (EcPoint& P : s.ek_pub) r.raw(P.data(), P.size());
    s.nw = static_cast<uint32_t>(r.u64()); s.ns = static_cast<uint32_t>(r.u64());
    s.leafsize = static_cast<uint32_t>(r.u64());
    if (!ec_valid(s.ek_pub[0]) || !ec_valid(s.ek_pub[1])) throw std::runtime_error("servers.pub: invalid key");
    return s;
}

// What a server's proof of its E key is bound to: this run, the server and the sizes.
inline Bytes ek_context(const Party& c, int b, uint32_t nw, uint32_t ns, uint32_t leafsize) {
    Writer w;
    w.str("parry-board-ek");
    w.bytes(c.log.session());
    w.u64(static_cast<uint64_t>(b));
    w.u64(nw); w.u64(ns); w.u64(leafsize);
    return w.buf;
}

// Board init: one round on the log (see the top of the file).
inline BoardState run_board_init(Party& c, uint32_t nw, uint32_t ns, uint32_t leafsize) {
    if (nw == 0 || nw > 32 || ns == 0 || ns > 32) throw std::invalid_argument("board sizes: 1 <= log_nitems, ns <= 32");
    if (leafsize == 0 || leafsize > 4096) throw std::invalid_argument("leafsize: 1 ... 4096 blocks of 16 bytes");
    const int me = c.me, pe = c.peer();
    BoardState s;
    s.nw = nw;
    s.ns = ns;
    s.leafsize = leafsize;
    s.ek = EcKeyPair::generate();
    SchnorrProof pf = schnorr_prove(ek_context(c, me, nw, ns, leafsize), s.ek.sk, s.ek.pk);
    if (c.cheat("board.ek")) pf.z = ec_scalar_add(pf.z, pf.z);   // test hook
    Round r = c.post1("board.params", {nw, ns, leafsize, ec_to_mpz(s.ek.pk), ec_to_mpz(pf.T), ec_scalar_to_mpz(pf.z)});
    const std::vector<mpz_class>& v = c.peer_values(r);
    if (v.size() != 6) throw Fault(pe, "board init: malformed record", r.first(pe));
    if (v[0] != nw || v[1] != ns || v[2] != leafsize) throw std::runtime_error("the two servers were started with different board sizes");
    EcPoint P;
    SchnorrProof ppf;
    if (!ec_from_mpz(v[3], P) || !ec_from_mpz(v[4], ppf.T) || !ec_scalar_from_mpz(v[5], ppf.z) ||
        !schnorr_verify(ek_context(c, pe, nw, ns, leafsize), P, ppf))
        throw Fault(pe, "board init: invalid key in E or invalid proof of its secret key", r.first(pe));
    s.ek_pub[me] = s.ek.pk;
    s.ek_pub[pe] = P;
    return s;
}

}  // namespace parry
