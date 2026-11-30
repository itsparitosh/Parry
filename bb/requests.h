// requests.h: what writers send and what the servers publish.
// Writers' messages travel as files here (setup_req.s<b>, write_req.bin); the servers
// publish accessdb.bin and bb.bin.
#pragma once
#include "bb/dpf.h"
#include "bb/state.h"
#include "prf/mpc_prf.h"   // delivery mode: the ciphertext in an ACCESSDB record

namespace parry {

// ---- SETUPDB slots ----
// A slot is pk (32 bytes) and a 16-byte check value H(pk); a slot hit by two writers
// passes the check only with probability 2^-128.
constexpr size_t kSlotBlocks = 3;
using Slot = std::array<block, kSlotBlocks>;

inline Slot slot_of_key(const EcPoint& pk) {
    Writer w;
    w.str("parry-slot");
    w.raw(pk.data(), pk.size());
    const Bytes h = sha256(w.buf);
    Slot s;
    std::memcpy(s.data(), pk.data(), 32);
    std::memcpy(reinterpret_cast<uint8_t*>(s.data()) + 32, h.data(), 16);
    return s;
}
// True if the slot holds a valid key (a point of E other than the identity, with its check value).
inline bool key_of_slot(const block* s, EcPoint& pk) {
    std::memcpy(pk.data(), s, 32);
    if (!ec_valid(pk)) return false;
    const Slot want = slot_of_key(pk);
    return std::memcmp(want.data(), s, sizeof(Slot)) == 0;
}

// ---- setup ----
// One registration (Riposte-style write), as seen by S_b: the DPF key the writer made
// for S_b, and the final correction word fcw (the same for both servers). The DPF puts
// the writer's slot (or 0 for cover traffic) at the location the writer picked.
struct SetupShare { DpfKey key; Slot fcw; };

inline void save_setup_shares(const std::string& path, const std::vector<SetupShare>& v) {
    Writer w;
    w.str("parry-setupreq-v1");
    w.u64(v.size());
    for (const SetupShare& s : v) {
        write_key(w, s.key);
        w.blocks(std::vector<block>(s.fcw.begin(), s.fcw.end()));
    }
    save_file(path, w.buf);
}
// A share with a wrong length of fcw is returned with fcw_ok = false (the writer's fault).
struct SetupShareIn { SetupShare s; bool fcw_ok = false; };
inline std::vector<SetupShareIn> load_setup_shares(const std::string& path) {
    Bytes b = load_file(path);
    Reader r(b);
    if (r.str() != "parry-setupreq-v1") throw std::runtime_error("bad setup request file");
    std::vector<SetupShareIn> out(r.u64());
    for (SetupShareIn& x : out) {
        x.s.key = read_key(r);
        std::vector<block> f = r.blocks();
        x.fcw_ok = f.size() == kSlotBlocks;
        if (x.fcw_ok) std::copy(f.begin(), f.end(), x.s.fcw.begin());
    }
    return out;
}

// ---- write requests ----
// dM (B blocks) is split into XOR shares m_0 (random) and m_1 = dM xor m_0. The writer
// commits to the shares of i*, WP, and to x_0 = H(m_0), x_1 = -H(m_1), so x = 0 iff dM = 0.
// S_b's ciphertext holds (i_b, rho, w_b, rho, rho_x, m_b), m_b packed 32 bytes per value.
inline size_t msg_values(uint32_t B) { return (size_t(B) + 1) / 2; }
inline size_t open_size(uint32_t B) { return 5 + msg_values(B); }

struct WriteRequest {
    uint64_t epoch = 0;
    mpz_class Ci[2], Cw[2], Cx[2];
    HCipher ct[2];
};

// H(m): the hash of a message share into F_p (SHA-256 based, 128 extra bits, so the
// result is statistically uniform). x = 0 for m_0 != m_1 needs a collision of H mod p.
inline mpz_class msg_hash(const Field& F, const std::vector<block>& m) {
    Transcript t("parry-write-message");
    t.put_bytes(reinterpret_cast<const uint8_t*>(m.data()), m.size() * sizeof(block));
    return t.challenge_mod("h", F.p);
}
// Server b's share of x: H(m_0) for S0, -H(m_1) for S1.
inline mpz_class msg_share_value(const Field& F, const std::vector<block>& m, int b) {
    const mpz_class h = msg_hash(F, m);
    return b == 0 ? h : F.neg(h);
}

// m (B blocks) <-> elements of F_p, two blocks per element (an odd B: one block in the last).
inline std::vector<mpz_class> pack_blocks(const std::vector<block>& m) {
    std::vector<mpz_class> v;
    for (size_t i = 0; i < m.size(); i += 2) {
        const size_t k = std::min<size_t>(2, m.size() - i);
        v.push_back(bytes_to_mpz(reinterpret_cast<const uint8_t*>(&m[i]), 16 * k));
    }
    return v;
}
// False if a value is negative or too long (then the openings are not valid: the writer's fault).
inline bool unpack_blocks(const mpz_class* v, uint32_t B, std::vector<block>& m) {
    m.assign(B, _mm_setzero_si128());
    for (size_t i = 0, j = 0; i < B; i += 2, j++) {
        const size_t k = std::min<size_t>(2, B - i);
        if (v[j] < 0 || !mpz_to_bytes(v[j], reinterpret_cast<uint8_t*>(&m[i]), 16 * k)) return false;
    }
    return true;
}

// All commitments of a request, S0's then S1's for each value: i*, WP, x.
inline std::vector<mpz_class> request_commitments(const WriteRequest& q) {
    return {q.Ci[0], q.Ci[1], q.Cw[0], q.Cw[1], q.Cx[0], q.Cx[1]};
}

// The ciphertexts' label binds them to the epoch and all commitments (replayed or moved,
// they fail their proof of u).
inline std::string write_label(const WriteRequest& q) {
    Writer w;
    w.str("parry-write-request-v2");
    w.u64(q.epoch);
    w.mpzs(request_commitments(q));
    return "parry/write/" + hex(sha256(w.buf));
}

// A request as one list of values: epoch, all commitments, then the two ciphertexts.
inline size_t request_size(uint32_t B) { return 1 + 6 + 2 * hel_size(open_size(B)); }
inline std::vector<mpz_class> request_values(const WriteRequest& q) {
    std::vector<mpz_class> v = {mpz_class(static_cast<unsigned long>(q.epoch))};
    const std::vector<mpz_class> cm = request_commitments(q);
    v.insert(v.end(), cm.begin(), cm.end());
    hel_put(v, q.ct[0]);
    hel_put(v, q.ct[1]);
    return v;
}
// False if the values are not a request for entries of B blocks (wrong length, a point
// that does not decode, a non-canonical scalar). Such a request is dropped as the
// writer's fault.
inline bool parse_request(const std::vector<mpz_class>& v, uint32_t B, WriteRequest& q) {
    if (v.size() != request_size(B) || v[0] < 0 || !v[0].fits_ulong_p()) return false;
    q.epoch = v[0].get_ui();
    q.Ci[0] = v[1]; q.Ci[1] = v[2]; q.Cw[0] = v[3]; q.Cw[1] = v[4]; q.Cx[0] = v[5]; q.Cx[1] = v[6];
    const size_t at = 7, n = open_size(B);
    return hel_get(v, at, n, q.ct[0]) && hel_get(v, at + hel_size(n), n, q.ct[1]);
}

// A writer's request (src/client.cpp, and the benchmark): shares, commitments and the
// two ciphertexts. dM has B blocks (all zero for cover traffic). break_server >= 0 makes
// one opening of that server wrong (a malformed request, for tests).
inline std::vector<mpz_class> make_request(const Params& P, const Pedersen& ped, const EcPoint ek_pub[2], uint64_t epoch,
                                           const mpz_class& istar, const std::vector<block>& dM, const mpz_class& wp,
                                           int break_server = -1) {
    WriteRequest q;
    q.epoch = epoch;
    std::vector<mpz_class> o[2];
    auto split = [&](const mpz_class& v, mpz_class C[2]) {
        const mpz_class a0 = P.F.rand(), a1 = P.F.sub(P.F.mod(v), a0), r0 = P.F.rand(), r1 = P.F.rand();
        C[0] = ped.commit(a0, r0);
        C[1] = ped.commit(a1, r1);
        o[0].insert(o[0].end(), {a0, r0});
        o[1].insert(o[1].end(), {a1, r1});
    };
    split(istar, q.Ci);
    split(wp, q.Cw);
    std::vector<block> m[2];
    m[0].resize(dM.size());
    random_bytes(reinterpret_cast<unsigned char*>(m[0].data()), m[0].size() * sizeof(block));   // uniform: hides dM, and cover traffic
    m[1].resize(dM.size());
    for (size_t j = 0; j < dM.size(); j++) m[1][j] = _mm_xor_si128(dM[j], m[0][j]);
    for (int b = 0; b < 2; b++) {
        const mpz_class rx = P.F.rand();
        q.Cx[b] = ped.commit(msg_share_value(P.F, m[b], b), rx);
        o[b].push_back(rx);
        const std::vector<mpz_class> pk = pack_blocks(m[b]);
        o[b].insert(o[b].end(), pk.begin(), pk.end());
    }
    if (break_server >= 0) o[break_server][4] = P.F.add(o[break_server][4], 1);   // rho_x: x_b does not open
    const std::string label = write_label(q);
    for (int b = 0; b < 2; b++) q.ct[b] = hel_encrypt(P.F, label, ek_pub[b], o[b]);
    return request_values(q);
}

// ---- write requests in semi-honest mode (--semi-honest, benchmark only) ----
// No commitments and no proof of u: S_b's ciphertext holds (i_b, w_b, m_b packed). The
// shares are made as in make_request. The pads are bound to the epoch (and to R, pk).
inline size_t open_size_sh(uint32_t B) { return 2 + msg_values(B); }
inline size_t request_size_sh(uint32_t B) { return 1 + 2 * hel_size_plain(open_size_sh(B)); }
inline std::string write_label_sh(uint64_t epoch) { return "parry/write-sh/" + std::to_string(epoch); }

// break_server >= 0 makes that server's m_b unreadable (a malformed request, for tests).
inline std::vector<mpz_class> make_request_sh(const Params& P, const EcPoint ek_pub[2], uint64_t epoch, const mpz_class& istar,
                                              const std::vector<block>& dM, const mpz_class& wp, int break_server = -1) {
    std::vector<mpz_class> o[2];
    for (const mpz_class* v : {&istar, &wp}) {
        const mpz_class a0 = P.F.rand(), a1 = P.F.sub(P.F.mod(*v), a0);
        o[0].push_back(a0);
        o[1].push_back(a1);
    }
    std::vector<block> m[2];
    m[0].resize(dM.size());
    random_bytes(reinterpret_cast<unsigned char*>(m[0].data()), m[0].size() * sizeof(block));
    m[1].resize(dM.size());
    for (size_t j = 0; j < dM.size(); j++) m[1][j] = _mm_xor_si128(dM[j], m[0][j]);
    for (int b = 0; b < 2; b++) {
        const std::vector<mpz_class> pk = pack_blocks(m[b]);
        o[b].insert(o[b].end(), pk.begin(), pk.end());
    }
    if (break_server >= 0 && !dM.empty()) o[break_server][2] = mpz_class(1) << 256;   // longer than 32 bytes (< p)
    std::vector<mpz_class> v = {mpz_class(static_cast<unsigned long>(epoch))};
    for (int b = 0; b < 2; b++) hel_put_plain(v, hel_encrypt_plain(P.F, write_label_sh(epoch), ek_pub[b], o[b]));
    return v;
}
// False if the values are not a semi-honest request for entries of B blocks.
inline bool parse_request_sh(const std::vector<mpz_class>& v, uint32_t B, uint64_t& epoch, HCipher ct[2]) {
    if (v.size() != request_size_sh(B) || v[0] < 0 || !v[0].fits_ulong_p()) return false;
    epoch = v[0].get_ui();
    const size_t n = open_size_sh(B);
    return hel_get_plain(v, 1, n, ct[0]) && hel_get_plain(v, 1 + hel_size_plain(n), n, ct[1]);
}

// The request file: a list of value lists (one per request, as received).
inline Bytes encode_requests(const std::vector<std::vector<mpz_class>>& reqs) {
    Writer w;
    w.str("parry-writereq-v1");
    w.u64(reqs.size());
    for (const std::vector<mpz_class>& v : reqs) w.mpzs(v);
    return w.buf;
}
inline std::vector<std::vector<mpz_class>> decode_requests(const Bytes& b) {
    Reader r(b);
    if (r.str() != "parry-writereq-v1") throw std::runtime_error("bad write request file");
    std::vector<std::vector<mpz_class>> out(r.u64());
    for (std::vector<mpz_class>& v : out) v = r.mpzs();
    return out;
}

// ---- ACCESSDB ----
// For every assigned location: the location l, the index i*, the key pk at l, both
// commitments C_{omega,b}, and the two signed delivery records with values
// (l, i*, pk, C_omega0, C_omega1, ciphertext).
constexpr size_t kDeliveryRecord = 5 + hel_size(kDeliverySize);
// semi-honest mode: (l, i*, pk, ciphertext of omega_b without the proof of u)
constexpr size_t kDeliveryRecordSH = 3 + hel_size_plain(kDeliverySizeSH);

struct AccessEntry {
    uint64_t loc = 0;
    mpz_class istar, Comega[2];
    EcPoint pk{};
    Record rec[2];
};

inline void write_record(Writer& w, const Record& r) {
    w.u64(static_cast<uint64_t>(r.sender)); w.u64(r.round); w.u64(r.pos); w.str(r.label); w.mpzs(r.values); w.bytes(r.sig);
}
inline Record read_record(Reader& rd) {
    Record r;
    r.sender = static_cast<int>(rd.u64()); r.round = rd.u64(); r.pos = rd.u64();
    r.label = rd.str(); r.values = rd.mpzs(); r.sig = rd.bytes();
    return r;
}

inline void save_accessdb(const std::string& path, const Bytes& session, uint32_t ns, const std::vector<AccessEntry>& v) {
    Writer w;
    w.str("parry-accessdb-v1");
    w.bytes(session);
    w.u64(ns);
    w.u64(v.size());
    for (const AccessEntry& e : v) {
        w.u64(e.loc); w.mpz(e.istar); w.raw(e.pk.data(), e.pk.size()); w.mpz(e.Comega[0]); w.mpz(e.Comega[1]);
        write_record(w, e.rec[0]); write_record(w, e.rec[1]);
    }
    save_file(path, w.buf);
}
struct AccessDb { Bytes session; uint32_t ns = 0; std::vector<AccessEntry> entries; };
inline AccessDb load_accessdb(const std::string& path) {
    Bytes b = load_file(path);
    Reader r(b);
    if (r.str() != "parry-accessdb-v1") throw std::runtime_error("bad accessdb file");
    AccessDb a;
    a.session = r.bytes();
    a.ns = static_cast<uint32_t>(r.u64());
    a.entries.resize(r.u64());
    for (AccessEntry& e : a.entries) {
        e.loc = r.u64(); e.istar = r.mpz(); r.raw(e.pk.data(), e.pk.size()); e.Comega[0] = r.mpz(); e.Comega[1] = r.mpz();
        e.rec[0] = read_record(r); e.rec[1] = read_record(r);
    }
    return a;
}

// ---- bulletin board ----
// D in the clear: 2^nw entries of B blocks, entry i at blocks [i*B, (i+1)*B).
inline void save_bb(const std::string& path, uint64_t epoch, uint32_t B, const std::vector<block>& D) {
    Writer w;
    w.str("parry-bb-v2");
    w.u64(epoch);
    w.u64(B);
    w.u64(D.size());
    w.raw(D.data(), D.size() * sizeof(block));
    save_file(path, w.buf);
}
inline std::vector<block> load_bb(const std::string& path, uint64_t* epoch = nullptr, uint32_t* B = nullptr) {
    Bytes b = load_file(path);
    Reader r(b);
    if (r.str() != "parry-bb-v2") throw std::runtime_error("bad bb file");
    const uint64_t e = r.u64(), bl = r.u64();
    if (epoch) *epoch = e;
    if (B) *B = static_cast<uint32_t>(bl);
    std::vector<block> D(r.u64());
    r.raw(D.data(), D.size() * sizeof(block));
    return D;
}

// A message fills an entry of B blocks: its bytes, zero padded on the right.
inline std::vector<block> message_to_entry(const std::string& s, uint32_t B) {
    if (s.size() > 16 * size_t(B)) throw std::invalid_argument("message longer than the entry");
    std::vector<block> e(B, _mm_setzero_si128());
    std::memcpy(e.data(), s.data(), s.size());
    return e;
}
// Back to text: trailing zero bytes are dropped, unprintable bytes shown as '?'.
inline std::string entry_to_message(const block* e, uint32_t B) {
    std::string s(reinterpret_cast<const char*>(e), 16 * size_t(B));
    while (!s.empty() && s.back() == 0) s.pop_back();
    for (char& ch : s)
        if (static_cast<unsigned char>(ch) < 32 || static_cast<unsigned char>(ch) > 126) ch = '?';
    return s;
}
inline std::vector<block> xor_blocks(const std::vector<block>& a, const block* b) {
    std::vector<block> r(a.size());
    for (size_t i = 0; i < a.size(); i++) r[i] = _mm_xor_si128(a[i], b[i]);
    return r;
}

}  // namespace parry
