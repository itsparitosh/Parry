// ot.h: batched 1-out-of-2 OT (Chou-Orlandi, in G), for the joint DPF generation.
//   sender: A = g^a; receiver: B = g^x A^c; keys k0 = H(B^a), k1 = H((B/A)^a), receiver H(A^x).
// Two rounds per batch; the padded messages go later, inside the DPF rounds.
// Semi-honest, like the DPF generation that uses it.
#pragma once
#include "mpc/sharing.h"
#include <array>

namespace parry {

using OTKey = std::array<uint8_t, 32>;

struct OTKeys {
    std::vector<OTKey> recv;                  // my receiver OTs: key of the chosen message
    std::vector<std::array<OTKey, 2>> send;   // my sender OTs: keys of message 0 and 1
};

inline OTKey ot_key_hash(const Bytes& session, const std::string& id, int sender, size_t j, const mpz_class& B,
                         const mpz_class& K) {
    Writer w;
    w.str("parry-ot");
    w.bytes(session);
    w.str(id);
    w.u64(static_cast<uint64_t>(sender));
    w.u64(j);
    w.mpz(B);
    w.mpz(K);
    Bytes h = sha256(w.buf);
    OTKey k;
    std::copy(h.begin(), h.end(), k.begin());
    return k;
}

// Pad of `len` bytes from an OT key (SHA-256 in counter mode). Each key pads one message.
inline void ot_pad(const OTKey& k, uint8_t* out, size_t len) {
    for (size_t off = 0, ctr = 0; off < len; ctr++) {
        unsigned char in[40];
        std::copy(k.begin(), k.end(), in);
        for (int i = 0; i < 8; i++) in[32 + i] = static_cast<unsigned char>(ctr >> (8 * (7 - i)));
        Bytes h = sha256(in, 40);
        size_t take = std::min<size_t>(32, len - off);
        std::copy(h.begin(), h.begin() + static_cast<long>(take), out + off);
        off += take;
    }
}

// my_choices: my choice bits for the OTs in which the peer sends.
// peer_count: number of OTs in which I send (the peer chooses).
inline OTKeys ot_setup(Party& c, const std::vector<uint8_t>& my_choices, size_t peer_count, const std::string& id) {
    OTKeys out;
    const mpz_class a = c.F().rand_nonzero();
    const mpz_class A = c.ped.g_pow(a);
    Round r1 = c.post1(id + ".A", {A});
    const std::vector<mpz_class>& th1 = c.peer_values(r1);
    if (th1.size() != 1 || !(th1[0] > 1) || !c.ped.in_group(th1[0]))
        throw Fault(c.peer(), "OT: invalid sender value A", r1.first(c.peer()));
    const mpz_class Ap = th1[0];

    // Receiver side: B_j = g^x_j * A'^c_j, my key = H(A'^x_j).
    const size_t nr = my_choices.size();
    std::vector<mpz_class> x(nr), B(nr), K(nr);
    std::unique_ptr<FixedBase> fb;
    if (nr > 64) fb = std::make_unique<FixedBase>(c.P.E, Ap, bitlen(c.P.p()));   // many OTs: table for A'
    parallel_for(nr, [&](size_t j) {
        x[j] = c.F().rand();
        B[j] = c.ped.g_pow(x[j]);
        if (my_choices[j]) B[j] = c.ped.mul(B[j], Ap);
        K[j] = fb ? fb->pow(x[j]) : c.ped.pow(Ap, x[j]);
    });
    Round r2 = c.post1(id + ".B", B);
    const std::vector<mpz_class>& th2 = c.peer_values(r2);
    if (th2.size() != peer_count) throw Fault(c.peer(), "OT: wrong number of receiver values", r2.first(c.peer()));
    out.recv.resize(nr);
    parallel_for(nr, [&](size_t j) { out.recv[j] = ot_key_hash(c.log.session(), id, c.peer(), j, B[j], K[j]); });

    // Sender side: k0 = H(B^a), k1 = H((B/A)^a) = H(B^a * (A^a)^-1).
    const mpz_class Aa_inv = c.ped.inv(c.ped.pow(A, a));
    out.send.resize(peer_count);
    std::vector<char> bad(peer_count, 0);
    parallel_for(peer_count, [&](size_t j) {
        const mpz_class& Bj = th2[j];
        if (!c.ped.in_group(Bj)) { bad[j] = 1; return; }
        mpz_class K0 = c.ped.pow(Bj, a);
        mpz_class K1 = c.ped.mul(K0, Aa_inv);
        out.send[j][0] = ot_key_hash(c.log.session(), id, c.me, j, Bj, K0);
        out.send[j][1] = ot_key_hash(c.log.session(), id, c.me, j, Bj, K1);
    });
    for (size_t j = 0; j < peer_count; j++)
        if (bad[j]) throw Fault(c.peer(), "OT: invalid receiver value B", r2.first(c.peer()));
    return out;
}

}  // namespace parry
