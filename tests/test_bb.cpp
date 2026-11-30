// test_bb.cpp: unit tests of the bulletin board (setup and write). The MPC-PRF tests
// are in mpc-prf/tests.
#include "harness.h"
#include "bench.h"

using namespace parry;

static int g_pass = 0, g_fail = 0;

static void check(bool ok, const std::string& name, const std::string& detail = "") {
    if (ok) { g_pass++; std::cout << "  PASS  " << name << std::endl; }
    else { g_fail++; std::cout << "  FAIL  " << name << (detail.empty() ? "" : "   [" + detail + "]") << std::endl; }
}
static std::string both(const Outcome& o) { return o.s[0].substr(0, 90) + " | " + o.s[1].substr(0, 90); }
static bool blames(const std::string& s, int b) { return s.rfind("BLAME S" + std::to_string(b), 0) == 0; }

static const uint32_t kNw = 6, kNs = 5;   // small sizes for the tests

// Runs fn in a child process and returns its (ok, detail). For tests whose code starts
// worker threads in this process (S0 of two_party runs here): the threads stay in the
// child, so later tests can still fork (ThreadSanitizer cannot follow a fork of a
// multi-threaded process).
static std::pair<bool, std::string> in_child(const std::function<std::pair<bool, std::string>()>& fn) {
    int pfd[2];
    if (pipe(pfd) != 0) throw std::runtime_error("pipe");
    std::cout.flush();
    const pid_t pid = fork();
    if (pid == 0) {
        ::close(pfd[0]);
        std::pair<bool, std::string> r{false, "exception"};
        try { r = fn(); } catch (const std::exception& e) { r = {false, e.what()}; }
        const std::string out = std::string(1, r.first ? '1' : '0') + r.second;
        ssize_t w = ::write(pfd[1], out.data(), out.size());
        (void)w;
        _exit(0);
    }
    ::close(pfd[1]);
    std::string got;
    char buf[4096];
    for (ssize_t k; (k = ::read(pfd[0], buf, sizeof(buf))) > 0;) got.append(buf, static_cast<size_t>(k));
    ::close(pfd[0]);
    int st = 0;
    waitpid(pid, &st, 0);
    if (got.empty() || !WIFEXITED(st)) return {false, "child crashed"};
    return {got[0] == '1', got.substr(1)};
}

// Test only: the PRF key in the clear, to compute write proofs (a real system never opens k).
static mpz_class open_key(Party& c, const std::string& dir) { return open1(c, load_state(dir, c.me).key, "test.k"); }

// Test only: S0 makes `reqs` (it may need the opened key) and sends them to S1.
static std::vector<std::vector<mpz_class>> shared_requests(Party& c, const std::function<std::vector<std::vector<mpz_class>>()>& make) {
    Bytes b;
    if (c.me == 0) b = encode_requests(make());
    Bytes th = c.swap_raw(b);
    return decode_requests(c.me == 0 ? b : th);
}

static std::vector<mpz_class> request(const Params& P, const Pedersen& ped, const BoardState& bs, uint64_t epoch, const mpz_class& i,
                                      const std::vector<block>& m, const mpz_class& w, int break_server = -1) {
    return make_request(P, ped, bs.ek_pub, epoch, i, m, w, break_server);
}
static std::vector<block> rand_entry(uint32_t B) {
    std::vector<block> e(B);
    for (block& b : e) b = rand_block();
    return e;
}
static bool same_blocks(const block* a, const block* b, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (!beq(a[i], b[i])) return false;
    return true;
}
// A random DPF key over 2^n (random root, correction words and bits): for the local tests.
static bool c_add_zero(const Field& F, const mpz_class& a, const mpz_class& b) { return F.add(a, b) == 0; }
static DpfKey random_key(uint32_t n, uint8_t root_t) {
    DpfKey k;
    k.n = n;
    k.root = rand_seed();
    k.root_t = root_t;
    for (uint32_t lv = 0; lv < n; lv++) {
        k.cw.push_back(rand_seed());
        uint8_t bits[2];
        random_bytes(bits, 2);
        k.tL.push_back(bits[0] & 1);
        k.tR.push_back(bits[1] & 1);
    }
    return k;
}

int main() {
    Params P = get_params("mpc-prf/params.txt");
    const std::string dir = "tests/keys";
    std::system(("mkdir -p " + dir).c_str());
    bp_gens(P, 512);   // before the tests fork, so both sides have them
    if (!file_exists(dir + "/s0.state") || !file_exists(dir + "/s1.state")) {
        Outcome o = two_party(P, dir, nullptr, -1, {}, true);
        if (!o.ok()) { std::cout << "creating test keys failed: " << both(o) << std::endl; return 1; }
    }
    Pedersen ped(P);
    Outcome o;

    std::cout << "== board init: keys in E ==" << std::endl;
    {
        auto f_init = [&dir](Party& c) -> std::string {
            BoardState bs = run_board_init(c, kNw, kNs, 2);
            save_board(dir, c.me, bs);
            return bs.ek_pub[0] != bs.ek_pub[1] && ec_valid(bs.ek_pub[c.peer()]) ? "ok" : "bad keys";
        };
        o = two_party(P, dir, f_init);
        check(o.ok(), "both servers post a key in E with a Schnorr proof", both(o));
        auto f_bad = [](Party& c) -> std::string { run_board_init(c, kNw, kNs, 2); return "ok"; };
        o = two_party(P, dir, f_bad, 1, {"board.ek"});
        check(blames(o.s[0], 1), "an invalid proof for the key in E is blamed", both(o));
    }
    const BoardState bs0 = load_board(dir, 0);

    std::cout << "== local parts ==" << std::endl;
    {
        // dpf_eval_into = the level-by-level eval, for n = 1..20 and 1 or more threads. In a
        // child process, so its worker threads are gone before later tests fork.
        {
            int pipefd[2];
            if (pipe(pipefd) != 0) throw std::runtime_error("pipe");
            const pid_t pid = fork();
            if (pid == 0) {
                close(pipefd[0]);
                bool eok = true;
                size_t keys = 0;
                for (uint32_t n = 1; n <= 20; n++) {
                    for (int rep = 0; rep < (n <= 16 ? 3 : 1); rep++) {
                        const DpfKey k = random_key(n, static_cast<uint8_t>(rep & 1));
                        std::vector<block> s_ref, s_new;
                        std::vector<uint8_t> t_ref, t_new;
                        dpf_eval_all_ref(k, s_ref, t_ref);
                        for (unsigned threads : {1u, 3u, 8u}) {
                            BudgetScope bud(threads);
                            dpf_eval_all(k, s_new, t_new);
                            bool same = s_new.size() == s_ref.size() && t_new == t_ref;
                            for (size_t j = 0; same && j < s_ref.size(); j++) same = beq(s_new[j], s_ref[j]);
                            eok = eok && same;
                        }
                        std::unique_ptr<block[]> sb(new block[size_t(1) << n]);
                        std::unique_ptr<uint8_t[]> tb(new uint8_t[size_t(1) << n]);
                        dpf_eval_into(k, sb.get(), tb.get());
                        for (size_t j = 0; j < s_ref.size(); j++) eok = eok && beq(sb[j], s_ref[j]) && tb[j] == t_ref[j];
                        keys++;
                    }
                }
                const uint64_t out[2] = {eok ? 1u : 0u, keys};
                const ssize_t wr = write(pipefd[1], out, sizeof(out));
                _exit(wr == ssize_t(sizeof(out)) ? 0 : 1);
            }
            close(pipefd[1]);
            uint64_t got[2] = {0, 0};
            const ssize_t rd = read(pipefd[0], got, sizeof(got));
            close(pipefd[0]);
            int st = 0;
            waitpid(pid, &st, 0);
            const bool eok = rd == ssize_t(sizeof(got)) && WIFEXITED(st) && WEXITSTATUS(st) == 0 && got[0] == 1;
            check(eok, "DPF eval in place and in parallel = the old level-by-level eval, bit for bit (" + std::to_string(got[1]) +
                           " keys, n = 1..20, 1/3/8 threads)");
        }

        const std::vector<uint64_t> used = {1, 5, 9, 33};
        std::vector<uint64_t> a1 = assign_indices(Bytes{1, 2, 3}, 50, kNw, used), a2 = assign_indices(Bytes{1, 2, 3}, 50, kNw, used);
        std::set<uint64_t> u(a1.begin(), a1.end());
        bool range = true;
        for (uint64_t x : a1) range = range && x < 64 && std::find(used.begin(), used.end(), x) == used.end();
        bool full = false;
        try { assign_indices(Bytes{1}, 61, kNw, used); } catch (const std::runtime_error&) { full = true; }
        check(a1 == a2 && u.size() == 50 && range && full && assign_indices(Bytes{4}, 50, kNw, used) != a1,
              "ASSIGN: deterministic, no repeats, in range, never an index given out before");

        const EcPoint pk = EcKeyPair::generate().pk, pk2 = EcKeyPair::generate().pk;
        Slot s = slot_of_key(pk), s2 = slot_of_key(pk2), sum, zero;
        zero.fill(_mm_setzero_si128());
        for (size_t k = 0; k < kSlotBlocks; k++) sum[k] = bxor(s[k], s2[k]);
        EcPoint back;
        bool sum_ok = false;
        size_t sum_decodes = 0;
        for (int t = 0; t < 200; t++) {   // collisions: a point often decodes, the check value never matches
            Slot a = slot_of_key(EcKeyPair::generate().pk), b = slot_of_key(EcKeyPair::generate().pk), x;
            for (size_t k = 0; k < kSlotBlocks; k++) x[k] = bxor(a[k], b[k]);
            EcPoint q;
            std::memcpy(q.data(), x.data(), 32);
            sum_decodes += ec_valid(q);
            sum_ok = sum_ok || key_of_slot(x.data(), q);
        }
        check(key_of_slot(s.data(), back) && back == pk && !key_of_slot(zero.data(), back) && !key_of_slot(sum.data(), back) && !sum_ok,
              "SETUPDB slot: key <-> slot; an empty slot or a collision of two writers is no key (" + std::to_string(sum_decodes) +
                  "/200 collisions decode to a point)");
        {   // entries and the message hash of the audit (requests.h)
            const std::string longmsg = "a message of more than one block: " + std::string(60, 'x');
            const std::vector<block> e1 = message_to_entry("hello parry", 1), e8 = message_to_entry(longmsg, 8);
            bool pk_ok = true;
            for (uint32_t B : {1u, 2u, 3u, 8u}) {
                const std::vector<block> m = rand_entry(B);
                std::vector<block> back;
                const std::vector<mpz_class> v = pack_blocks(m);
                pk_ok = pk_ok && v.size() == msg_values(B) && unpack_blocks(v.data(), B, back) && same_blocks(back.data(), m.data(), B);
                std::vector<mpz_class> big = v;
                big.back() = mpz_class(1) << (B % 2 ? 128 : 256);   // one bit too long
                pk_ok = pk_ok && !unpack_blocks(big.data(), B, back);
                big.back() = -1;
                pk_ok = pk_ok && !unpack_blocks(big.data(), B, back);
            }
            const std::vector<block> m = rand_entry(2), m2 = rand_entry(2);
            std::vector<block> m3 = m;
            m3[1] = bxor(m3[1], _mm_set_epi64x(1LL << 40, 0));   // one bit differs
            const bool h_ok = msg_hash(P.F, m) == msg_hash(P.F, m) && msg_hash(P.F, m) != msg_hash(P.F, m2) &&
                              msg_hash(P.F, m) != msg_hash(P.F, m3) &&
                              P.F.add(msg_share_value(P.F, m, 0), msg_share_value(P.F, m, 1)) == 0 &&
                              P.F.add(msg_share_value(P.F, m, 0), msg_share_value(P.F, m3, 1)) != 0;
            bool too_long = false;
            try { message_to_entry(std::string(17, 'a'), 1); } catch (const std::invalid_argument&) { too_long = true; }
            check(entry_to_message(e1.data(), 1) == "hello parry" && entry_to_message(e8.data(), 8) == longmsg && too_long && pk_ok && h_ok,
                  "entries: message <-> blocks; blocks <-> F_p values (2 per value, too long refused); x = H(m_0) - H(m_1) is 0 iff m_0 = m_1");
        }

        // writer-made DPF (setup), on Remise's tree: XOR of the two evaluations is the value at the point, 0 elsewhere
        bool dok = true, lsb_ok = true;
        for (uint32_t n : {1u, 3u, 9u}) {
            for (uint64_t point : {uint64_t(0), (uint64_t(1) << n) - 1, uint64_t(5) % (uint64_t(1) << n)}) {
                Slot val;
                for (block& b : val) b = rand_block();
                DealerDpf<kSlotBlocks> d = dealer_gen<kSlotBlocks>(n, point, val);
                std::vector<block> s0, s1;
                std::vector<uint8_t> t0, t1;
                dpf_eval_all(d.key[0], s0, t0);
                dpf_eval_all(d.key[1], s1, t1);
                for (size_t j = 0; j < s0.size(); j++) {
                    lsb_ok = lsb_ok && (_mm_cvtsi128_si32(s0[j]) & 3) == 0 && (_mm_cvtsi128_si32(s1[j]) & 3) == 0;
                    const Slot x0 = leaf_blocks<kSlotBlocks>(s0[j]), x1 = leaf_blocks<kSlotBlocks>(s1[j]);
                    for (size_t q = 0; q < kSlotBlocks; q++) {
                        block e = bxor(xor_if(x0[q], d.fcw[q], t0[j]), xor_if(x1[q], d.fcw[q], t1[j]));
                        dok = dok && beq(e, j == point ? val[q] : _mm_setzero_si128());
                    }
                }
            }
        }
        check(dok && lsb_ok, "writer-made DPF (setup): value at the location, 0 elsewhere; seeds keep Remise's form");

        // leaf payloads (dpf.h), against the plain reference leaf_stream = Remise's stretch_leaf:
        // leaf_xor_many (4 leaves at a time, in pieces of 1, 2, 4 or 8 blocks; with and without the
        // correction word, random bits) and leaf_xor_sum, for B = 1, 2, 3, 4, 8, 12 and every count 0..13
        {
            bool lok = prg_key().rounds == 10;
            for (int rep = 0; rep < 50; rep++) {   // leaf_stream = Remise's stretch_leaf
                const block sd = rand_block();
                block r3[3];
                leaf_stream(sd, 3, r3);
                const std::array<block, 3> st = leaf_blocks<3>(sd);
                lok = lok && same_blocks(r3, st.data(), 3);
            }
            for (uint32_t B : {1u, 2u, 3u, 4u, 8u, 12u})
                for (size_t cnt = 0; cnt <= 13; cnt++)
                    for (int rep = 0; rep < 6; rep++) {
                        std::vector<block> S(cnt), cw = rand_entry(B), start(cnt * B), got, want, sum(B, _mm_setzero_si128()),
                            sref(B, _mm_setzero_si128());
                        for (block& x : S) x = rand_block();
                        std::vector<uint8_t> T(cnt);
                        random_bytes(T.data(), T.size());
                        for (uint8_t& t : T) t &= 1;
                        for (block& x : start) x = rand_block();
                        for (int with_cw = 0; with_cw < 2; with_cw++) {
                            got = start;
                            want = start;
                            leaf_xor_many(S.data(), T.data(), cnt, B, with_cw ? cw.data() : nullptr, got.data());
                            for (size_t k = 0; k < cnt; k++) {
                                std::vector<block> g(B);
                                leaf_stream(S[k], B, g.data());
                                for (uint32_t q = 0; q < B; q++)
                                    want[k * B + q] = bxor(want[k * B + q], with_cw && T[k] ? bxor(g[q], cw[q]) : g[q]);
                                if (with_cw)
                                    for (uint32_t q = 0; q < B; q++) sref[q] = bxor(sref[q], g[q]);
                            }
                            lok = lok && same_blocks(got.data(), want.data(), got.size());
                        }
                        leaf_xor_sum(S.data(), cnt, B, sum.data());
                        lok = lok && same_blocks(sum.data(), sref.data(), B);
                    }
            check(lok, "leaf payloads: 4 leaves at a time = Remise's stretch_leaf (with / without the correction word, and their XOR)");
        }

        {   // The update of D (update.h) against the plain formula, entry by entry: random keys,
            // shifts (also 0 and N - 1), correction words and starting D; 1, 3 and 70 writes (more
            // than one group of kPassGroup); n below, at and above the 2^15-leaf subtree; B = 1, 2,
            // 3; 1 and 3 threads. In a child process (worker threads, see in_child).
            const auto r = in_child([&]() -> std::pair<bool, std::string> {
                for (uint32_t n : {1u, 2u, 3u, 5u, 15u, 16u, 17u})
                    for (uint32_t B : {1u, 2u, 3u})
                        for (size_t J : {size_t(1), size_t(3), size_t(70)}) {
                            if (n >= 16 && B != 2 && J != 1) continue;   // time
                            if (J == 70 && (B != 1 || (n != 5 && n != 16))) continue;
                            const uint64_t N = uint64_t(1) << n;
                            std::vector<DpfKey> keys(J);
                            std::vector<std::vector<block>> cw(J);
                            std::vector<UpdateJob> jobs(J);
                            for (size_t a = 0; a < J; a++) {
                                keys[a] = random_key(n, static_cast<uint8_t>(a & 1));
                                cw[a] = rand_entry(B);
                                const uint64_t o = a == 0 ? 0 : a == 2 ? N - 1 : mpz_class(rand_below(mpz_class(std::to_string(N)))).get_ui();
                                jobs[a] = {&keys[a], o, cw[a].data()};
                            }
                            std::vector<block> start(N * B), ref;
                            for (block& x : start) x = rand_block();
                            ref = start;
                            std::vector<std::vector<block>> kept(J);
                            std::vector<std::vector<uint8_t>> keptb(J);
                            for (size_t a = 0; a < J; a++) {
                                std::vector<block> sv;
                                std::vector<uint8_t> tv;
                                dpf_eval_all_ref(keys[a], sv, tv);
                                if (a % 2 == 1) { kept[a] = sv; keptb[a] = tv; }   // every other write: leaves kept (online DPFs)
                                std::vector<block> g(B);
                                for (uint64_t j = 0; j < N; j++) {
                                    leaf_stream(sv[j], B, g.data());
                                    const uint64_t i = (j + jobs[a].o) % N;
                                    for (uint32_t q = 0; q < B; q++) ref[i * B + q] = bxor(ref[i * B + q], tv[j] ? bxor(g[q], cw[a][q]) : g[q]);
                                }
                            }
                            for (size_t a = 1; a < J; a += 2) { jobs[a].leaves = kept[a].data(); jobs[a].bits = keptb[a].data(); }
                            for (unsigned threads : {1u, 3u}) {
                                BudgetScope bud(threads);
                                std::vector<block> db = start;
                                update_xor(n, B, jobs, db);
                                if (!same_blocks(db.data(), ref.data(), db.size()))
                                    return {false, "D differs: n=" + std::to_string(n) + " B=" + std::to_string(B) + " J=" + std::to_string(J) +
                                                       " threads=" + std::to_string(threads)};
                            }
                        }
                return {true, ""};
            });
            check(r.first, "update of D in one XOR pass (DPF expanded on the fly or leaves kept, all writes in one pass) = the plain formula", r.second);
        }
    }

    std::cout << "== write requests: format and binding (public checks) ==" << std::endl;
    {
        const std::vector<block> m11 = message_to_entry("eleven", 2);
        std::vector<mpz_class> v = request(P, ped, bs0, 3, 7, m11, 13);
        WriteRequest q;
        bool ok = parse_request(v, 2, q) && q.epoch == 3;
        const std::string L = write_label(q);
        for (int b = 0; b < 2; b++) ok = ok && hel_well_formed(P.F, L, bs0.ek_pub[b], q.ct[b], open_size(2));
        check(ok && request_values(q) == v, "a request parses back exactly; both ciphertexts are well formed");
        // the same ciphertexts with another epoch (a replay in a later epoch) or other commitments
        WriteRequest e2 = q, c2 = q;
        e2.epoch = 4;
        WriteRequest other;
        parse_request(request(P, ped, bs0, 3, 7, m11, 13), 2, other);
        c2.Cx[1] = other.Cx[1];
        check(!hel_well_formed(P.F, write_label(e2), bs0.ek_pub[0], e2.ct[0], open_size(2)) &&
                  !hel_well_formed(P.F, write_label(c2), bs0.ek_pub[1], c2.ct[1], open_size(2)) &&
                  !hel_well_formed(P.F, L, bs0.ek_pub[1], q.ct[0], open_size(2)),
              "a ciphertext moved to another epoch, other commitments or the other server fails its proof of u");
        std::vector<mpz_class> bad = v;
        bad.pop_back();
        std::vector<mpz_class> bad2 = v;
        bad2[7] = mpz_class(1) << 300;   // R is not a 32-byte point
        WriteRequest x;
        check(!parse_request(bad, 2, x) && !parse_request(bad2, 2, x) && !parse_request(v, 3, x),
              "a request of the wrong length or with a broken point does not parse");
        // the openings, as each server decrypts them: valid, the XOR shares give dM, x = 0 iff dM = 0
        const BoardState bsb[2] = {load_board(dir, 0), load_board(dir, 1)};
        auto openings = [&](const std::vector<mpz_class>& vals, int b, uint32_t B, std::vector<block>* m) {
            WriteRequest w;
            if (!parse_request(vals, B, w)) return false;
            EcPoint K;
            if (!hel_key(bsb[b].ek, w.ct[b], K)) return false;
            const std::vector<mpz_class> o = hel_decrypt_with(P.F, write_label(w), bsb[b].ek.pk, w.ct[b], K);
            return openings_ok(P.F, ped, w, b, B, o, m);
        };
        bool ook = true;
        for (uint32_t B : {1u, 2u, 5u}) {
            const std::vector<block> dM = rand_entry(B), zero(B, _mm_setzero_si128());
            for (int cover = 0; cover < 2; cover++) {
                const std::vector<mpz_class> vals = request(P, ped, bs0, 3, 9, cover ? zero : dM, 21);
                std::vector<block> m0, m1;
                ook = ook && openings(vals, 0, B, &m0) && openings(vals, 1, B, &m1);
                const std::vector<block> sum = xor_blocks(m0, m1.data());
                ook = ook && same_blocks(sum.data(), (cover ? zero : dM).data(), B);
                ook = ook && !same_blocks(m0.data(), zero.data(), B);   // a share alone is random, also for cover traffic
                const bool x0 = c_add_zero(P.F, msg_share_value(P.F, m0, 0), msg_share_value(P.F, m1, 1));
                ook = ook && x0 == (cover == 1);
            }
            for (int b = 0; b < 2; b++) {   // break_server: exactly that server's openings fail
                const std::vector<mpz_class> vals = request(P, ped, bs0, 3, 9, dM, 21, b);
                ook = ook && !openings(vals, b, B, nullptr) && openings(vals, 1 - b, B, nullptr);
            }
        }
        check(ook, "openings: both servers' are valid; m_0 xor m_1 = dM, each share random; x = 0 exactly for cover traffic; a broken opening fails");
    }

    std::cout << "== oblivious transfer ==" << std::endl;
    auto f_ot = [](Party& c) -> std::string {
        const size_t n = 100;
        std::vector<uint8_t> ch(n);
        for (size_t j = 0; j < n; j++) ch[j] = static_cast<uint8_t>((j * 7 + c.me) % 3 == 0);
        OTKeys K = ot_setup(c, ch, n, c.fresh_id("ot"));
        // swap keys (test only): my receiver key must equal the peer's sender key for my choice
        Writer w;
        for (const auto& k : K.send) { w.raw(k[0].data(), 32); w.raw(k[1].data(), 32); }
        for (const auto& k : K.recv) w.raw(k.data(), 32);
        Bytes th = c.swap_raw(w.buf);
        for (size_t j = 0; j < n; j++) {
            const uint8_t* ps = th.data() + 64 * j;
            if (std::memcmp(ps + 32 * ch[j], K.recv[j].data(), 32) != 0) return "receiver key wrong";
            if (std::memcmp(ps + 32 * (1 - ch[j]), K.recv[j].data(), 32) == 0) return "receiver knows both keys";
        }
        return "ok";
    };
    o = two_party(P, dir, f_ot);
    check(o.ok(), "receiver gets exactly the chosen key (both directions)", both(o));

    std::cout << "== DPF generated by the two servers ==" << std::endl;
    for (uint32_t n : {1u, 2u, 5u, 11u, 14u}) {   // n = 14: levels of 8192+ nodes, expanded in parallel
        auto f_dpf = [n](Party& c) -> std::string {
            const size_t cnt = 3, N = size_t(1) << n;
            const uint32_t B = 3;   // fcw for entries of 3 blocks
            std::vector<std::vector<block>> S(cnt);
            std::vector<std::vector<uint8_t>> Tb(cnt);
            std::vector<DpfGen> G = dpf_gen(c, n, cnt, [&](size_t d, const std::vector<block>& s, const std::vector<uint8_t>& t) {
                S[d] = s; Tb[d] = t;
            }, 2 * (N * 17 + 1), B);   // small memory budget (two DPFs at a time): also tests chunking
            // and 2 more without a visitor, as the write packages make them (the leaves are never
            // stored; fcw from the last stored level): checked from their keys alone
            std::vector<DpfGen> G2 = dpf_gen(c, n, 2, LeafVisitor{}, 0, B);
            for (DpfGen& g : G2) {
                S.emplace_back();
                Tb.emplace_back();
                dpf_eval_all(g.key, S.back(), Tb.back());
                G.push_back(std::move(g));
            }
            // and 3 with the leaves handed over (as the online write keeps them), two at a time
            {
                const std::vector<DpfPrep> P3 = dpf_prepare(c, n, 3);
                std::vector<const DpfPrep*> pp;
                for (const DpfPrep& p : P3) pp.push_back(&p);
                std::vector<std::vector<block>> f3, l3;
                std::vector<std::vector<uint8_t>> b3;
                std::vector<DpfKey> K3 = dpf_gen_from(c, n, pp, LeafVisitor{}, 2 * dpf_gen_bytes(n, true), B, &f3, &l3, &b3);
                for (size_t d = 0; d < 3; d++) {
                    std::vector<block> s3;
                    std::vector<uint8_t> t3;
                    dpf_eval_all(K3[d], s3, t3);
                    if (l3[d].size() != N || b3[d] != t3 || !same_blocks(l3[d].data(), s3.data(), N)) return "kept leaves differ from the key's";
                    S.push_back(l3[d]);
                    Tb.push_back(b3[d]);
                    G.push_back({std::move(K3[d]), P3[d].bits, P3[d].c_share, f3[d]});
                }
            }
            for (size_t d = 0; d < G.size(); d++) {
                std::vector<block> s2;
                std::vector<uint8_t> t2;
                dpf_eval_all(G[d].key, s2, t2);
                for (size_t j = 0; j < N; j++)
                    if (!beq(s2[j], S[d][j]) || t2[j] != Tb[d][j]) return "eval does not reproduce the generated leaves";
                // my fcw = the XOR of the payloads of all my leaves
                std::vector<block> f(B, _mm_setzero_si128());
                leaf_xor_sum(S[d].data(), N, B, f.data());
                if (G[d].fcw.size() != B || !same_blocks(f.data(), G[d].fcw.data(), B)) return "fcw is not the XOR of my leaf payloads";
                // test only: swap everything to find the point
                Writer w;
                w.blocks(S[d]); w.u8s(Tb[d]); w.u8s(G[d].bits); w.mpz(G[d].c_share); w.blocks(G[d].fcw);
                Bytes th = c.swap_raw(w.buf);
                Reader r(th);
                std::vector<block> ps = r.blocks();
                std::vector<uint8_t> pt = r.u8s(), pb = r.u8s();
                size_t cpt = 0;
                for (uint32_t i = 0; i < n; i++) cpt |= size_t(pb[i] ^ G[d].bits[i]) << i;
                if (c.F().add(r.mpz(), G[d].c_share) != cpt) return "F_p shares of c are wrong";
                const std::vector<block> pf = r.blocks();
                for (size_t j = 0; j < N; j++) {
                    const bool tdiff = (pt[j] ^ Tb[d][j]) != 0, same = beq(ps[j], S[d][j]);
                    if (j == cpt ? (!tdiff || same) : (tdiff || !same)) return "not a point function at c";
                }
                // XOR finalisation (write.h): CW = v xor fcw_0 xor fcw_1, then e_0 xor e_1 = v at c, 0 elsewhere
                const std::vector<block> v = {_mm_set_epi64x(1, 2), _mm_set_epi64x(3, 4), _mm_set_epi64x(5, 6)};
                std::vector<block> cw(B);
                for (uint32_t q = 0; q < B; q++) cw[q] = bxor(v[q], bxor(G[d].fcw[q], pf[q]));
                std::vector<block> e0(N * B, _mm_setzero_si128()), e1(N * B, _mm_setzero_si128());
                leaf_xor_many(S[d].data(), Tb[d].data(), N, B, cw.data(), e0.data());
                leaf_xor_many(ps.data(), pt.data(), N, B, cw.data(), e1.data());
                for (size_t j = 0; j < N; j++)
                    for (uint32_t q = 0; q < B; q++)
                        if (!beq(bxor(e0[j * B + q], e1[j * B + q]), j == cpt ? v[q] : _mm_setzero_si128()))
                            return "XOR leaves: e_0 xor e_1 is not v * unit(c)";
            }
            return "ok";
        };
        const std::string name = "n = " + std::to_string(n) + ": point function at a secret c, F_p shares of c, fcw, XOR leaves (with and without stored leaves)";
        if (n >= 14) {   // levels big enough to be expanded in parallel: in a child process (see in_child)
            const auto r = in_child([&] { const Outcome oc = two_party(P, dir, f_dpf); return std::make_pair(oc.ok(), both(oc)); });
            check(r.first, name, r.second);
        } else {
            o = two_party(P, dir, f_dpf);
            check(o.ok(), name, both(o));
        }
    }
    {   // a server that corrupts the DPF generation is NOT caught (semi-honest part, as in Remise)
        auto f_bad = [](Party& c) -> std::string {
            std::vector<block> S;
            std::vector<uint8_t> Tb;
            dpf_gen(c, 4, 1, [&](size_t, const std::vector<block>& s, const std::vector<uint8_t>& t) { S = s; Tb = t; });
            Writer w;
            w.blocks(S);
            Bytes th = c.swap_raw(w.buf);
            Reader r(th);
            std::vector<block> ps = r.blocks();
            size_t differ = 0;
            for (size_t j = 0; j < S.size(); j++) differ += !beq(ps[j], S[j]);
            return differ > 1 ? "ok" : "no effect";
        };
        o = two_party(P, dir, f_bad, 1, {"dpf.cw"});
        check(o.ok(), "known limitation: a corrupted DPF generation runs to the end without blame", both(o));
    }

    std::cout << "== setup phase ==" << std::endl;
    {
        // registrations made before the fork, so both processes see the same ones
        const EcKeyPair w0 = EcKeyPair::generate(), w1 = EcKeyPair::generate();
        const uint64_t l0 = 3, l1 = 17;
        std::vector<SetupShareIn> regs[2];
        auto add = [&](uint64_t loc, const Slot& v) {
            DealerDpf<kSlotBlocks> d = dealer_gen<kSlotBlocks>(kNs, loc, v);
            for (int b = 0; b < 2; b++) regs[b].push_back({{d.key[b], d.fcw}, true});
        };
        Slot zero;
        zero.fill(_mm_setzero_si128());
        add(l0, slot_of_key(w0.pk));
        add(9, zero);
        add(l1, slot_of_key(w1.pk));
        add(17, slot_of_key(EcKeyPair::generate().pk));   // collides with w1: location 17 is lost
        regs[1][1].fcw_ok = false;                         // S1 got a malformed registration (the cover one)
        auto f_setup = [&](Party& c) -> std::string {
            const ServerState st = load_state(dir, c.me);
            BoardState bs = load_board(dir, c.me);
            bs.used = {0, 1};
            PrepStore prep;
            prep.p.sp = gen_setup_packages(c, 2);
            SetupResult r = run_setup(c, st, bs, prep, regs[c.me]);
            if (r.malformed != 1 || r.valid_keys != 1 || r.assigned != 1 || prep.p.sp_next != 1) return "wrong counts";
            const AccessEntry& e = r.access.at(0);
            if (e.loc != l0 || e.pk != w0.pk || e.istar < 2 || bs.used.size() != 3) return "wrong entry";
            HCipher ct[2];
            for (int b = 0; b < 2; b++)
                if (!hel_get(e.rec[b].values, 5, kDeliverySize, ct[b])) return "bad record";
            const std::string place = delivery_place(c.log.session(), e.loc);
            DeliveryResult d = delivery_finish(c.P, c.ped, w0, e.istar, ct, e.Comega, place);
            if (d.bad_server >= 0) {
                const int b = d.bad_server;
                if (d.public_fault) return "BLAME S" + std::to_string(b) + ": ciphertext not well formed";
                const std::string bind = delivery_bind(c.log.session(), e.rec[b]);
                return delivery_judge(c.P, c.ped, bind, e.pk, e.istar, e.Comega[b], ct[b], make_complaint(bind, w0, ct[b]), place, b)
                           ? "BLAME S" + std::to_string(b) + ": writer's complaint upheld"
                           : "complaint rejected";
            }
            const mpz_class k = open_key(c, dir);
            return d.ok && d.wp == c.F().pow(k + e.istar, c.P.d) ? "ok" : "wrong WP";
        };
        o = two_party(P, dir, f_setup);
        check(o.ok(), "registration, SETUPDB opening, ASSIGN, delivery: the writer gets WP(i*) = (k + i*)^d", both(o));
        o = two_party(P, dir, f_setup, 0, {"setup.assign"});
        check(blames(o.s[1], 0), "an assignment that differs from ASSIGN is blamed", both(o));
        o = two_party(P, dir, f_setup, 1, {"setup.db.swap"});
        check(blames(o.s[0], 1), "a SETUPDB share that differs from its signed hash is blamed", both(o));
        o = two_party(P, dir, f_setup, 0, {"setup.prf.mul"});
        check(blames(o.s[1], 0), "a wrong opening in the MPC-PRF is blamed", both(o));
        o = two_party(P, dir, f_setup, 1, {"setup.deliver"});
        check(blames(o.s[0], 1) && blames(o.s[1], 1), "a wrong share to the writer: the writer's complaint blames S1", both(o));
        // a setup cancelled after ASSIGN keeps its indices used (a writer may already hold its records)
        auto f_cancel = [&](Party& c) -> std::string {
            const ServerState st = load_state(dir, c.me);
            BoardState bs = load_board(dir, c.me);
            bs.used = {0, 1};
            PrepStore prep;
            prep.p.sp = gen_setup_packages(c, 2);
            try {
                run_setup(c, st, bs, prep, regs[c.me]);
            } catch (const Fault&) {
                return bs.used.size() == 3 ? "cancelled, index kept" : "cancelled, index lost";
            } catch (const PeerGone&) {
                return bs.used.size() == 3 ? "cancelled, index kept" : "cancelled, index lost";
            }
            return "not cancelled";
        };
        o = two_party(P, dir, f_cancel, 0, {"setup.prf.mul"});
        check(o.s[1] == "cancelled, index kept", "a setup cancelled after ASSIGN keeps the assigned index used", both(o));
    }

    std::cout << "== write phase ==" << std::endl;
    // D in the clear (test only: both shares published)
    auto board = [](Party& c, const std::vector<block>& db) { return publish_bb(c, db); };
    for (uint32_t leafsize : {2u, 8u})
        for (DpfMode mode : {DpfMode::Pre, DpfMode::Online}) {
        // kinds of requests: 0 authorized, 1 cover, 2 forged, 3/4 malformed for S0/S1, 5 a repeat of request 0,
        // 6 the wrong epoch, 7 a second authorized write; in epoch 1: request 0 replayed with the new epoch number
        auto f_write = [&, leafsize, mode](Party& c) -> std::string {
            const ServerState st = load_state(dir, c.me);
            BoardState bs = run_board_init(c, kNw, kNs, leafsize);
            const uint32_t EB = bs.leafsize;
            const mpz_class k = open_key(c, dir);
            const uint64_t N = uint64_t(1) << bs.nw;
            const std::string t1 = "hi", t2 = EB > 2 ? "again, with a message longer than two blocks" : "again";
            const std::vector<block> msg = message_to_entry(t1, EB), msg2 = message_to_entry(t2, EB), zero(EB, _mm_setzero_si128());
            std::vector<std::vector<mpz_class>> e0 = shared_requests(c, [&] {
                std::vector<std::vector<mpz_class>> v;
                auto wp = [&](uint64_t i) { return c.F().pow(k + i, c.P.d); };
                v.push_back(request(c.P, c.ped, bs, 0, 5, msg, wp(5)));                     // 0
                v.push_back(request(c.P, c.ped, bs, 0, 9, zero, c.F().rand()));             // 1
                v.push_back(request(c.P, c.ped, bs, 0, 7, msg, c.F().rand()));              // 2
                v.push_back(request(c.P, c.ped, bs, 0, 11, msg, wp(11), 0));                // 3
                v.push_back(request(c.P, c.ped, bs, 0, 12, msg, wp(12), 1));                // 4
                v.push_back(v[0]);                                                          // 5
                v.push_back(request(c.P, c.ped, bs, 1, 13, msg, wp(13)));                   // 6
                v.push_back(request(c.P, c.ped, bs, 0, 20, msg2, wp(20)));                  // 7
                return v;
            });
            PrepStore prep;
            prep.p.B = EB;
            // one authorization package per request that passes the public checks (7 of 8: all but
            // the wrong epoch), and one more for the replay in epoch 1
            prep.p.ap = gen_auth_packages(c, 8);
            prep.p.dp = gen_dpf_packages(c, 3, bs.nw, EB, mode);
            std::vector<block> db(N * EB, _mm_setzero_si128());
            WriteResult r = run_write(c, st, bs, prep, e0, db);
            const std::vector<int> want = {kAccepted, kAccepted, kRejected, kDropped, kDropped, kDropped, kDropped, kAccepted};
            if (r.status != want) return "wrong status in epoch 0";
            // 7 candidates (one authorization package each, also the dropped ones), 3 written (one write package each)
            if (r.complaints != 2 || prep.p.ap_next != 7 || prep.p.dp_next != 3) return "wrong number of complaints or packages";
            // eval sends messages only if the DPFs are made online
            if (r.b_audit == 0 || r.b_write == 0 || (mode == DpfMode::Online ? r.b_eval == 0 : r.b_eval != 0))
                return "wrong bandwidth per stage";
            std::vector<block> D = board(c, db);
            for (uint64_t j = 0; j < N; j++) {
                const block* w = j == 5 ? msg.data() : j == 20 ? msg2.data() : zero.data();
                if (!same_blocks(&D[j * EB], w, EB)) return "wrong board after epoch 0";
            }
            // epoch 1: an exact old request is dropped (wrong epoch); with the epoch number changed
            // its ciphertexts decrypt to garbage and fail their proof of u, so both servers complain
            // without revealing a key (kind 0), and it is dropped
            bs.epoch = 1;
            std::vector<std::vector<mpz_class>> e1 = {e0[0], e0[0]};
            e1[1][0] = 1;
            WriteResult r1 = run_write(c, st, bs, prep, e1, db);
            if (r1.status != std::vector<int>{kDropped, kDropped} || r1.complaints != 2) return "a replay was not dropped";
            return "ok";
        };
        const std::string sz = " (entries of " + std::to_string(16 * leafsize) + " bytes, DPFs " +
                               (mode == DpfMode::Pre ? "preprocessed)" : "made online)");
        o = two_party(P, dir, f_write);
        check(o.ok(), "write epoch" + sz + ": authorized and cover accepted, forged rejected, malformed / repeated / old dropped; D is right",
              both(o));
        if (leafsize != 2 || mode != DpfMode::Pre) continue;
        // front-running: a copy of a writer's request (same commitments) with a garbage ciphertext
        // for S1 arrives first. It is dropped after S1's complaint; the real request is written once.
        auto f_front = [&](Party& c) -> std::string {
            const ServerState st = load_state(dir, c.me);
            BoardState bs = run_board_init(c, kNw, kNs, 2);
            const mpz_class k = open_key(c, dir);
            const std::vector<block> msg = message_to_entry("hi", 2);
            std::vector<std::vector<mpz_class>> e0 = shared_requests(c, [&] {
                const std::vector<mpz_class> real = request(c.P, c.ped, bs, 0, 5, msg, c.F().pow(k + 5, c.P.d));
                WriteRequest x;
                if (!parse_request(real, 2, x)) throw std::logic_error("test: parse");
                std::vector<mpz_class> junk(open_size(2));
                for (mpz_class& j : junk) j = c.F().rand();
                x.ct[1] = hel_encrypt(c.F(), write_label(x), bs.ek_pub[1], junk);   // well formed, wrong openings
                return std::vector<std::vector<mpz_class>>{request_values(x), real};
            });
            PrepStore prep;
            prep.p.B = 2;
            prep.p.ap = gen_auth_packages(c, 2);
            prep.p.dp = gen_dpf_packages(c, 1, bs.nw, 2, DpfMode::Pre);
            const uint64_t N = uint64_t(1) << bs.nw;
            std::vector<block> db(N * 2, _mm_setzero_si128());
            WriteResult r = run_write(c, st, bs, prep, e0, db);
            if (r.status != std::vector<int>{kDropped, kAccepted} || r.complaints != 1) return "the copy pushed out the real request";
            const std::vector<block> D = board(c, db), zero(2, _mm_setzero_si128());
            for (uint64_t j = 0; j < N; j++)
                if (!same_blocks(&D[j * 2], j == 5 ? msg.data() : zero.data(), 2)) return "wrong board";
            return "ok";
        };
        o = two_party(P, dir, f_front);
        check(o.ok(), "a copy of a request with a garbage ciphertext, sent first, does not push out the real one", both(o));
        // the proof of u is checked only before a complaint: a request whose ciphertext has a wrong
        // proof but decrypts right is written; one that also decrypts to garbage is dropped after a
        // complaint that reveals no key
        auto f_pok = [&](Party& c) -> std::string {
            const ServerState st = load_state(dir, c.me);
            BoardState bs = run_board_init(c, kNw, kNs, 2);
            const mpz_class k = open_key(c, dir);
            const std::vector<block> msg = message_to_entry("hi", 2);
            std::vector<std::vector<mpz_class>> e0 = shared_requests(c, [&] {
                WriteRequest a, b;
                if (!parse_request(request(c.P, c.ped, bs, 0, 5, msg, c.F().pow(k + 5, c.P.d)), 2, a) ||
                    !parse_request(request(c.P, c.ped, bs, 0, 6, msg, c.F().pow(k + 6, c.P.d)), 2, b))
                    throw std::logic_error("test: parse");
                a.ct[0].pok.z = ec_random_scalar();   // wrong proof, right openings
                std::vector<mpz_class> junk(open_size(2));
                for (mpz_class& j : junk) j = c.F().rand();
                b.ct[1] = hel_encrypt(c.F(), write_label(b), bs.ek_pub[1], junk);
                b.ct[1].pok.z = ec_random_scalar();   // wrong proof, wrong openings
                return std::vector<std::vector<mpz_class>>{request_values(a), request_values(b)};
            });
            PrepStore prep;
            prep.p.B = 2;
            prep.p.ap = gen_auth_packages(c, 2);
            prep.p.dp = gen_dpf_packages(c, 1, bs.nw, 2, DpfMode::Pre);
            const uint64_t N = uint64_t(1) << bs.nw;
            std::vector<block> db(N * 2, _mm_setzero_si128());
            WriteResult r = run_write(c, st, bs, prep, e0, db);
            if (r.status != std::vector<int>{kAccepted, kDropped} || r.complaints != 1) return "wrong status";
            // the one complaint (S1's, about request 1) must say "the proof of u fails" and carry no key
            // (complaints travel in front of the first audit round's openings: [k, complaints..., shares])
            size_t no_key = 0, with_key = 0;
            for (long id = 0; id < static_cast<long>(c.log.size()); id++) {
                const Record* rp = nullptr;
                try { rp = &c.log.at(id); } catch (const std::exception&) { continue; }   // moved to the log file
                const std::string& lb = rp->label;
                if (lb.size() < 3 || lb.compare(lb.size() - 3, 3, ".r1") != 0 || rp->values.empty()) continue;
                const size_t k = rp->values[0].get_ui();
                for (size_t i = 1; i + 1 < 1 + k;) {
                    const bool kind1 = rp->values[i + 1] == 1;
                    (kind1 ? with_key : no_key)++;
                    i += kind1 ? 2 + kComplaintSize : 2;
                }
            }
            if (no_key != 1 || with_key != 0) return "a complaint about a ciphertext without a valid proof of u revealed a key";
            const std::vector<block> D = board(c, db), zero(2, _mm_setzero_si128());
            for (uint64_t j = 0; j < N; j++)
                if (!same_blocks(&D[j * 2], j == 5 ? msg.data() : zero.data(), 2)) return "wrong board";
            return "ok";
        };
        o = two_party(P, dir, f_pok);
        check(o.ok(), "proof of u checked only before a complaint: wrong proof + right openings is written; + garbage is dropped, no key revealed", both(o));
        o = two_party(P, dir, f_write, 1, {"write.complain", "write.nopok"});
        check(blames(o.s[0], 1), "a false \"proof of u fails\" complaint about a valid request is blamed", both(o));
        o = two_party(P, dir, f_write, 1, {"write.complain"});
        check(blames(o.s[0], 1), "a false complaint about a valid request is blamed (a server cannot drop requests)", both(o));
        for (const char* pt : {".r1", ".r2", ".r3", ".r4", ".w0"}) {
            o = two_party(P, dir, f_write, pt[1] == 'r' ? 0 : 1, {pt});
            check(blames(o.s[pt[1] == 'r' ? 1 : 0], pt[1] == 'r' ? 0 : 1),
                  std::string("a wrong opening in ") + (pt[1] == 'r' ? "audit" : "write") + " round " + (pt + 2) + " is blamed", both(o));
        }
        o = two_party(P, dir, f_write, 1, {"bb.publish.swap"});
        check(blames(o.s[0], 1), "a share of D that differs from its signed hash is blamed", both(o));
        // known limitation (semi-honest, as in Remise): a wrong fcw in w1 spoils the written entry, without blame
        o = two_party(P, dir, f_write, 0, {"write.cw"});
        check(o.s[0] == "wrong board after epoch 0" && o.s[1] == "wrong board after epoch 0",
              "known limitation: a wrong fcw (w0) spoils one written entry and is not blamed", both(o));
        // too few write packages: both servers stop before anything of them is opened
        auto f_short = [&](Party& c) -> std::string {
            const ServerState st = load_state(dir, c.me);
            BoardState bs = run_board_init(c, kNw, kNs, 2);
            const mpz_class k = open_key(c, dir);
            std::vector<std::vector<mpz_class>> e0 = shared_requests(c, [&] {
                return std::vector<std::vector<mpz_class>>{request(c.P, c.ped, bs, 0, 5, rand_entry(2), c.F().pow(k + 5, c.P.d)),
                                                           request(c.P, c.ped, bs, 0, 6, rand_entry(2), c.F().pow(k + 6, c.P.d))};
            });
            PrepStore prep;
            prep.p.B = 2;
            prep.p.ap = gen_auth_packages(c, 2);
            prep.p.dp = gen_dpf_packages(c, 1, bs.nw, 2, DpfMode::Pre);
            std::vector<block> db((size_t(1) << bs.nw) * 2, _mm_setzero_si128());
            run_write(c, st, bs, prep, e0, db);
            return "written";
        };
        o = two_party(P, dir, f_short);
        check(o.s[0].find("not enough write packages") != std::string::npos && o.s[1].find("not enough write packages") != std::string::npos,
              "too few write packages for the accepted writes: both servers stop before any of them is used", both(o));
        // write packages of both kinds in one epoch, and through the prep file (save, load)
        auto f_mixed = [&](Party& c) -> std::string {
            const ServerState st = load_state(dir, c.me);
            BoardState bs = run_board_init(c, kNw, kNs, 3);
            const mpz_class k = open_key(c, dir);
            const uint64_t N = uint64_t(1) << bs.nw;
            std::vector<std::vector<block>> M(4);   // the same on both sides (S1 checks the board too)
            for (int w = 0; w < 4; w++) M[w] = message_to_entry("mixed writer " + std::to_string(w) + std::string(20, '*'), 3);
            std::vector<std::vector<mpz_class>> e0 = shared_requests(c, [&] {
                std::vector<std::vector<mpz_class>> v;
                for (uint64_t w = 0; w < 4; w++) v.push_back(request(c.P, c.ped, bs, 0, 10 + 7 * w, M[w], c.F().pow(k + 10 + 7 * w, c.P.d)));
                return v;
            });
            const std::string pdir = dir + "/prep_s" + std::to_string(c.me);
            std::system(("mkdir -p '" + pdir + "'").c_str());
            {
                Prep p;
                p.B = 3;
                p.ap = gen_auth_packages(c, 4);
                p.dp = gen_dpf_packages(c, 2, bs.nw, 3, DpfMode::Online);
                for (DpfPackage& x : gen_dpf_packages(c, 2, bs.nw, 3, DpfMode::Pre)) p.dp.push_back(std::move(x));
                std::swap(p.dp[1], p.dp[2]);   // order: online, pre, online, pre
                save_prep(pdir, c.me, p);
            }
            PrepStore prep{load_prep(pdir, c.me), "", c.me};
            if (prep.p.dp.size() != 4 || prep.dpf_ready_left() != 2 || prep.p.dp[0].ready || !prep.p.dp[1].ready ||
                prep.p.dp[1].fcw.size() != 3 || prep.p.dp[0].prep.recv.size() != bs.nw)
                return "prep file: write packages not read back";
            std::vector<block> db(N * 3, _mm_setzero_si128());
            WriteResult r = run_write(c, st, bs, prep, e0, db);
            if (r.accepted != 4 || r.b_eval == 0) return "not all written";
            const std::vector<block> D = board(c, db), zero(3, _mm_setzero_si128());
            for (uint64_t j = 0; j < N; j++) {
                const block* w = zero.data();
                for (uint64_t q = 0; q < 4; q++)
                    if (j == 10 + 7 * q) w = M[q].data();
                if (!same_blocks(&D[j * 3], w, 3)) return "wrong board";
            }
            return "ok";
        };
        o = two_party(P, dir, f_mixed);
        check(o.ok(), "write packages with preprocessed and with online DPFs in one epoch, through the prep file", both(o));
        // complaints in the first audit round, with many requests: the two servers open different
        // lists (each skips the request it complains about), 36 values each, so the openings are
        // combined (one rho*); a wrong share there is still blamed and named
        auto f_many = [&](Party& c) -> std::string {
            const ServerState st = load_state(dir, c.me);
            BoardState bs = run_board_init(c, kNw, kNs, 2);
            const mpz_class k = open_key(c, dir);
            const uint64_t N = uint64_t(1) << bs.nw;
            std::vector<std::vector<block>> M(8);
            for (int w = 0; w < 8; w++) M[w] = message_to_entry("many " + std::to_string(w), 2);
            std::vector<std::vector<mpz_class>> e0 = shared_requests(c, [&] {
                std::vector<std::vector<mpz_class>> v;
                for (uint64_t w = 0; w < 8; w++) v.push_back(request(c.P, c.ped, bs, 0, 30 + w, M[w], c.F().pow(k + 30 + w, c.P.d)));
                v.insert(v.begin() + 3, request(c.P, c.ped, bs, 0, 50, M[0], c.F().pow(k + 50, c.P.d), 0));   // malformed for S0
                v.insert(v.begin() + 7, request(c.P, c.ped, bs, 0, 51, M[1], c.F().pow(k + 51, c.P.d), 1));   // malformed for S1
                return v;
            });
            PrepStore prep;
            prep.p.B = 2;
            prep.p.ap = gen_auth_packages(c, 10);
            prep.p.dp = gen_dpf_packages(c, 8, bs.nw, 2, DpfMode::Pre);
            std::vector<block> db(N * 2, _mm_setzero_si128());
            WriteResult r = run_write(c, st, bs, prep, e0, db);
            if (r.accepted != 8 || r.dropped != 2 || r.complaints != 2 || r.status[3] != kDropped || r.status[7] != kDropped)
                return "wrong status";
            const std::vector<block> D = board(c, db), zero(2, _mm_setzero_si128());
            for (uint64_t j = 0; j < N; j++) {
                const block* w = j >= 30 && j < 38 ? M[j - 30].data() : zero.data();
                if (!same_blocks(&D[j * 2], w, 2)) return "wrong board";
            }
            return "ok";
        };
        o = two_party(P, dir, f_many);
        check(o.ok(), "complaints in audit round 1: the servers open different lists (combined openings); 8 written, 2 dropped", both(o));
        o = two_party(P, dir, f_many, 1, {".r1"});
        check(blames(o.s[0], 1) && o.s[0].find("item") != std::string::npos,
              "a wrong share in audit round 1 with complaints and combined openings is blamed and named", both(o));
    }

    std::cout << "== write phase, larger board (2^17 entries: several subtrees, shifts across blocks) ==" << std::endl;
    for (uint32_t leafsize : {2u, 4u}) {
        // epoch 0: 3 writers and 1 cover request; epoch 1: writer 0 changes its entry (dM = M' xor M)
        // and writer 3 writes; D is checked after each epoch. In a child process (worker threads).
        const DpfMode mode = leafsize == 2 ? DpfMode::Pre : DpfMode::Online;
        auto f_big = [&, leafsize, mode](Party& c) -> std::string {
            const ServerState st = load_state(dir, c.me);
            BoardState bs = run_board_init(c, 17, kNs, leafsize);
            const uint32_t EB = bs.leafsize;
            const uint64_t N = uint64_t(1) << bs.nw;
            const mpz_class k = open_key(c, dir);
            const uint64_t idx[4] = {3, 40000, 131071, 77777};
            auto wp = [&](uint64_t i) { return c.F().pow(k + i, c.P.d); };
            std::vector<std::vector<block>> M(4);
            for (int w = 0; w < 4; w++) M[w] = message_to_entry("writer " + std::to_string(w) + std::string(5 * EB, '.'), EB);
            const std::vector<block> M0b = message_to_entry("writer 0, second" + std::string(5 * EB, '!'), EB);
            const std::vector<block> d0 = xor_blocks(M0b, M[0].data());
            std::vector<std::vector<mpz_class>> e0 = shared_requests(c, [&] {
                return std::vector<std::vector<mpz_class>>{request(c.P, c.ped, bs, 0, idx[0], M[0], wp(idx[0])),
                                                           request(c.P, c.ped, bs, 0, 999, std::vector<block>(EB, _mm_setzero_si128()), c.F().rand()),
                                                           request(c.P, c.ped, bs, 0, idx[1], M[1], wp(idx[1])),
                                                           request(c.P, c.ped, bs, 0, idx[2], M[2], wp(idx[2]))};
            });
            std::vector<std::vector<mpz_class>> e1 = shared_requests(c, [&] {
                return std::vector<std::vector<mpz_class>>{request(c.P, c.ped, bs, 1, idx[3], M[3], wp(idx[3])),
                                                           request(c.P, c.ped, bs, 1, idx[0], d0, wp(idx[0]))};
            });
            PrepStore prep;
            prep.p.B = EB;
            prep.p.ap = gen_auth_packages(c, 6);
            prep.p.dp = gen_dpf_packages(c, 6, bs.nw, EB, mode);
            if (mode == DpfMode::Online) dpf_mem_budget() = size_t(1) << 20;   // too small to keep leaves: the update expands the keys
            std::vector<block> db(N * EB, _mm_setzero_si128());
            auto board_is = [&](const std::map<uint64_t, std::vector<block>>& want) {
                const std::vector<block> D = publish_bb(c, db);
                const std::vector<block> zero(EB, _mm_setzero_si128());
                for (uint64_t j = 0; j < N; j++) {
                    auto it = want.find(j);
                    if (!same_blocks(&D[j * EB], it == want.end() ? zero.data() : it->second.data(), EB)) return false;
                }
                return true;
            };
            WriteResult r0 = run_write(c, st, bs, prep, e0, db);
            if (r0.accepted != 4) return "epoch 0: not all accepted";
            if (!board_is({{idx[0], M[0]}, {idx[1], M[1]}, {idx[2], M[2]}})) return "wrong board after epoch 0";
            WriteResult r1 = run_write(c, st, bs, prep, e1, db);
            if (r1.accepted != 2 || prep.p.dp_next != 6) return "epoch 1: not all accepted";
            if (!board_is({{idx[0], M0b}, {idx[1], M[1]}, {idx[2], M[2]}, {idx[3], M[3]}})) return "wrong board after epoch 1";
            return "ok";
        };
        const auto r = in_child([&] { const Outcome oc = two_party(P, dir, f_big); return std::make_pair(oc.ok(), both(oc)); });
        check(r.first, "two epochs on 2^17 entries of " + std::to_string(16 * leafsize) + " bytes (DPFs " +
                           (mode == DpfMode::Pre ? "preprocessed" : "made online") +
                           "): 3 writes + cover, then a change and a new write; D is right after each", r.second);
    }

    std::cout << "== semi-honest mode (--semi-honest): same decisions and the same board ==" << std::endl;
    {
        // records of the run since `from`: none signed; in audit round 2 (opening omega) only
        // the shares are sent (one value per item, no rho)
        auto sh_records_ok = [](Party& c, long from) {
            for (long id = from; id < static_cast<long>(c.log.size()); id++) {
                const Record* rp = nullptr;
                try { rp = &c.log.at(id); } catch (const std::exception&) { continue; }
                if (!rp->sig.empty()) return false;
            }
            return true;
        };
        // setup: as the setup test above, in semi-honest mode
        const EcKeyPair w0 = EcKeyPair::generate();
        const uint64_t l0 = 3;
        std::vector<SetupShareIn> regs[2];
        auto add = [&](uint64_t loc, const Slot& v) {
            DealerDpf<kSlotBlocks> d = dealer_gen<kSlotBlocks>(kNs, loc, v);
            for (int b = 0; b < 2; b++) regs[b].push_back({{d.key[b], d.fcw}, true});
        };
        Slot zero;
        zero.fill(_mm_setzero_si128());
        add(l0, slot_of_key(w0.pk));
        add(9, zero);
        add(17, slot_of_key(EcKeyPair::generate().pk));
        add(17, slot_of_key(EcKeyPair::generate().pk));   // collision: location 17 is lost
        regs[1][1].fcw_ok = false;
        auto f_setup_sh = [&](Party& c) -> std::string {
            const ServerState st = load_state(dir, c.me);
            BoardState bs = load_board(dir, c.me);
            bs.used = {0, 1};
            const mpz_class k = open_key(c, dir);
            c.semi_honest = true;
            const long from = static_cast<long>(c.log.size());
            PrepStore prep;
            prep.p.sp = gen_setup_packages(c, 2);
            SetupResult r = run_setup(c, st, bs, prep, regs[c.me]);
            if (r.malformed != 1 || r.valid_keys != 1 || r.assigned != 1 || prep.p.sp_next != 1) return "wrong counts";
            const AccessEntry& e = r.access.at(0);
            if (e.loc != l0 || e.pk != w0.pk || e.istar < 2 || bs.used.size() != 3) return "wrong entry";
            HCipher ct[2];
            for (int b = 0; b < 2; b++)
                if (e.rec[b].values.size() != kDeliveryRecordSH || !hel_get_plain(e.rec[b].values, 3, kDeliverySizeSH, ct[b])) return "bad record";
            const DeliveryResult d = delivery_finish_sh(c.P, w0, ct, delivery_place(c.log.session(), e.loc));
            if (!sh_records_ok(c, from)) return "a signed record in semi-honest mode";
            return d.ok && d.wp == c.F().pow(k + e.istar, c.P.d) ? "ok" : "wrong WP";
        };
        o = two_party(P, dir, f_setup_sh);
        check(o.ok(), "semi-honest setup: same counts, the writer gets WP(i*) = (k + i*)^d, no record signed", both(o));

        // write: the same requests and expectations as the write test above
        for (uint32_t leafsize : {2u, 8u})
            for (DpfMode mode : {DpfMode::Pre, DpfMode::Online}) {
                auto f_write_sh = [&, leafsize, mode](Party& c) -> std::string {
                    const ServerState st = load_state(dir, c.me);
                    BoardState bs = run_board_init(c, kNw, kNs, leafsize);
                    const uint32_t EB = bs.leafsize;
                    const mpz_class k = open_key(c, dir);
                    c.semi_honest = true;
                    const long from = static_cast<long>(c.log.size());
                    const uint64_t N = uint64_t(1) << bs.nw;
                    const std::string t1 = "hi", t2 = EB > 2 ? "again, with a message longer than two blocks" : "again";
                    const std::vector<block> msg = message_to_entry(t1, EB), msg2 = message_to_entry(t2, EB), zero(EB, _mm_setzero_si128());
                    std::vector<std::vector<mpz_class>> e0 = shared_requests(c, [&] {
                        std::vector<std::vector<mpz_class>> v;
                        auto wp = [&](uint64_t i) { return c.F().pow(k + i, c.P.d); };
                        auto rq = [&](uint64_t ep, uint64_t i, const std::vector<block>& m, const mpz_class& w, int brk = -1) {
                            return make_request_sh(c.P, bs.ek_pub, ep, i, m, w, brk);
                        };
                        v.push_back(rq(0, 5, msg, wp(5)));             // 0 authorized
                        v.push_back(rq(0, 9, zero, c.F().rand()));     // 1 cover
                        v.push_back(rq(0, 7, msg, c.F().rand()));      // 2 forged
                        v.push_back(rq(0, 11, msg, wp(11), 0));        // 3 malformed for S0
                        v.push_back(rq(0, 12, msg, wp(12), 1));        // 4 malformed for S1
                        v.push_back(v[0]);                             // 5 repeat of 0
                        v.push_back(rq(1, 13, msg, wp(13)));           // 6 wrong epoch
                        v.push_back(rq(0, 20, msg2, wp(20)));          // 7 second authorized
                        return v;
                    });
                    PrepStore prep;
                    prep.p.B = EB;
                    prep.p.ap = gen_auth_packages(c, 8);
                    prep.p.dp = gen_dpf_packages(c, 3, bs.nw, EB, mode);
                    std::vector<block> db(N * EB, _mm_setzero_si128());
                    WriteResult r = run_write(c, st, bs, prep, e0, db);
                    const std::vector<int> want = {kAccepted, kAccepted, kRejected, kDropped, kDropped, kDropped, kDropped, kAccepted};
                    if (r.status != want) return "wrong status in epoch 0";
                    if (r.complaints != 2 || prep.p.ap_next != 7 || prep.p.dp_next != 3) return "wrong number of complaints or packages";
                    if (r.b_audit == 0 || r.b_write == 0 || (mode == DpfMode::Online ? r.b_eval == 0 : r.b_eval != 0))
                        return "wrong bandwidth per stage";
                    std::vector<block> D = publish_bb(c, db);
                    for (uint64_t j = 0; j < N; j++) {
                        const block* w = j == 5 ? msg.data() : j == 20 ? msg2.data() : zero.data();
                        if (!same_blocks(&D[j * EB], w, EB)) return "wrong board after epoch 0";
                    }
                    // epoch 1: the old request (wrong epoch) and the same with the epoch changed
                    // (decrypts to garbage, both servers complain): both dropped
                    bs.epoch = 1;
                    std::vector<std::vector<mpz_class>> e1 = {e0[0], e0[0]};
                    e1[1][0] = 1;
                    WriteResult r1 = run_write(c, st, bs, prep, e1, db);
                    if (r1.status != std::vector<int>{kDropped, kDropped} || r1.complaints != 2) return "a replay was not dropped";
                    if (!sh_records_ok(c, from)) return "a signed record in semi-honest mode";
                    return "ok";
                };
                o = two_party(P, dir, f_write_sh);
                check(o.ok(), "semi-honest write epoch (entries of " + std::to_string(16 * leafsize) + " bytes, DPFs " +
                                  (mode == DpfMode::Pre ? "preprocessed" : "made online") +
                                  "): the same statuses, complaints, packages and board as the accountable mode",
                      both(o));
            }
        // many requests with complaints: the two servers open different lists in a1
        auto f_many_sh = [&](Party& c) -> std::string {
            const ServerState st = load_state(dir, c.me);
            BoardState bs = run_board_init(c, kNw, kNs, 2);
            const mpz_class k = open_key(c, dir);
            c.semi_honest = true;
            const uint64_t N = uint64_t(1) << bs.nw;
            std::vector<std::vector<block>> M(40);
            for (int w = 0; w < 40; w++) M[w] = message_to_entry("many " + std::to_string(w), 2);
            std::vector<std::vector<mpz_class>> e0 = shared_requests(c, [&] {
                std::vector<std::vector<mpz_class>> v;
                for (uint64_t w = 0; w < 40; w++) v.push_back(make_request_sh(c.P, bs.ek_pub, 0, 10 + w, M[w], c.F().pow(k + 10 + w, c.P.d)));
                v.insert(v.begin() + 3, make_request_sh(c.P, bs.ek_pub, 0, 55, M[0], c.F().pow(k + 55, c.P.d), 0));
                v.insert(v.begin() + 7, make_request_sh(c.P, bs.ek_pub, 0, 56, M[1], c.F().pow(k + 56, c.P.d), 1));
                return v;
            });
            PrepStore prep;
            prep.p.B = 2;
            prep.p.ap = gen_auth_packages(c, 42);
            prep.p.dp = gen_dpf_packages(c, 40, bs.nw, 2, DpfMode::Pre);
            std::vector<block> db(N * 2, _mm_setzero_si128());
            WriteResult r = run_write(c, st, bs, prep, e0, db);
            if (r.accepted != 40 || r.dropped != 2 || r.complaints != 2 || r.status[3] != kDropped || r.status[7] != kDropped)
                return "wrong status";
            const std::vector<block> D = publish_bb(c, db), zero(2, _mm_setzero_si128());
            for (uint64_t j = 0; j < N; j++) {
                const block* w = j >= 10 && j < 50 ? M[j - 10].data() : zero.data();
                if (!same_blocks(&D[j * 2], w, 2)) return "wrong board";
            }
            return "ok";
        };
        o = two_party(P, dir, f_many_sh);
        check(o.ok(), "semi-honest: 42 requests, 2 complaints (different lists opened in a1); 40 written, 2 dropped", both(o));
        // a larger board, in a child process (worker threads)
        auto f_big_sh = [&](Party& c) -> std::string {
            const ServerState st = load_state(dir, c.me);
            BoardState bs = run_board_init(c, 17, kNs, 3);
            const mpz_class k = open_key(c, dir);
            c.semi_honest = true;
            const uint64_t N = uint64_t(1) << bs.nw;
            const uint64_t idx[3] = {0, 65537, 131071};
            std::vector<std::vector<block>> M(3);
            for (int w = 0; w < 3; w++) M[w] = message_to_entry("big writer " + std::to_string(w) + std::string(20, '#'), 3);
            std::vector<std::vector<mpz_class>> e0 = shared_requests(c, [&] {
                std::vector<std::vector<mpz_class>> v;
                for (int w = 0; w < 3; w++) v.push_back(make_request_sh(c.P, bs.ek_pub, 0, idx[w], M[w], c.F().pow(k + idx[w], c.P.d)));
                return v;
            });
            PrepStore prep;
            prep.p.B = 3;
            prep.p.ap = gen_auth_packages(c, 3);
            prep.p.dp = gen_dpf_packages(c, 2, bs.nw, 3, DpfMode::Pre);
            for (DpfPackage& x : gen_dpf_packages(c, 1, bs.nw, 3, DpfMode::Online)) prep.p.dp.push_back(std::move(x));
            std::vector<block> db(N * 3, _mm_setzero_si128());
            WriteResult r = run_write(c, st, bs, prep, e0, db);
            if (r.accepted != 3) return "not all accepted";
            const std::vector<block> D = publish_bb(c, db), zero(3, _mm_setzero_si128());
            for (uint64_t j = 0; j < N; j++) {
                const block* w = zero.data();
                for (int q = 0; q < 3; q++)
                    if (j == idx[q]) w = M[q].data();
                if (!same_blocks(&D[j * 3], w, 3)) return "wrong board";
            }
            return "ok";
        };
        const auto rb = in_child([&] { const Outcome oc = two_party(P, dir, f_big_sh); return std::make_pair(oc.ok(), both(oc)); });
        check(rb.first, "semi-honest: 3 writes on 2^17 entries of 48 bytes (first and last entry; DPFs pre and online); D is right", rb.second);
    }

    std::cout << "== write packages made in the write phase (experiment's --dpf-mode online) ==" << std::endl;
    for (bool shm : {false, true}) {
        auto f_now = [&, shm](Party& c) -> std::string {
            const ServerState st = load_state(dir, c.me);
            BoardState bs = run_board_init(c, kNw, kNs, 2);
            const mpz_class k = open_key(c, dir);
            c.semi_honest = shm;
            const uint64_t N = uint64_t(1) << bs.nw;
            const std::vector<block> m1 = message_to_entry("made now", 2), m2 = message_to_entry("made now too", 2),
                                     zero(2, _mm_setzero_si128());
            auto rq = [&](uint64_t ep, uint64_t i, const std::vector<block>& m, const mpz_class& w) {
                return shm ? make_request_sh(c.P, bs.ek_pub, ep, i, m, w) : make_request(c.P, c.ped, bs.ek_pub, ep, i, m, w);
            };
            std::vector<std::vector<mpz_class>> e0 = shared_requests(c, [&] {
                return std::vector<std::vector<mpz_class>>{rq(0, 5, m1, c.F().pow(k + 5, c.P.d)), rq(0, 9, zero, c.F().rand()),
                                                           rq(0, 7, m1, c.F().rand()), rq(0, 30, m2, c.F().pow(k + 30, c.P.d))};
            });
            PrepStore prep;
            prep.p.B = 2;
            prep.dpf_now = true;   // no write package made before
            prep.p.ap = gen_auth_packages(c, 4);
            std::vector<block> db(N * 2, _mm_setzero_si128());
            WriteResult r = run_write(c, st, bs, prep, e0, db);
            if (r.status != std::vector<int>{kAccepted, kAccepted, kRejected, kAccepted}) return "wrong status";
            if (prep.p.dp.size() != 3 || prep.p.dp_next != 3 || r.b_eval == 0) return "the write packages were not made in eval";
            const std::vector<block> D = publish_bb(c, db);
            for (uint64_t j = 0; j < N; j++) {
                const block* w = j == 5 ? m1.data() : j == 30 ? m2.data() : zero.data();
                if (!same_blocks(&D[j * 2], w, 2)) return "wrong board";
            }
            return "ok";
        };
        o = two_party(P, dir, f_now);
        check(o.ok(), std::string(shm ? "semi-honest" : "accountable") +
                          ": no write package made before; the 3 accepted writes (one cover) make theirs in eval; D is right",
              both(o));
    }

    std::cout << "== benchmark: Remise's choice of requests ==" << std::endl;
    {
        const std::vector<bool> a = remise_request_kinds(0.7, 10), b2 = remise_request_kinds(0.7, 10);
        const std::vector<bool> all = remise_request_kinds(1.0, 10), none = remise_request_kinds(0.0, 10);
        check(a == b2 && std::count(all.begin(), all.end(), true) == 10 && std::count(none.begin(), none.end(), true) == 0,
              "authorized / unauthorized: std::mt19937(12345) + bernoulli(auth_frac), as remise.cpp (same sequence every run)");
    }

    std::cout << std::endl << "unit tests: " << g_pass << " passed, " << g_fail << " failed" << std::endl;
    return g_fail == 0 ? 0 : 1;
}
