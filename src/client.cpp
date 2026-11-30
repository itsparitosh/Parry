// client.cpp: the writers and cover users (for tests and the demo). Their secrets stay
// in client files that the servers never read. See README.md for the commands.
#include "bb/write.h"
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>

using namespace parry;

namespace {

struct WriterSecret { EcKeyPair key; uint64_t loc = 0; };       // after setup-requests
struct Auth { EcPoint pk{}; uint64_t istar = 0; mpz_class wp; };   // after setup-finish

std::string arg(int argc, char** argv, const std::string& name, const std::string& def) {
    for (int i = 2; i + 1 < argc; i++)
        if (argv[i] == name) return argv[i + 1];
    return def;
}

uint64_t rand_u64(uint64_t bound) { return mpz_class(rand_below(mpz_class(std::to_string(bound)))).get_ui(); }

template <class T>
void shuffle_vec(std::vector<T>& v) {
    for (size_t i = v.size(); i > 1; i--) std::swap(v[i - 1], v[rand_u64(i)]);
}

// ---------------- setup-requests ----------------
int setup_requests(const std::string& dir, size_t W, size_t C) {
    const ServersPub sp = load_servers_pub(dir);
    const uint64_t Ns = uint64_t(1) << sp.ns;
    struct One { uint64_t loc; Slot value; };
    std::vector<WriterSecret> ws(W);
    std::vector<One> all;
    for (size_t i = 0; i < W; i++) {
        ws[i] = {EcKeyPair::generate(), rand_u64(Ns)};
        all.push_back({ws[i].loc, slot_of_key(ws[i].key.pk)});
    }
    Slot zero;
    zero.fill(_mm_setzero_si128());
    for (size_t i = 0; i < C; i++) all.push_back({rand_u64(Ns), zero});   // cover traffic: a DPF of 0
    shuffle_vec(all);   // registrations arrive in random order (anonymous channel)
    std::vector<SetupShare> s0(all.size()), s1(all.size());
    for (size_t q = 0; q < all.size(); q++) {
        // Riposte-style write: a DPF that is the slot at the location and 0 elsewhere
        DealerDpf<kSlotBlocks> d = dealer_gen<kSlotBlocks>(sp.ns, all[q].loc, all[q].value);
        s0[q] = {d.key[0], d.fcw};
        s1[q] = {d.key[1], d.fcw};
    }
    save_setup_shares(dir + "/setup_req.s0", s0);
    save_setup_shares(dir + "/setup_req.s1", s1);
    Writer w;
    w.str("parry-writers-v1");
    w.u64(W);
    for (const WriterSecret& x : ws) { w.raw(x.key.sk.data(), 32); w.raw(x.key.pk.data(), 32); w.u64(x.loc); }
    save_file(dir + "/writers.sec", w.buf);
    std::set<uint64_t> locs;
    size_t coll = 0;
    for (const WriterSecret& x : ws) coll += !locs.insert(x.loc).second;
    std::cout << "made " << all.size() << " registrations (" << W << " writers, " << C << " cover) for a SETUPDB of 2^" << sp.ns
              << " locations" << (coll ? "; " + std::to_string(coll) + " writer(s) picked a taken location" : "") << std::endl;
    return 0;
}

std::vector<WriterSecret> load_writers(const std::string& dir) {
    const Bytes b = load_file(dir + "/writers.sec");
    Reader r(b);
    if (r.str() != "parry-writers-v1") throw std::runtime_error("bad writers.sec");
    std::vector<WriterSecret> ws(r.u64());
    for (WriterSecret& x : ws) { r.raw(x.key.sk.data(), 32); r.raw(x.key.pk.data(), 32); x.loc = r.u64(); }
    return ws;
}

// ---------------- setup-finish ----------------
// Each writer reads only its own entry of ACCESSDB, at its location.
int setup_finish(const std::string& dir, const Params& P, const Pedersen& ped) {
    const ServersPub sp = load_servers_pub(dir);
    const AccessDb adb = load_accessdb(dir + "/accessdb.bin");
    const std::vector<WriterSecret> ws = load_writers(dir);
    std::map<uint64_t, const AccessEntry*> by_loc;
    for (const AccessEntry& e : adb.entries) by_loc[e.loc] = &e;
    std::vector<Auth> auth;
    size_t missing = 0, blamed = 0;
    for (size_t i = 0; i < ws.size(); i++) {
        auto it = by_loc.find(ws[i].loc);
        // No entry, or an entry for another key: a collision at this location (or no package
        // was left). The writer registers again; this is not a reason to complain.
        if (it == by_loc.end() || it->second->pk != ws[i].key.pk) { missing++; continue; }
        const AccessEntry& e = *it->second;
        HCipher ct[2];
        bool ok = true;
        for (int b = 0; b < 2 && ok; b++) {
            const Record& r = e.rec[b];
            // the record must be S_b's signed delivery record for exactly this entry
            ok = r.sender == b && r.label == kDeliverRound && r.values.size() == kDeliveryRecord &&
                 record_authentic(adb.session, r, sp.sig_pub[b]) && r.values[0] == static_cast<unsigned long>(e.loc) &&
                 r.values[1] == e.istar && r.values[2] == ec_to_mpz(e.pk) && r.values[3] == e.Comega[0] &&
                 r.values[4] == e.Comega[1] && hel_get(r.values, 5, kDeliverySize, ct[b]);
            if (!ok) std::cout << "writer " << i << ": ACCESSDB entry is not a proper signed record of S" << b << std::endl;
        }
        if (!ok) continue;
        const std::string place = delivery_place(adb.session, e.loc);
        const DeliveryResult d = delivery_finish(P, ped, ws[i].key, e.istar, ct, e.Comega, place);
        if (d.bad_server >= 0) {
            // A ciphertext that is not well formed is publicly the server's fault: no complaint
            // (a complaint would reveal its key). Otherwise the writer complains: it posts K with a
            // Chaum-Pedersen proof (over an anonymous channel), and anyone can judge it.
            const int b = d.bad_server;
            const std::string bind = delivery_bind(adb.session, e.rec[b]);
            bool guilty = true;
            if (!d.public_fault) {
                const HComplaint cp = make_complaint(bind, ws[i].key, ct[b]);
                guilty = delivery_judge(P, ped, bind, e.pk, e.istar, e.Comega[b], ct[b], cp, place, b);
            }
            std::cout << "writer " << i << ": the share from S" << b << " does not open its commitment; complaint "
                      << (guilty ? "upheld: BLAME S" + std::to_string(b) : "rejected") << std::endl;
            blamed += guilty;
            continue;
        }
        if (!d.ok) { std::cout << "writer " << i << ": omega = 0 (negligible), abort" << std::endl; continue; }
        auth.push_back({ws[i].key.pk, e.istar.get_ui(), d.wp});   // WP(i*) = omega^d = (k + i*)^d
    }
    Writer w;
    w.str("parry-auth-v1");
    w.u64(auth.size());
    for (const Auth& a : auth) { w.raw(a.pk.data(), 32); w.u64(a.istar); w.mpz(a.wp); }
    save_file(dir + "/writers.auth", w.buf);
    std::cout << auth.size() << " of " << ws.size() << " writers got an index and a write proof";
    if (missing) std::cout << "; " << missing << " not served (location collision or too few packages), they register again";
    if (blamed) std::cout << "; " << blamed << " complaint(s) upheld";
    std::cout << std::endl;
    return blamed ? 3 : 0;
}

std::vector<Auth> load_auth(const std::string& dir) {
    const Bytes b = load_file(dir + "/writers.auth");
    Reader r(b);
    if (r.str() != "parry-auth-v1") throw std::runtime_error("bad writers.auth");
    std::vector<Auth> a(r.u64());
    for (Auth& x : a) { r.raw(x.pk.data(), 32); x.istar = r.u64(); x.wp = r.mpz(); }
    return a;
}

// ---------------- write-requests ----------------
// kinds: 0 authorized write, 1 cover traffic (dM = 0), 2 forged (wrong proof),
//        3 malformed (wrong openings for one server: dropped after its complaint)
struct Plain { mpz_class i; std::vector<block> m; mpz_class w; };

int write_requests(const std::string& dir, size_t count, size_t C, size_t B, size_t M, const std::string& prefix,
                   const Params& P, const Pedersen& ped) {
    const ServersPub sp = load_servers_pub(dir);
    const uint64_t Nw = uint64_t(1) << sp.nw;
    const std::vector<Auth> auth = load_auth(dir);
    uint64_t epoch = 0;
    const uint32_t EB = sp.leafsize;
    std::vector<block> bb(Nw * EB, _mm_setzero_si128());
    if (file_exists(dir + "/bb.bin")) { bb = load_bb(dir + "/bb.bin", &epoch); epoch++; }
    uint64_t current = 0;   // the servers' current epoch (it moves on also when an epoch is cancelled)
    if (load_epoch_pub(dir, current)) epoch = current;
    if (bb.size() != Nw * EB) throw std::runtime_error("bb.bin has the wrong size");
    save_bb(dir + "/bb_before.bin", epoch, EB, bb);   // for `check`
    count = std::min(count, auth.size());
    struct One { int kind; Plain x; std::string text; };
    std::vector<One> all;
    for (size_t i = 0; i < count; i++) {
        const std::string text = prefix + " w" + std::to_string(i) + " e" + std::to_string(epoch);
        // dM = M' xor M (the board is public, so the writer knows its entry's old value M)
        all.push_back({0, {auth[i].istar, xor_blocks(message_to_entry(text, EB), &bb[auth[i].istar * EB]), auth[i].wp}, text});
    }
    for (size_t i = 0; i < C; i++) all.push_back({1, {rand_u64(Nw), std::vector<block>(EB, _mm_setzero_si128()), P.F.rand()}, ""});
    for (size_t i = 0; i < B; i++) {
        // an attacker tries to overwrite someone's entry without the right proof
        const uint64_t target = auth.empty() ? rand_u64(Nw) : auth[rand_u64(auth.size())].istar;
        all.push_back({2, {target, message_to_entry("forged " + std::to_string(i), EB), P.F.rand()}, "forged"});
    }
    for (size_t i = 0; i < M && !auth.empty(); i++) {
        // a writer that sends one server openings that do not match its commitments
        const Auth& a = auth[rand_u64(auth.size())];
        all.push_back({3, {a.istar, message_to_entry("malformed " + std::to_string(i), EB), a.wp}, "malformed"});
    }
    shuffle_vec(all);
    std::vector<std::vector<mpz_class>> reqs;
    std::ofstream ex(dir + "/expected.txt");
    ex << "# kind istar expected_text   (kind: 0 writer, 1 cover, 2 forged, 3 malformed)\n";
    for (const One& x : all) {
        reqs.push_back(make_request(P, ped, sp.ek_pub, epoch, x.x.i, x.x.m, x.x.w, x.kind == 3 ? static_cast<int>(rand_u64(2)) : -1));
        ex << x.kind << " " << x.x.i << " " << (x.text.empty() ? "-" : x.text) << "\n";
    }
    save_file(dir + "/write_req.bin", encode_requests(reqs));
    std::cout << "made " << all.size() << " write requests for epoch " << epoch << " (" << count << " writers, " << C
              << " cover, " << B << " forged, " << (auth.empty() ? 0 : M) << " malformed)" << std::endl;
    return 0;
}

// ---------------- check ----------------
int check(const std::string& dir) {
    uint64_t e_new = 0, e_old = 0;
    uint32_t EB = 0, EB_old = 0;
    const std::vector<block> bb = load_bb(dir + "/bb.bin", &e_new, &EB);
    const std::vector<block> old = load_bb(dir + "/bb_before.bin", &e_old, &EB_old);
    if (e_new != e_old || bb.size() != old.size() || EB != EB_old || EB == 0) {
        std::cout << "bb.bin is not the epoch of the requests" << std::endl;
        return 1;
    }
    std::ifstream ex(dir + "/expected.txt");
    std::string ln;
    std::map<uint64_t, std::string> want;   // index -> expected new text
    size_t other[4] = {0, 0, 0, 0};
    while (std::getline(ex, ln)) {
        if (ln.empty() || ln[0] == '#') continue;
        std::istringstream is(ln);
        int kind = -1;
        uint64_t i = 0;
        std::string text;
        is >> kind >> i;
        std::getline(is, text);
        if (!text.empty() && text[0] == ' ') text.erase(0, 1);
        if (kind == 0) want[i] = text;
        else if (kind > 0 && kind < 4) other[kind]++;
    }
    size_t good = 0, bad = 0;
    for (size_t j = 0; j < bb.size() / EB; j++) {
        bool same = true;
        for (uint32_t k = 0; k < EB; k++) same = same && beq(bb[j * EB + k], old[j * EB + k]);
        auto it = want.find(j);
        if (it != want.end()) {
            const std::string got = entry_to_message(&bb[j * EB], EB);
            if (got == it->second) good++;
            else { bad++; std::cout << "  entry " << j << ": expected \"" << it->second << "\", found \"" << got << "\"" << std::endl; }
        } else if (!same) {
            bad++;
            std::cout << "  entry " << j << " changed but nobody was allowed to write it" << std::endl;
        }
    }
    std::cout << "bulletin board epoch " << e_new << ": " << good << " of " << want.size() << " authorized writes present; "
              << other[2] << " forged, " << other[3] << " malformed and " << other[1] << " cover requests left no trace"
              << (bad ? "; " + std::to_string(bad) + " PROBLEM(S)" : "; no other entry changed") << std::endl;
    std::cout << (bad ? "CHECK FAILED" : "CHECK OK") << std::endl;
    return bad ? 1 : 0;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "usage: ./parry_client <setup-requests|setup-finish|write-requests|check> [--dir run] ...\n"
                     "  setup-requests --writers 20 --cover 10\n"
                     "  write-requests [--count all] [--cover 5] [--bad 2] [--malformed 0] [--text hello]\n";
        return 2;
    }
    const std::string cmd = argv[1], dir = arg(argc, argv, "--dir", "run");
    const std::string pf = arg(argc, argv, "--params", file_exists(dir + "/params.txt") ? dir + "/params.txt" : "mpc-prf/params.txt");
    try {
        Params P = get_params(pf);
        Pedersen ped(P);
        if (cmd == "setup-requests")
            return setup_requests(dir, std::stoul(arg(argc, argv, "--writers", "20")), std::stoul(arg(argc, argv, "--cover", "10")));
        if (cmd == "setup-finish") return setup_finish(dir, P, ped);
        if (cmd == "write-requests")
            return write_requests(dir, std::stoul(arg(argc, argv, "--count", "1000000")), std::stoul(arg(argc, argv, "--cover", "5")),
                                  std::stoul(arg(argc, argv, "--bad", "2")), std::stoul(arg(argc, argv, "--malformed", "0")),
                                  arg(argc, argv, "--text", "hello"), P, ped);
        if (cmd == "check") return check(dir);
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << std::endl;
        return 1;
    }
    std::cerr << "unknown command " << cmd << std::endl;
    return 2;
}
