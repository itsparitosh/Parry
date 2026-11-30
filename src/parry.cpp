// parry.cpp: one Parry server. Either the experiment (src/bench.h, Remise's interface)
// or the phases one by one (init, prep, setup, write) with files in --dir. See README.md.
#include "bench.h"
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <thread>

using namespace parry;
using clk = std::chrono::steady_clock;

namespace {

struct Options {
    int me = -1;
    std::string cmd, dir = "run", host = "127.0.0.1", params;
    uint16_t port = 9200;
    unsigned deadline = 3600;     // seconds a server waits for the peer in one round
    uint32_t nw = 16, ns = 10, leafsize = 2;
    size_t indices = 0, writes = 0, dpfs = 0;
    bool publish = true, ns_set = false, fixed_base = true;
    BenchOptions bench;
    std::set<std::string> cheats;
};

[[noreturn]] void usage() {
    std::cerr <<
        "usage: ./parry <p0|p1> <log_nitems> <leafsize> <auth_frac> <num_requests> [batch_size] [--batch] [--check] [--detail] [--ns M]\n"
        "         [--semi-honest]   both servers trusted: no commitments, proofs, signatures or checks\n"
        "         [--writes W] [--dpfs K] [--indices A]   make W authorization / K DPF / A setup packages\n"
        "         in preprocessing (default: as many as the run needs)\n"
        "         --dpf-mode pre|online: make each write's DPF in preprocessing (pre, the default) or online in\n"
        "         the write phase (online, 2 rounds per level, as Remise's on-the-fly DPFs)\n"
        "         --dpf-mem MB: memory for making DPFs (default 512); more lets several DPFs share their\n"
        "         rounds (at 2^27 one DPF needs about 1.7 GB); both servers use the smaller of their two values\n"
        "         the experiment, as in Remise: D has 2^log_nitems entries of leafsize * 16 bytes,\n"
        "         a request is authorized with probability auth_frac (else unauthorized: rejected, as in Remise);\n"
        "         batch_size (default 64, as Remise): requests per epoch; --batch: all requests in one epoch\n"
        "   or: ./parry <p0|p1> <init|prep|setup|write> [options]      the full system, phase by phase\n"
        "  init   --nw N --ns M --leafsize B   D has 2^N entries of B * 16 bytes, SETUPDB 2^M locations\n"
        "  prep   --indices A        setup packages (one per writer that gets an index)\n"
        "         --writes W         authorization packages (one per write request, accepted or not)\n"
        "         --dpfs K           write packages (one per accepted write, incl. cover traffic: the random\n"
        "                            point c and, with --dpf-mode pre, its DPF; else the OTs to make it online)\n"
        "         --dpf-mode pre|online   (default pre)\n"
        "  setup                     setup phase: reads setup_req.s<b>, writes accessdb.bin\n"
        "  write  [--no-publish]     one write epoch: reads write_req.bin, writes bb.bin\n"
        "common:  --cores C (default: all)  --dir run  --host 127.0.0.1  --port 9200  --deadline S (default 3600)\n"
        "         --no-fixed-base: no precomputed tables for the proofs' ring-Pedersen commitments (slower, same results)\n"
        "         --params FILE (default: <dir>/params.txt, else mpc-prf/params.txt)  --cheat <point> (tests only)\n";
    std::exit(2);
}

Options parse(int argc, char** argv) {
    if (argc < 3) usage();
    Options o;
    const std::string r = argv[1];
    if (r == "p0") o.me = 0;
    else if (r == "p1") o.me = 1;
    else usage();
    o.cmd = argv[2];
    int i0 = 3;
    if (!o.cmd.empty() && std::isdigit(static_cast<unsigned char>(o.cmd[0]))) {   // Remise's form: four numbers
        if (argc < 6) usage();
        try {
            o.bench.log_nitems = static_cast<uint32_t>(std::stoul(argv[2]));
            o.bench.leafsize = static_cast<uint32_t>(std::stoul(argv[3]));
            o.bench.auth_frac = std::stod(argv[4]);
            o.bench.num_requests = std::stoul(argv[5]);
        } catch (const std::exception&) {
            std::cerr << "Invalid numeric argument\n";
            std::exit(1);
        }
        if (o.bench.auth_frac < 0.0 || o.bench.auth_frac > 1.0) { std::cerr << "authorized_fraction must be in [0,1]\n"; std::exit(1); }
        if (o.bench.num_requests == 0) { std::cerr << "num_requests must be > 0\n"; std::exit(1); }
        o.cmd = "bench";
        i0 = 6;
        if (argc > 6 && std::isdigit(static_cast<unsigned char>(argv[6][0]))) {   // Remise's optional batch_size
            try { o.bench.batch_size = std::stoul(argv[6]); } catch (const std::exception&) { std::cerr << "Invalid numeric argument\n"; std::exit(1); }
            if (o.bench.batch_size == 0) { std::cerr << "batch_size must be > 0\n"; std::exit(1); }
            i0 = 7;
        }
    } else if (o.cmd != "init" && o.cmd != "prep" && o.cmd != "setup" && o.cmd != "write") {
        usage();
    }
    for (int i = i0; i < argc; i++) {
        const std::string a = argv[i];
        auto val = [&]() -> std::string { if (i + 1 >= argc) usage(); return argv[++i]; };
        if (a == "--dir") o.dir = val();
        else if (a == "--host") o.host = val();
        else if (a == "--params") o.params = val();
        else if (a == "--deadline") o.deadline = static_cast<unsigned>(std::stoul(val()));
        else if (a == "--port") o.port = static_cast<uint16_t>(std::stoi(val()));
        else if (a == "--nw") o.nw = static_cast<uint32_t>(std::stoul(val()));
        else if (a == "--ns") { o.ns = static_cast<uint32_t>(std::stoul(val())); o.ns_set = true; }
        else if (a == "--leafsize") o.leafsize = static_cast<uint32_t>(std::stoul(val()));
        else if (a == "--batch") o.bench.batch = true;
        else if (a == "--check") o.bench.check = true;
        else if (a == "--detail") o.bench.detail = true;
        else if (a == "--semi-honest") o.bench.semi_honest = true;
        else if (a == "--indices") o.indices = std::stoul(val());
        else if (a == "--writes") o.writes = std::stoul(val());
        else if (a == "--dpfs") o.dpfs = std::stoul(val());
        else if (a == "--dpf-mem" || a == "--prep-mem") dpf_mem_budget() = size_t(std::max(1L, std::stol(val()))) << 20;
        else if (a == "--dpf-mode") {
            const std::string m = val();
            if (m == "pre") dpf_mode() = DpfMode::Pre;
            else if (m == "online") dpf_mode() = DpfMode::Online;
            else { std::cerr << "--dpf-mode must be pre or online\n"; std::exit(1); }
        }
        else if (a == "--cores" || a == "--core" || a == "--threads") num_threads() = static_cast<unsigned>(std::max(1, std::stoi(val())));
        else if (a == "--cheat") o.cheats.insert(val());
        else if (a == "--no-publish") o.publish = false;
        else if (a == "--no-fixed-base") { o.fixed_base = false; o.bench.fixed_base = false; }
        else {
            std::cerr << "unknown option: " << a << "\n";
            usage();
        }
    }
    if (o.bench.semi_honest && o.cmd != "bench") {
        std::cerr << "--semi-honest is for the experiment only (./parry p0 <log_nitems> <leafsize> <auth_frac> <num_requests> ...)\n";
        std::exit(1);
    }
    o.bench.dir = o.dir;
    o.bench.writes = o.writes;
    o.bench.dpfs = o.dpfs;
    o.bench.indices = o.indices;
    if (o.ns_set) o.bench.ns = o.ns;
    if (o.params.empty()) o.params = file_exists(o.dir + "/params.txt") ? o.dir + "/params.txt" : "mpc-prf/params.txt";
    return o;
}

std::string kib(uint64_t b) {
    std::ostringstream s;
    s << std::fixed << std::setprecision(1);
    if (b < (uint64_t(1) << 20)) s << b / 1024.0 << " KiB";
    else s << b / 1048576.0 << " MiB";
    return s.str();
}

// ---- the report: one line per step, total and per item ----
struct Report {
    std::string title, unit;
    size_t items = 1;
    std::vector<std::pair<std::string, double>> lines;   // name, seconds ("" = rule)
    void add(const std::string& name, double s) { lines.push_back({name, s}); }
    void print(int me) const {
        const std::string rule(88, '-');
        std::cout << "\n[S" << me << "] " << title << ", " << num_threads() << " core(s)\n" << rule << "\n"
                  << std::left << std::setw(56) << "" << std::right << std::setw(12) << "total (ms)" << std::setw(20)
                  << ("per " + unit + " (ms)") << "\n";
        for (const auto& [name, s] : lines) {
            const bool total = name.find("TOTAL") != std::string::npos;
            const double ms = s * 1000;
            std::cout << std::left << std::setw(56) << ((total ? "" : "  ") + name) << std::right << std::fixed
                      << std::setprecision(1) << std::setw(12) << ms << std::setw(20) << ms / static_cast<double>(std::max<size_t>(1, items))
                      << "\n";
        }
        std::cout << rule << "\nWall-clock time on this server, with all its cores working; per " << unit << " = total / "
                  << items << ".\n";
    }
};

// The rows of one preprocessing batch of mpc-prf (prep/mta.h).
void mta_rows(Report& R, const PrepStats& ps) {
    R.add("MtA: Paillier encrypt, E', decrypt", ps.get(Op::MtA));
    R.add("Beaver triple, mask, zeta: local values", ps.get(Op::TripleLocal) + ps.get(Op::MaskLocal));
    R.add("Pedersen commitments (make, check in G)", ps.get(Op::Commit));
    R.add("proof pi^enc  (make + check)", ps.get(Op::ProofEnc));
    R.add("proof pi^aff  (make + check)", ps.get(Op::ProofAff));
    R.add("proof pi^dec  (make + check)", ps.get(Op::ProofDec));
    R.add("proof pi^prod (make + check)", ps.get(Op::ProofProd));
    R.add("proof pi^pow  (make + check)", ps.get(Op::ProofPow));
    R.add("proof of knowledge, zeta (make + check)", ps.get(Op::ProofPok));
    R.add("network: 3 rounds, incl. waiting for the peer", ps.get(Op::Network));
}

std::string db_path(const std::string& dir, int b) { return dir + "/s" + std::to_string(b) + ".db"; }

// My XOR share of D on disk: n blocks of 16 bytes, written and read straight from memory (at
// 2^27 entries of 32 bytes the share is 4 GiB). Written to a temporary file first, then
// renamed, as save_file does.
void save_db(const std::string& dir, int b, const std::vector<block>& share) {
    const std::string path = db_path(dir, b), tmp = path + ".tmp";
    {
        std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
        if (!f) throw std::runtime_error("cannot write " + path);
        f.write(reinterpret_cast<const char*>(share.data()), static_cast<std::streamsize>(share.size() * sizeof(block)));
        if (!f) throw std::runtime_error("write failed: " + path);
    }
    if (std::rename(tmp.c_str(), path.c_str()) != 0) throw std::runtime_error("cannot rename " + tmp);
}
std::vector<block> load_db(const std::string& dir, int b, size_t n) {
    std::ifstream f(db_path(dir, b), std::ios::binary | std::ios::ate);
    if (!f) throw std::runtime_error("cannot open " + db_path(dir, b));
    if (static_cast<uint64_t>(f.tellg()) != n * sizeof(block)) throw std::runtime_error("database share has the wrong size");
    f.seekg(0);
    std::vector<block> db(n);
    if (n && !f.read(reinterpret_cast<char*>(db.data()), static_cast<std::streamsize>(n * sizeof(block))))
        throw std::runtime_error("cannot read the database share");
    return db;
}

}  // namespace

int main(int argc, char** argv) {
    Options o = parse(argc, argv);
    const std::string tag = "[S" + std::to_string(o.me) + "] ";
    std::system(("mkdir -p '" + o.dir + "'").c_str());
    Params P = get_params(o.params);

    const std::string log_file = o.dir + "/s" + std::to_string(o.me) + "." + o.cmd + ".log";
    Channel ch;
    Party c(o.me, P);
    c.adv.points = o.cheats;
    if (o.cmd == "prep" || o.cmd == "bench") bp_gens(P, 512);   // public generators of pi^pow (hashed to the curve, not timed)
    ServerState st;
    BoardState bs;
    if (o.cmd != "init" && o.cmd != "bench") {
        if (!file_exists(state_path(o.dir, o.me)) || !file_exists(board_path(o.dir, o.me))) {
            std::cerr << tag << "no state: run init first" << std::endl;
            return 2;
        }
        st = load_state(o.dir, o.me);
        bs = load_board(o.dir, o.me);
        install(c, st);
        if (o.cmd == "prep" && o.fixed_base) {   // the proofs commit with the other server's s, t: tables once
            const auto tf = clk::now();
            enable_fast_proofs(c);
            bp_gens(c.P, 512);   // the Bulletproof generators and their tables
            std::cout << tag << "fixed-base tables for the proofs: "
                      << static_cast<long>(secs_since(tf) * 1000) << " ms (once per process)" << std::endl;
        }
    }
    std::cout << tag << o.cmd << ", " << num_threads() << " core(s), "
              << (o.me == 0 ? "listening on port " + std::to_string(o.port) : "connecting to " + o.host + ":" + std::to_string(o.port))
              << std::endl;
    try {   // S1 retries until S0 is up; both give up after --deadline seconds
        ch = o.me == 0 ? Channel::listen_on(o.port, o.deadline) : Channel::connect_to(o.host, o.port, o.deadline);
    } catch (const std::exception& e) {
        std::cerr << tag << e.what() << " (waited " << o.deadline << " s; is the other server running, with the same --port"
                  << (o.me == 1 ? " and --host" : "") << "?)" << std::endl;
        return 4;
    }
    ch.set_deadline(o.deadline);
    c.ch = &ch;
    c.log.set_file(log_file);
    const auto t_start = clk::now();
    try {
        if (o.cmd == "bench") {
            const int rc = run_bench(c, o.bench);
            std::cout << tag << "total " << std::fixed << std::setprecision(2) << secs_since(t_start) << " s (incl. keys, offline, setup)"
                      << std::endl;
            return rc;
        }
        if (o.cmd == "init") {
            InitStats is;
            st = run_init(c, &is);                    // mpc-prf: keys, Paillier proofs, PRF key
            auto t = clk::now();
            bs = run_board_init(c, o.nw, o.ns, o.leafsize);   // sizes and keys in E
            const double t_board = secs_since(t);
            save_state(o.dir, st);
            save_board(o.dir, o.me, bs);
            save_servers_pub(o.dir, st, bs);
            save_db(o.dir, o.me, std::vector<block>((size_t(1) << bs.nw) * bs.leafsize, _mm_setzero_si128()));
            std::cout << tag << "keys created, Paillier keys proven, PRF key registered, keys in E posted. D: 2^" << bs.nw
                      << " entries of " << 16 * bs.leafsize << " bytes (XOR-shared), SETUPDB: 2^" << bs.ns << " locations." << std::endl;
            Report R{"INIT (once per system)", "init", 1, {}};
            R.add("Paillier key (two safe primes), ring-Pedersen", is.keygen);
            R.add("make and check pi^prm, pi^mod, pi^fac", is.prove_prm_mod + is.check_prm_mod + is.prove_fac + is.check_fac);
            R.add("PRF key share + proof of knowledge (1 round)", is.key_reg);
            R.add("network: 2 rounds, incl. waiting for the peer", is.network);
            R.add("key in E + Schnorr proof (1 round)", t_board);
            R.add("INIT TOTAL", secs_since(t_start));
            R.print(o.me);
        } else {
            c.start_session(o.cmd);
            if (c.cheat("silent")) {   // test hook: a server that stops sending (it is blamed at the deadline)
                std::this_thread::sleep_for(std::chrono::seconds(o.deadline + 5));
                return 5;
            }
            PrepStore prep{load_prep(o.dir, o.me), o.dir, o.me};
            if (o.cmd == "prep") {
                // New packages are added to the unused ones from earlier prep runs (used ones are dropped).
                // Both servers do the same, so their package lists stay aligned.
                Prep& p = prep.p;
                p.sp.erase(p.sp.begin(), p.sp.begin() + static_cast<long>(p.sp_next));
                p.ap.erase(p.ap.begin(), p.ap.begin() + static_cast<long>(p.ap_next));
                p.dp.erase(p.dp.begin(), p.dp.begin() + static_cast<long>(p.dp_next));
                p.sp_next = p.ap_next = p.dp_next = 0;
                if (!p.dp.empty() && p.B != bs.leafsize) throw std::runtime_error("prep file: write packages for another entry size");
                p.B = bs.leafsize;
                auto ul = [](size_t x) { return mpz_class(static_cast<unsigned long>(x)); };
                size_t ready = 0;
                for (const DpfPackage& x : p.dp) ready += x.ready;
                const bool pre = dpf_mode() == DpfMode::Pre;
                Round agree = c.post1("prep.unused", {ul(p.sp.size()), ul(p.ap.size()), ul(p.dp.size()), ul(ready), ul(o.indices),
                                                      ul(o.writes), ul(o.dpfs), ul(pre ? 1 : 0)});
                const std::vector<mpz_class>& pv = c.peer_values(agree);
                const std::vector<mpz_class>& mv = c.my_values(agree);
                if (pv.size() != 8 || pv[0] != mv[0] || pv[1] != mv[1] || pv[2] != mv[2] || pv[3] != mv[3])
                    throw std::runtime_error("the two servers have different unused packages (prep files out of sync)");
                if (pv[4] != mv[4] || pv[5] != mv[5] || pv[6] != mv[6] || pv[7] != mv[7])
                    throw std::runtime_error("the two servers were started with different options: S" + std::to_string(o.me) + " has --indices " +
                                             mv[4].get_str() + " --writes " + mv[5].get_str() + " --dpfs " + mv[6].get_str() + " --dpf-mode " +
                                             (mv[7] == 1 ? "pre" : "online") + ", S" + std::to_string(1 - o.me) + " has --indices " +
                                             pv[4].get_str() + " --writes " + pv[5].get_str() + " --dpfs " + pv[6].get_str() + " --dpf-mode " +
                                             (pv[7] == 1 ? "pre" : "online") + ". Start both with the same options.");
                if (pre && o.dpfs) agree_dpf_memory(c);   // the DPFs are made now: both must group them alike
                PrepStats s1, s2;
                DpfStats ds;
                auto t = clk::now();
                std::vector<SetupPackage> sp = gen_setup_packages_chunked(c, o.indices, &s1);
                const double t_sp = secs_since(t);
                t = clk::now();
                std::vector<AuthPackage> ap = gen_auth_packages_chunked(c, o.writes, &s2);
                const double t_ap = secs_since(t);
                t = clk::now();
                std::vector<DpfPackage> dp = gen_dpf_packages_chunked(c, o.dpfs, bs.nw, bs.leafsize, dpf_mode(), &ds);
                const double t_dp = secs_since(t);
                for (SetupPackage& x : sp) p.sp.push_back(std::move(x));
                for (AuthPackage& x : ap) p.ap.push_back(std::move(x));
                for (DpfPackage& x : dp) p.dp.push_back(std::move(x));
                save_prep(o.dir, o.me, p);
                std::cout << tag << "preprocessing done; unused packages now: " << p.sp.size() << " setup, " << p.ap.size()
                          << " authorization, " << p.dp.size() << " write" << std::endl;
                if (o.indices) {
                    Report R{"OFFLINE: " + std::to_string(o.indices) + " setup package(s) (setup mask + triple, 3 MtA runs each)",
                             "package", o.indices, {}};
                    mta_rows(R, s1);
                    R.add("rest: build/read round records, assemble", t_sp - s1.total());
                    R.add("SETUP PACKAGES TOTAL", t_sp);
                    R.print(o.me);
                }
                if (o.writes) {
                    Report R{"OFFLINE: " + std::to_string(o.writes) + " authorization package(s) (write mask, zeta, 3 triples, 8 MtA runs)",
                             "package", o.writes, {}};
                    mta_rows(R, s2);
                    R.add("rest: build/read round records, assemble", t_ap - s2.total());
                    R.add("AUTHORIZATION PACKAGES TOTAL", t_ap);
                    R.print(o.me);
                }
                if (o.dpfs) {
                    Report R{"OFFLINE: " + std::to_string(o.dpfs) + " write package(s) (point c, mu" +
                                 (pre ? "; the DPF over 2^" + std::to_string(bs.nw) + " and its fcw)" : "; OTs to make the DPF online)"),
                             "package", o.dpfs, {}};
                    R.add("DPF: random OTs and c in F_p (3 rounds)", ds.gen);
                    R.add("commit to c, mu (1 round)", ds.commit);
                    if (pre) R.add("DPF: make it jointly (2 rounds per level) + my fcw", ds.dpf);
                    R.add("rest: assemble", t_dp - ds.gen - ds.commit - ds.dpf);
                    R.add("WRITE PACKAGES TOTAL", t_dp);
                    R.print(o.me);
                }
            } else if (o.cmd == "setup") {
                const std::vector<SetupShareIn> reqs = load_setup_shares(o.dir + "/setup_req.s" + std::to_string(o.me));
                SetupResult r = run_setup(c, st, bs, prep, reqs);
                save_board(o.dir, o.me, bs);
                save_accessdb(o.dir + "/accessdb.bin", c.log.session(), bs.ns, r.access);
                std::cout << tag << "setup done: " << r.requests << " registrations (" << r.malformed << " malformed), "
                          << r.valid_keys << " valid keys, " << r.assigned << " indices given out"
                          << (r.unserved ? ", " + std::to_string(r.unserved) + " NOT served (too few packages or indices)" : "")
                          << std::endl;
                Report R{"SETUP: " + std::to_string(r.assigned) + " index(es) given out", "index", r.assigned, {}};
                R.add("stage 1: evaluate the writers' DPF keys", r.t_write);
                R.add("stage 2: open SETUPDB (hash, then share), ASSIGN", r.t_open);
                R.add("stage 2: MPC-PRF, delivery mode (1 round)", r.t_prf);
                R.add("stage 3: encrypt to the writers, post ACCESSDB", r.t_deliver);
                R.add("SETUP TOTAL", r.t_write + r.t_open + r.t_prf + r.t_deliver);
                R.print(o.me);
            } else if (o.cmd == "write") {
                const std::vector<std::vector<mpz_class>> reqs = decode_requests(load_file(o.dir + "/write_req.bin"));
                std::vector<block> db = load_db(o.dir, o.me, (size_t(1) << bs.nw) * bs.leafsize);
                agree_dpf_memory(c);   // how many DPFs are made together online
                WriteResult r = run_write(c, st, bs, prep, reqs, db);   // on an exception db is dropped, the file stays as it was
                if (o.publish) {
                    auto t = clk::now();
                    std::vector<block> bb = publish_bb(c, db);
                    r.t_publish = secs_since(t);
                    save_bb(o.dir + "/bb.bin", r.epoch, bs.leafsize, bb);
                }
                save_db(o.dir, o.me, db);
                save_board(o.dir, o.me, bs);   // (run_write already moved the epoch on)
                std::cout << tag << "epoch " << r.epoch << " done: " << reqs.size() << " requests, " << r.accepted
                          << " accepted, " << r.rejected << " rejected, " << r.dropped << " dropped (" << r.complaints
                          << " complaint(s), all upheld)" << std::endl;
                Report R{"WRITE: epoch " + std::to_string(r.epoch) + ", " + std::to_string(reqs.size()) + " request(s)", "request",
                         reqs.size(), {}};
                R.add("audit: requests, complaints + PRF, check (5 rounds)", r.t_audit);
                R.add("eval: make the DPFs that are not preprocessed (2 rounds/level)", r.t_eval);
                R.add("write: shift and correction word (1 round)", r.t_wround);
                R.add("write: update my share of D (expands the DPF keys)", r.t_update);
                if (o.publish) R.add("publish D (hash, then share)", r.t_publish);
                R.add("WRITE TOTAL", r.t_audit + r.t_eval + r.t_write + r.t_publish);
                R.print(o.me);
            }
        }
    } catch (const Fault& e) {
        ch.send_abort(e.what());
        c.log.save(log_file);
        std::cerr << tag << "BLAME S" << e.server << ": " << e.what()
                  << (e.record >= 0 ? " (log record " + std::to_string(e.record) + ")" : "") << std::endl
                  << tag << "evidence saved in " << log_file << "; the phase is cancelled, D is not changed." << std::endl;
        return 3;
    } catch (const PeerGone& e) {
        const std::string msg = peer_gone_message(c, e, o.deadline);
        c.log.save(log_file);
        std::cerr << tag << msg << std::endl;
        return 4;
    } catch (const std::exception& e) {
        ch.send_abort(std::string("error: ") + e.what());
        std::cerr << tag << "error: " << e.what() << std::endl;
        return 1;
    }
    c.log.save(log_file);
    std::cout << tag << "total " << std::fixed << std::setprecision(2) << secs_since(t_start) << " s, sent "
              << kib(ch.stats.bytes_sent) << ", received " << kib(ch.stats.bytes_recv) << ", " << ch.stats.messages
              << " rounds" << std::endl;
    return 0;
}
