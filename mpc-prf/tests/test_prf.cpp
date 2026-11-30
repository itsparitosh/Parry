// test_prf.cpp: unit tests of the MPC-PRF and everything below it. Cheating tests start
// one side with a --cheat point and check that the right server is blamed.
#include "harness.h"
#include "prf/mpc_prf.h"
#include <chrono>

using namespace parry;

static int g_pass = 0, g_fail = 0;

static void check(bool ok, const std::string& name, const std::string& detail = "") {
    if (ok) { g_pass++; std::cout << "  PASS  " << name << std::endl; }
    else { g_fail++; std::cout << "  FAIL  " << name << (detail.empty() ? "" : "   [" + detail + "]") << std::endl; }
}
static std::string both(const Outcome& o) { return o.s[0].substr(0, 90) + " | " + o.s[1].substr(0, 90); }
static bool blames(const std::string& s, int b) { return s.rfind("BLAME S" + std::to_string(b), 0) == 0; }

int main() {
    Params P = get_params("params.txt");
    const std::string dir = "tests/keys";
    std::system(("mkdir -p " + dir).c_str());
    bp_gens(P, 512);   // before the tests fork, so both sides have them
    if (!file_exists(dir + "/s0.state") || !file_exists(dir + "/s1.state")) {
        Outcome o = two_party(P, dir, nullptr, -1, {}, true);
        if (!o.ok()) { std::cout << "creating test keys failed: " << both(o) << std::endl; return 1; }
    }
    Pedersen ped(P);

    std::cout << "== init: proofs about the Paillier keys ==" << std::endl;
    {
        const std::string d2 = "tests/keys_tmp";
        std::system(("rm -rf " + d2 + " && mkdir -p " + d2).c_str());
        Outcome o = two_party(P, d2, nullptr, 0, {"init.fac"}, true);
        check(blames(o.s[1], 0), "init: a bad pi^fac by S0 is blamed by S1", both(o));
        std::system(("rm -rf " + d2).c_str());
        // the proofs themselves, on the keys made above
        ServerState s0 = load_state(dir, 0);
        PaillierKey k = PaillierKey::from_primes(s0.pal_P, s0.pal_Q);
        RingPedersenSecret rps = ring_pedersen_from(k);
        RingPedersen other{s0.pal_N[1], s0.rp_s[1], s0.rp_t[1]};
        ZkSizes Z(P);
        std::vector<mpz_class> pm = prove_prm(rps, "t", 0), md = prove_mod(k, "t", 0), fc = prove_fac(Z, k, other, "t", 0);
        bool good = verify_prm(rps.pub, pm, "t", 0, kPaillierBits) && verify_mod(k.pub.N, md, "t", 0) &&
                    verify_fac(Z, k.pub.N, other, fc, "t", 0);
        bool ctx_bound = !verify_mod(k.pub.N, md, "u", 0) && !verify_prm(rps.pub, pm, "t", 1, kPaillierBits);
        // a proof made for N must not pass for another modulus
        mpz_class Nbad = k.pub.N + 2;
        bool rejects = !verify_mod(Nbad, md, "t", 0) && !verify_fac(Z, Nbad, other, fc, "t", 0);
        std::vector<mpz_class> fc2 = fc;
        fc2[6] = zz(unzz(fc2[6]) + 1);
        check(good && ctx_bound && rejects && !verify_fac(Z, k.pub.N, other, fc2, "t", 0),
              "pi^prm, pi^mod, pi^fac: accept honest, reject wrong modulus, context or response");
        // The fast verifier (CRT + trapdoor) must give exactly the slow results.
        RpVerifier rv{rps.pub, rps.lam, &k};
        bool fast_ok = true;
        for (int i = 0; i < 20 && fast_ok; i++) {
            mpz_class x = rand_signed(pow2k(2000)), m = rand_signed(pow2k(3500)), base = k.pub.rand_r();
            mpz_class e = rand_signed(pow2k(800)), b2 = k.pub.rand_r() * k.pub.rand_r() % k.pub.N2;
            fast_ok = rv.commit(x, m) == rp_commit(rps.pub, x, m) && rv.pow(base, e) == powm(base, e, k.pub.N) &&
                      k.pow_mod_n2(b2, e) == powm(b2, e, k.pub.N2);
        }
        check(fast_ok, "CRT verifier gives exactly the same values as the plain computation");
        // Fixed-base tables (crypto/fixedbase.h): exactly mpz_powm, for exponents of every size up
        // to the table's (negative ones, 0, digits 0 and 255, the largest that fits) and beyond it
        // (then mpz_powm); then rp_commit with the tables = the plain s^x t^m. The proofs below run
        // with the tables in place.
        {
            bool fb_ok = true;
            const mpz_class m = k.pub.N, b = k.pub.rand_r();
            ModFixedBase tb(b, m, 1000);
            fb_ok = fb_ok && tb.max_bits() == 1000;
            std::vector<mpz_class> es = {0, 1, 255, 256, (mpz_class(1) << 1000) - 1, (mpz_class(1) << 999) + 255};
            for (int i = 0; i < 30; i++) es.push_back(rand_below(pow2k(1 + 33 * i)));
            for (const mpz_class& e : es) {
                mpz_class r1, r2;
                mpz_powm(r1.get_mpz_t(), b.get_mpz_t(), e.get_mpz_t(), m.get_mpz_t());
                fb_ok = fb_ok && tb.pow(e, r2) && r1 == r2;
            }
            mpz_class untouched = 7;
            fb_ok = fb_ok && !tb.pow(mpz_class(1) << 1000, untouched) && !tb.pow(-1, untouched) && untouched == 7;
            std::vector<std::pair<mpz_class, mpz_class>> xm;
            for (int i = 0; i < 12; i++) xm.push_back({rand_signed(pow2k(40 * i * i)), rand_signed(pow2k(5100))});
            xm.push_back({0, 0});
            xm.push_back({rand_signed(pow2k(6000)), rand_signed(pow2k(5119))});   // x does not fit: mpz_powm for it
            std::vector<mpz_class> ref;
            for (const auto& [x, mm] : xm) ref.push_back(powm(rps.pub.s, x, rps.pub.N) * powm(rps.pub.t, mm, rps.pub.N) % rps.pub.N);
            enable_fast_rp(rps.pub);
            fb_ok = fb_ok && ModTableRegistry::get().find(rps.pub.s, rps.pub.N) && ModTableRegistry::get().find(rps.pub.t, rps.pub.N);
            for (size_t i = 0; i < xm.size(); i++) fb_ok = fb_ok && rp_commit(rps.pub, xm[i].first, xm[i].second) == ref[i];
            // the CRT verifier and the N-th root with tables for t mod P, Q: the same values
            std::vector<std::array<mpz_class, 3>> vref;
            for (int i = 0; i < 10; i++) {
                const mpz_class x = rand_signed(pow2k(2000)), mm = rand_signed(pow2k(3500)), y = k.pub.rand_r();
                vref.push_back({x, mm, y});
            }
            std::vector<mpz_class> before;
            for (const auto& v : vref) before.push_back(rv.commit(v[0], v[1]));
            k.enable_fixed_base(rps.pub.t);
            for (size_t i = 0; i < vref.size(); i++) {
                fb_ok = fb_ok && rv.commit(vref[i][0], vref[i][1]) == before[i];
                const mpz_class r = k.nth_root(vref[i][2]);   // r^N = y mod N
                mpz_class rn;
                mpz_powm(rn.get_mpz_t(), r.get_mpz_t(), k.pub.N.get_mpz_t(), k.pub.N.get_mpz_t());
                fb_ok = fb_ok && rn == vref[i][2];
                const mpz_class m0 = P.F.rand(), eta = k.pub.rand_r();
                fb_ok = fb_ok && k.randomness(k.pub.enc(m0, eta), m0) == eta;
            }
            check(fb_ok, "fixed-base tables: exactly mpz_powm (all exponent sizes, too large ones refused); rp_commit and the CRT "
                         "verifier with tables, N-th roots and Paillier randomness by the CRT: the same values");
        }
        // pi^enc, pi^aff and pi^dec directly. In real runs the verifier is the other server;
        // here one key plays both roles, which is enough to test the algebra and the bounds.
        mpz_class a = P.F.rand(), rho = P.F.rand(), C = ped.commit(a, rho), eta = k.pub.rand_r();
        mpz_class E = k.enc(a, eta);
        EncProof pe = prove_enc(Z, ped, P.F, k, rps.pub, E, C, a, eta, rho, Z.ell, "t", 0);
        bool enc_ok = verify_enc(Z, ped, P.F, k.pub, rv, E, C, pe, Z.ell, "t", 0);
        mpz_class abig = a + P.p() * pow2k(Z.ell + Z.slack);
        mpz_class Ebig = k.enc(abig, eta);
        EncProof pb = prove_enc(Z, ped, P.F, k, rps.pub, Ebig, C, abig, eta, rho, Z.ell, "t", 0);
        bool enc_big = !verify_enc(Z, ped, P.F, k.pub, rv, Ebig, C, pb, Z.ell, "t", 0);
        check(enc_ok && enc_big && !verify_enc(Z, ped, P.F, k.pub, rv, E, ped.commit(a + 1, rho), pe, Z.ell, "t", 0) &&
                  !verify_enc(Z, ped, P.F, k.pub, rv, E, C, pe, Z.ell, "t", 1),
              "pi^enc: accepts honest, rejects too large plaintext, wrong commitment, wrong prover");
        mpz_class b = P.F.rand(), rb = P.F.rand(), Cb = ped.commit(b, rb);
        mpz_class nu = rand_below(pow2k(Z.nu)), rq = P.F.rand(), Cq = ped.commit(P.F.neg(nu), rq), xi = k.pub.rand_r();
        mpz_class Ep = k.pub.add(k.pub.scale(E, b), k.pub.enc(nu, xi));
        AffProof pa = prove_aff(Z, ped, P.F, k.pub, rps.pub, E, Ep, Cb, Cq, b, nu, xi, rb, rq, "t", 1);
        bool aff_ok = verify_aff(Z, ped, P.F, k, rv, E, Ep, Cb, Cq, pa, "t", 1);
        mpz_class chi = k.dec_signed(Ep);
        bool sum_ok = P.F.add(P.F.mod(chi), P.F.neg(nu)) == P.F.mul(a, b);
        bool aff_bad = !verify_aff(Z, ped, P.F, k, rv, E, Ep, Cb, ped.commit(P.F.neg(nu + 1), rq), pa, "t", 1);
        check(aff_ok && sum_ok && aff_bad, "pi^aff: accepts honest, rejects wrong output commitment; q_A + q_B = a b");
        // pi^dec: Com(chi mod p) with the true chi passes; a different integer with the same
        // ciphertext (chi + N) or a wrong commitment does not; a pi^enc is not a pi^dec.
        mpz_class rqa = P.F.rand(), CqA = ped.commit(P.F.mod(chi), rqa);
        EncProof pd = prove_dec(Z, ped, P.F, k, rps.pub, Ep, CqA, chi, rqa, "t", 0);
        bool dec_ok = verify_dec(Z, ped, P.F, k.pub, rv, Ep, CqA, pd, "t", 0);
        mpz_class chi2 = chi + k.pub.N, Cq2 = ped.commit(P.F.mod(chi2), rqa);
        EncProof pd2 = prove_enc(Z, ped, P.F, k, rps.pub, Ep, Cq2, chi2, k.randomness(Ep, chi % k.pub.N), rqa, Z.chi, "t.dec", 0);
        bool dec_wrap = !verify_dec(Z, ped, P.F, k.pub, rv, Ep, Cq2, pd2, "t", 0);
        bool dec_wrongC = !verify_dec(Z, ped, P.F, k.pub, rv, Ep, ped.commit(P.F.mod(chi + 1), rqa), pd, "t", 0);
        EncProof pe2 = prove_enc(Z, ped, P.F, k, rps.pub, Ep, CqA, chi, k.randomness(Ep, chi % k.pub.N), rqa, Z.chi, "t", 0);
        bool not_enc = !verify_dec(Z, ped, P.F, k.pub, rv, Ep, CqA, pe2, "t", 0);
        check(dec_ok && dec_wrap && dec_wrongC && not_enc && mta_modulus_ok(Z, k.pub.N),
              "pi^dec: accepts the true decryption, rejects chi + N, a wrong commitment and a relabelled pi^enc");
        // Every single field of a valid proof, changed by one, must make it fail.
        bool enc_tamper = true, aff_tamper = true;
        std::vector<mpz_class> fe = flatten(pe), fa = flatten(pa);
        for (size_t j = 0; j < fe.size(); j++) {
            std::vector<mpz_class> t = fe;
            t[j] += 1;
            EncProof q;
            enc_tamper = enc_tamper && (!parse_enc(t, 0, q) || !verify_enc(Z, ped, P.F, k.pub, rv, E, C, q, Z.ell, "t", 0));
        }
        for (size_t j = 0; j < fa.size(); j++) {
            std::vector<mpz_class> t = fa;
            t[j] += 1;
            AffProof q;
            aff_tamper = aff_tamper && (!parse_aff(t, 0, q) || !verify_aff(Z, ped, P.F, k, rv, E, Ep, Cb, Cq, q, "t", 1));
        }
        check(enc_tamper && aff_tamper, "pi^enc, pi^aff: changing any one of the 6 / 10 proof values makes the proof fail");
        // A dishonest B with nu just over the bound of pi^aff, or b just over its bound, is rejected.
        mpz_class nu_big = pow2k(Z.nu + Z.slack) + 1, b_big = b + P.p() * pow2k(Z.ell + Z.slack);
        mpz_class Ep2 = k.pub.add(k.pub.scale(E, b), k.pub.enc(nu_big, xi)), Cq2b = ped.commit(P.F.neg(nu_big), rq);
        AffProof pa2 = prove_aff(Z, ped, P.F, k.pub, rps.pub, E, Ep2, Cb, Cq2b, b, nu_big, xi, rb, rq, "t", 1);
        mpz_class Ep3 = k.pub.add(k.pub.scale(E, b_big), k.pub.enc(nu, xi));
        AffProof pa3 = prove_aff(Z, ped, P.F, k.pub, rps.pub, E, Ep3, Cb, Cq, b_big, nu, xi, rb, rq, "t", 1);
        check(!verify_aff(Z, ped, P.F, k, rv, E, Ep2, Cb, Cq2b, pa2, "t", 1) && !verify_aff(Z, ped, P.F, k, rv, E, Ep3, Cb, Cq, pa3, "t", 1),
              "pi^aff: a mask nu or an input b beyond the proven range is rejected");
    }

    std::cout << "== soundness: tampered or false Sigma proofs are rejected ==" << std::endl;
    {
        Party pc(0, P);   // parameters only, no network
        const Field& F = P.F;
        // product proof
        mpz_class a = F.rand(), b = F.rand(), ra = F.rand(), rb = F.rand(), rc = F.rand();
        mpz_class A = ped.commit(a, ra), B = ped.commit(b, rb), Cc = ped.commit(F.mul(a, b), rc);
        ProductProof pp = prove_product(pc, "t", 0, A, B, Cc, a, ra, F.sub(rc, F.mul(a, rb)));
        bool prod_ok = verify_product(pc, "t", 0, A, B, Cc, pp);
        mpz_class Cw = ped.commit(F.add(F.mul(a, b), 1), rc);
        ProductProof pw_ = prove_product(pc, "t", 0, A, B, Cw, a, ra, F.sub(rc, F.mul(a, rb)));
        bool prod_false = !verify_product(pc, "t", 0, A, B, Cw, pw_);
        bool prod_tamper = true;
        for (mpz_class ProductProof::*f : {&ProductProof::T1, &ProductProof::T2, &ProductProof::za, &ProductProof::zr, &ProductProof::zs}) {
            ProductProof q = pp;
            q.*f = f == &ProductProof::T1 || f == &ProductProof::T2 ? ped.mul(q.*f, P.g) : (q.*f + 1) % P.p();
            prod_tamper = prod_tamper && !verify_product(pc, "t", 0, A, B, Cc, q);
        }
        check(prod_ok && prod_false && prod_tamper && !verify_product(pc, "u", 0, A, B, Cc, pp) && !verify_product(pc, "t", 1, A, B, Cc, pp),
              "pi^prod: accepts a true product; rejects a false one, any changed value, another context or prover");
        // encodings that are not points of G (curve.h): x with no y on the curve, x + q
        // instead of x, a wrong prefix byte, 0
        mpz_class off_curve, non_canonical;
        {
            const mpz_class pre2 = mpz_class(2) << (8 * 48);   // prefix 0x02, then 48 bytes of x
            for (mpz_class x = 1;; x++) {
                const mpz_class rhs = (x * x * x + P.b) % P.q;
                const bool sq = mpz_legendre(rhs.get_mpz_t(), P.q.get_mpz_t()) == 1;
                if (!sq && off_curve == 0) off_curve = pre2 + x;
                if (sq && non_canonical == 0 && ped.in_group(pre2 + x)) non_canonical = pre2 + x + P.q;
                if (off_curve != 0 && non_canonical != 0) break;
            }
        }
        // power proof (Bulletproof) for e = d (and e = 2^128, the setup mask), with the product proof n * t = 1 of a write mask
        mpz_class m = F.rand_nonzero(), rm = F.rand(), t = F.pow(m, P.d), rt = F.rand(), nn = F.inv(t), rn = F.rand();
        mpz_class Cm = ped.commit(m, rm), Ct = ped.commit(t, rt), Cn = ped.commit(nn, rn);
        PowerProof pw = prove_power(pc, "pw", 0, P.d, Cm, m, rm, Ct, rt);
        ProductProof pr = prove_product(pc, "pr", 0, Cn, Ct, P.g, nn, rn, F.neg(F.mul(nn, rt)));
        const mpz_class e2 = mpz_class(1) << 128, t2 = F.pow(m, e2), Cs = ped.commit(t2, rt);
        const PowerProof p2 = prove_power(pc, "ps", 0, e2, Cm, m, rm, Cs, rt);
        bool pow_ok = verify_power(pc, "pw", 0, P.d, Cm, Ct, pw) &&
                      verify_power_and_product(pc, "pw", "pr", 0, P.d, Cm, Ct, pw, Cn, Ct, P.g, pr) &&
                      verify_power(pc, "ps", 0, e2, Cm, Cs, p2) &&
                      power_proof_len(P.d) == 31 && power_proof_len(e2) == 27 && flatten(pw).size() == 31;
        // the chain really computes x^e, for many exponents
        bool chain_ok = true;
        for (int k = 0; k < 300 && chain_ok; k++) {
            const mpz_class e = k < 3 ? (k == 0 ? P.d : k == 1 ? e2 : mpz_class(2)) : rand_below(mpz_class(1) << (2 + k % 300)) + 2;
            const std::vector<PowStep> ch = power_chain(e);
            std::vector<mpz_class> w = {mpz_class(3)};
            for (const PowStep& st : ch) {
                if (st.l >= w.size() || st.r >= w.size()) { chain_ok = false; break; }
                w.push_back(F.mul(w[st.l], w[st.r]));
            }
            chain_ok = chain_ok && w.back() == F.pow(3, e);
        }
        // the circuit accepts exactly the chain: small exponents end to end (1 to 64 gates, padding included)
        bool small_ok = true;
        for (unsigned long e : {2ul, 3ul, 5ul, 16ul, 17ul, 255ul, 65537ul, 0xFFFFFFFFul}) {
            const mpz_class te = F.pow(m, e), Ce = ped.commit(te, rt), Cw = ped.commit(F.add(te, 1), rt);
            small_ok = small_ok && verify_power(pc, "sm", 0, e, Cm, Ce, prove_power(pc, "sm", 0, e, Cm, m, rm, Ce, rt)) &&
                       !verify_power(pc, "sm", 0, e, Cm, Cw, prove_power(pc, "sm", 0, e, Cm, m, rm, Cw, rt));
        }
        // a false statement: Ct2 does not commit to m^d (the prover tries anyway)
        mpz_class Ct2 = ped.commit(F.add(t, 1), rt);
        PowerProof pw2 = prove_power(pc, "pw", 0, P.d, Cm, m, rm, Ct2, rt);
        bool pow_false = !verify_power(pc, "pw", 0, P.d, Cm, Ct2, pw2) &&
                         !verify_power_and_product(pc, "pw", "pr", 0, P.d, Cm, Ct2, pw2, Cn, Ct2, P.g, pr);
        // a wrong gate inside the chain (one multiplication off, the rest consistent)
        bool gate_false = true;
        {
            const std::vector<PowStep> ch = power_chain(P.d);
            const BpCircuit C = power_circuit(F, P.d);
            std::vector<mpz_class> w(ch.size() + 1), aL(C.n, 0), aR(C.n, 0), aO(C.n, 0);
            w[0] = m;
            for (size_t k = 0; k < ch.size(); k++) {
                aL[k] = w[ch[k].l]; aR[k] = w[ch[k].r];
                w[k + 1] = aO[k] = k == 100 ? F.add(F.mul(aL[k], aR[k]), 1) : F.mul(aL[k], aR[k]);
            }
            const mpz_class Cw = ped.commit(w.back(), rt);
            gate_false = !bp_verify(pc, "pw", 0, C, {Cm, Cw}, bp_prove(pc, "pw", 0, C, {Cm, Cw}, {rm, rt}, aL, aR, aO));
            aO[100] = F.mul(aL[100], aR[100]);   // gate right, but its output is not the next input
            gate_false = gate_false && !bp_verify(pc, "pw", 0, C, {Cm, Cw}, bp_prove(pc, "pw", 0, C, {Cm, Cw}, {rm, rt}, aL, aR, aO));
        }
        // batch verification: valid proofs (d and 2^128 together) pass; one false proof in a
        // batch makes it fail, and it is the only one that fails alone; tampering a value of a
        // proof inside a batch is caught too
        bool batch_ok = true;
        {
            auto batch = [&](const std::vector<std::tuple<std::string, mpz_class, mpz_class, PowerProof>>& v) {
                BpBatch all;
                for (const auto& [ctx, e, Cy, p] : v) {
                    BpBatch one;
                    if (!verify_power_add(pc, ctx, 0, e, Cm, Cy, p, F.rand_nonzero(), one)) return false;
                    all.merge(one, F);
                }
                return bp_batch_check(pc, all);
            };
            const std::vector<std::tuple<std::string, mpz_class, mpz_class, PowerProof>> good = {
                {"pw", P.d, Ct, pw}, {"ps", e2, Cs, p2}, {"pw", P.d, Ct, pw}};
            batch_ok = batch(good) && batch({}) && batch({good[1]});
            std::vector<std::tuple<std::string, mpz_class, mpz_class, PowerProof>> bad = good;
            bad.insert(bad.begin() + 1, {"pw", P.d, Ct2, pw2});
            batch_ok = batch_ok && !batch(bad) && !verify_power(pc, "pw", 0, P.d, Cm, Ct2, pw2);
            std::vector<std::tuple<std::string, mpz_class, mpz_class, PowerProof>> tam = good;
            PowerProof t2 = pw;
            t2.bp.taux = F.add(t2.bp.taux, 1);
            std::get<3>(tam[2]) = t2;
            batch_ok = batch_ok && !batch(tam);
            std::get<0>(tam[2]) = "other";   // a proof under another context
            std::get<3>(tam[2]) = pw;
            batch_ok = batch_ok && !batch(tam);
        }
        check(batch_ok, "pi^pow batch verification: valid proofs pass together; one false, tampered or moved proof fails the batch");
        // every value of the proof matters: change each of the 31 values in turn
        std::vector<mpz_class> rec = flatten(pw);
        rec.insert(rec.end(), {pr.T1, pr.T2, pr.za, pr.zr, pr.zs});
        bool tamper = true;
        for (size_t i = 0; i < 31 && tamper; i++) {
            std::vector<mpz_class> q = rec;
            const bool scalar = (i >= 8 && i < 11) || i >= 29;   // taux, mu, that, a, b
            q[i] = scalar ? F.add(q[i], 1) : ped.mul(q[i], P.g);
            PowerProof pq;
            ProductProof prq;
            tamper = parse_power_and_product(q, P.d, pq, prq) && !verify_power_and_product(pc, "pw", "pr", 0, P.d, Cm, Ct, pq, Cn, Ct, P.g, prq);
        }
        // non-canonical scalars and elements outside G are rejected (an order-2 element keeps every equation mod p)
        bool form = true;
        {
            PowerProof q = pw;
            q.bp.a += P.p();
            form = form && !verify_power(pc, "pw", 0, P.d, Cm, Ct, q);
            q = pw;
            q.bp.L[3] = off_curve;   // not a point of the curve
            form = form && !verify_power(pc, "pw", 0, P.d, Cm, Ct, q);
            q = pw;
            q.bp.T5 = 0;
            form = form && !verify_power(pc, "pw", 0, P.d, Cm, Ct, q);
            q = pw;
            q.bp.R.pop_back();
            form = form && !verify_power(pc, "pw", 0, P.d, Cm, Ct, q);
        }
        // Fiat-Shamir binds everything (no "Frozen Heart"): another context, prover, exponent or statement fails
        const bool bound = !verify_power(pc, "px", 0, P.d, Cm, Ct, pw) && !verify_power(pc, "pw", 1, P.d, Cm, Ct, pw) &&
                           !verify_power(pc, "pw", 0, P.d + 2, Cm, Ct, pw) && !verify_power(pc, "pw", 0, P.d, ped.mul(Cm, P.h), ped.mul(Ct, P.h), pw) &&
                           !verify_power(pc, "ps", 0, e2, Cm, Ct, p2);
        ProductProof prb = pr;
        prb.zs = (prb.zs + 1) % P.p();
        mpz_class nbad = ped.commit(F.add(nn, 1), rn);   // n * t != 1
        ProductProof prn = prove_product(pc, "pr", 0, nbad, Ct, P.g, F.add(nn, 1), rn, F.neg(F.mul(F.add(nn, 1), rt)));
        PowerProof back;
        ProductProof prback;
        const bool parse_ok = parse_power_and_product(rec, P.d, back, prback) && flatten(back) == flatten(pw) && prback.zs == pr.zs &&
                              power_chain(P.d).size() == 311 && !parse_power_and_product(std::vector<mpz_class>(rec.begin() + 1, rec.end()), P.d, back, prback);
        check(pow_ok && chain_ok && small_ok && pow_false && gate_false && tamper && form && bound && parse_ok &&
                  !verify_power_and_product(pc, "pw", "pr", 0, P.d, Cm, Ct, pw, Cn, Ct, P.g, prb) &&
                  !verify_power_and_product(pc, "pw", "pr", 0, P.d, Cm, Ct, pw, nbad, Ct, P.g, prn),
              "pi^pow (Bulletproof, 311 gates in 512): accepts m^d and m^(2^128) and small powers; rejects a wrong power, a wrong "
              "gate or wire, any changed value, values outside G or F_p, another context, prover, exponent or statement, n * t != 1");
        // values that are not points of G are rejected; the identity (1) and real points are accepted
        const mpz_class wrong_prefix = ped.commit(3, 4) + (mpz_class(2) << (8 * 48));   // 0x02 -> 0x04 or 0x03 -> 0x05
        bool bad_ok = true;
        for (const mpz_class& z : {off_curve, non_canonical, wrong_prefix, mpz_class(0), mpz_class(2), P.q})
            bad_ok = bad_ok && !ped.in_group(z) && !ped.all_in_group({ped.commit(1, 2), P.g, z, P.h});
        bool throws = false;
        try { ped.mul(off_curve, P.g); } catch (const std::invalid_argument&) { throws = true; }
        // a point of another curve (same field, b = 7) that is not on ours must not be taken for
        // one of ours, even after the other curve put it into the point cache
        {
            const Curve other(P.q, 7, P.p());
            for (int k = 0;; k++) {
                const mpz_class enc = other.hash_to_curve("other/" + std::to_string(k));
                const mpz_class x = enc % (mpz_class(1) << (8 * 48));
                const mpz_class rhs = (x * x * x + P.b) % P.q;
                if (mpz_legendre(rhs.get_mpz_t(), P.q.get_mpz_t()) == 1) continue;   // also on ours: try another
                bad_ok = bad_ok && other.decode(enc, other.point().get()) && !ped.in_group(enc);
                break;
            }
        }
        check(bad_ok && throws && ped.in_group(1) && ped.all_in_group({ped.commit(1, 2), P.g, Cm, P.h, mpz_class(1)}) &&
                  ped.commit(0, 0) == 1 && ped.mul(P.g, ped.inv(P.g)) == 1 && ped.in_group(non_canonical - P.q),
              "points: off the curve, x + q, a wrong prefix, 0, another curve's point are rejected (operations on them throw); identity = 1");
        // the group law: commitments add, scalar multiples, Shamir's trick and multi-exponentiation agree
        {
            const mpz_class a1 = F.rand(), r1 = F.rand(), a2 = F.rand(), r2 = F.rand(), k = F.rand();
            const mpz_class C1 = ped.commit(a1, r1), C2 = ped.commit(a2, r2);
            std::vector<mpz_class> bs, es;
            mpz_class sx = 0, sr = 0;
            for (int i = 0; i < 300; i++) {
                const mpz_class x = F.rand(), r = F.rand(), w = F.rand();
                bs.push_back(ped.commit(x, r)); es.push_back(w);
                sx += w * x; sr += w * r;
            }
            const bool law = ped.mul(C1, C2) == ped.commit(a1 + a2, r1 + r2) && ped.pow(C1, k) == ped.commit(a1 * k, r1 * k) &&
                             ped.pow2(C1, k, C2, a1) == ped.mul(ped.pow(C1, k), ped.pow(C2, a1)) &&
                             ped.pow(C1, P.p()) == 1 && ped.pow(C1, P.p() + 1) == C1 &&
                             ped.multi_pow(bs, es) == ped.commit(F.mod(sx), F.mod(sr)) &&
                             ped.multi_pow_seq({C1, C2}, {mpz_class(0), mpz_class(1)}) == C2;
            check(law, "the group law holds (add, multiple, pow2, multi-exponentiation of 300); g has order p");
        }
        {   // fastcurve.h gives exactly the OpenSSL results, on random and on special inputs
            const bool was = fast_curve_on();
            bool same = true, ran = false;
            auto cmp = [&](auto f) {
                set_fast_curve(true);
                const mpz_class a = f();
                ran = ran || fast_curve_on();
                set_fast_curve(false);
                const mpz_class b = f();
                same = same && a == b;
            };
            const auto gens = bp_gens(P, 64);   // these have precomputed multiples
            std::vector<mpz_class> pts = {mpz_class(1), P.g, P.h, ped.inv(P.g), gens->g[0], ped.inv(gens->g[1]), gens->u};
            for (int i = 0; i < 12; i++) pts.push_back(ped.g_pow(F.rand()));
            const std::vector<mpz_class> special = {0, 1, 2, P.p() - 1, P.p() - 2, (P.p() - 1) / 2, mpz_class(1) << 383};
            auto pick = [&](size_t i) { return pts[(i * 7 + 3) % pts.size()]; };
            for (size_t i = 0; i < 40; i++) {
                const mpz_class a = pick(i), b = pick(i + 1), x = i < special.size() ? special[i] % P.p() : F.rand(), y = F.rand();
                cmp([&] { return ped.g_pow(x); });
                cmp([&] { return ped.h_pow(y); });
                cmp([&] { return ped.commit(x, y); });
                cmp([&] { return ped.pow(a, x); });
                cmp([&] { return ped.mul(a, b); });
                cmp([&] { return ped.mul(a, a); });
                cmp([&] { return ped.mul(a, ped.inv(a)); });
                cmp([&] { return ped.pow2(a, x, b, y); });
                cmp([&] { return ped.pow2(a, x, a, F.neg(x)); });
            }
            // multi-exponentiations: generators and other points mixed, zero and special exponents,
            // repeated points, P and -P, many equal digits (one bucket gets everything)
            for (size_t n : {1, 2, 3, 17, 64, 65, 200, 700}) {
                for (int kind = 0; kind < 4; kind++) {
                    std::vector<mpz_class> bs, es;
                    for (size_t i = 0; i < n; i++) {
                        bs.push_back(i % 3 == 0 ? gens->g[i % 64] : i % 3 == 1 ? gens->h[(i * 5) % 64] : pick(i));
                        es.push_back(kind == 0 ? F.rand() : kind == 1 ? mpz_class(1) : kind == 2 ? special[i % special.size()] % P.p()
                                                                                         : mpz_class(i % 5));
                    }
                    if (n > 2 && kind == 3) { bs[1] = ped.inv(bs[0]); es[1] = es[0]; }   // cancels
                    cmp([&] { return ped.multi_pow(bs, es); });
                    cmp([&] { return ped.multi_pow_seq(bs, es); });
                    BudgetScope four(4);
                    cmp([&] { return ped.multi_pow(bs, es); });
                }
            }
            {
                const mpz_class x = F.rand();
                cmp([&] { return ped.multi_pow({gens->g[3], gens->g[3], P.g}, {x, P.p() - x, mpz_class(0)}); });
            }
            // a value that is not a point still throws
            bool throws = true;
            for (bool f : {true, false}) {
                set_fast_curve(f);
                try { ped.mul(P.g, mpz_class(5) << 384); throws = false; } catch (const std::invalid_argument&) {}
                try { ped.multi_pow({P.g, mpz_class(7)}, {mpz_class(1), mpz_class(1)}); throws = false; } catch (const std::invalid_argument&) {}
            }
            set_fast_curve(was);
            check(same && ran && throws, "fast curve arithmetic = OpenSSL on every operation (random, special and edge-case inputs)");
        }
        {   // Beaver's last step (mul_end, one pow2 per commitment) = the plain chain of local operations
            bool same = true;
            for (int me = 0; me < 2; me++) {
                Party lp(me, P);   // local operations only
                for (int rep = 0; rep < 6; rep++) {
                    auto rnd = [&] {
                        CShared s;
                        s.x = F.rand();
                        s.rho = F.rand();
                        s.C[me] = ped.commit(s.x, s.rho);
                        s.C[1 - me] = ped.commit(F.rand(), F.rand());
                        return s;
                    };
                    const Triple t{rnd(), rnd(), rnd()};
                    const mpz_class eps = rep == 0 ? mpz_class(0) : F.rand(), del = rep == 1 ? mpz_class(0) : F.rand();
                    const CShared a = mul_end(lp, MulJob{CShared{}, CShared{}, &t}, eps, del);
                    const CShared b = add_const(lp, add(lp, add(lp, t.c, scale(lp, t.b, eps)), scale(lp, t.a, del)), F.mul(eps, del));
                    same = same && a.x == b.x && a.rho == b.rho && a.C[0] == b.C[0] && a.C[1] == b.C[1];
                }
            }
            check(same, "Beaver's last step with pow2 = additions and multiples, value and both commitments (S0 and S1)");
        }
        // a random "opening proof" does not verify; a valid one does not move to another prover
        OpeningProof op = prove_opening(pc, "o", 0, Cm, m, rm);
        OpeningProof fake{ped.commit(F.rand(), F.rand()), F.rand(), F.rand()};
        check(verify_opening(pc, "o", 0, Cm, op) && !verify_opening(pc, "o", 1, Cm, op) && !verify_opening(pc, "o", 0, Cm, fake) &&
                  !verify_opening(pc, "o", 0, Ct, op),
              "proof of knowledge: accepts the real one; rejects a forgery, another prover or another commitment");
    }

    std::cout << "== delivery in E and complaints (writer side) ==" << std::endl;
    {
        EcKeyPair k = EcKeyPair::generate();
        mpz_class w0 = P.F.rand(), r0 = P.F.rand(), w1 = P.F.rand(), r1 = P.F.rand();
        mpz_class Cw[2] = {ped.commit(w0, r0), ped.commit(w1, r1)};
        const std::string pl = "t/loc5";   // the place (run and slot) of this delivery
        const std::string L0 = delivery_label(pl, 0), L1 = delivery_label(pl, 1);
        HCipher ct[2] = {hel_encrypt(P.F, L0, k.pk, {77, w0, r0}), hel_encrypt(P.F, L1, k.pk, {77, w1, r1})};
        DeliveryResult d = delivery_finish(P, ped, k, 77, ct, Cw, pl);
        check(d.ok && d.wp == P.F.pow(P.F.add(w0, w1), P.d), "hashed ElGamal round trip; WP = omega^d");
        HComplaint c0 = make_complaint("ct0", k, ct[0]);
        check(!delivery_judge(P, ped, "ct0", k.pk, 77, Cw[0], ct[0], c0, pl, 0), "complaint about a correct share is rejected");
        HCipher bad = hel_encrypt(P.F, L1, k.pk, {77, P.F.add(w1, 1), r1});
        HCipher both_bad[2] = {ct[0], bad};
        DeliveryResult d2 = delivery_finish(P, ped, k, 77, both_bad, Cw, pl);
        HComplaint cb = make_complaint("ct1", k, bad);
        check(!d2.ok && d2.bad_server == 1 && delivery_judge(P, ped, "ct1", k.pk, 77, Cw[1], bad, cb, pl, 1),
              "a wrong share is found by the writer and the complaint blames the server");
        HCipher wrong_idx = hel_encrypt(P.F, L1, k.pk, {78, w1, r1});
        HComplaint ci = make_complaint("ct2", k, wrong_idx);
        check(delivery_judge(P, ped, "ct2", k.pk, 77, Cw[1], wrong_idx, ci, pl, 1), "a wrong index in the ciphertext blames the server");
        HComplaint lie = cb;
        EcPoint g1 = ec_base(ec_random_scalar());
        ec_add(lie.K, lie.K, g1);
        check(!delivery_judge(P, ped, "ct1", k.pk, 77, Cw[1], bad, lie, pl, 1), "a writer cannot frame a server with a false K");
        check(!delivery_judge(P, ped, "other", k.pk, 77, Cw[1], bad, cb, pl, 1), "a complaint cannot be moved to another ciphertext");
        HComplaint lie2 = c0;
        lie2.proof.z = ec_random_scalar();
        check(!delivery_judge(P, ped, "ct0", k.pk, 77, Cw[0], ct[0], lie2, pl, 0) && !verify_dleq("ct0", k.pk, ct[0].R, c0.K, lie2.proof),
              "a forged Chaum-Pedersen proof is rejected");
        HCipher noR = ct[0];
        noR.R = EcPoint{};
        check(delivery_judge(P, ped, "ct0", k.pk, 77, Cw[0], noR, c0, pl, 0), "a ciphertext with an invalid R is the sender's fault");
        check(hel_well_formed(P.F, L0, k.pk, ct[0], kDeliverySize) &&
                  !hel_well_formed(P.F, L0, k.pk, ct[0], kDeliverySize + 1),
              "an honest ciphertext is well formed (right length, proof of u)");
        // R' = a*R with the same c: the receiver would decrypt garbage and complain, and the
        // revealed K' = a*K would give away K and so the other message. The proof of u stops it.
        HCipher rel = ct[1];
        const EcScalar a = ec_random_scalar();
        ec_mul(rel.R, ct[1].R, a);
        HCipher moved = ct[1];
        HCipher changed = ct[1];
        changed.c[1] = P.F.add(changed.c[1], 1);
        check(!hel_well_formed(P.F, L1, k.pk, rel, kDeliverySize) &&
                  !hel_well_formed(P.F, "another label", k.pk, moved, kDeliverySize) &&
                  !hel_well_formed(P.F, L1, EcKeyPair::generate().pk, moved, kDeliverySize) &&
                  !hel_well_formed(P.F, L1, k.pk, changed, kDeliverySize),
              "a related R (a*R), a moved or a changed ciphertext fails the proof of u");
        HCipher both_rel[2] = {ct[0], rel};
        DeliveryResult d3 = delivery_finish(P, ped, k, 77, both_rel, Cw, pl);
        check(!d3.ok && d3.bad_server == 1 && d3.public_fault && delivery_judge(P, ped, "ct1", k.pk, 77, Cw[1], rel, cb, pl, 1),
              "such a ciphertext is the sender's fault without a complaint (K is never revealed)");
        // S1 posts a copy of S0's ciphertext as its own (a rushing server sees S0's record first).
        // A complaint about it would reveal S0's one-time key, so S0's share and then WP. The copy
        // has no valid proof of u in S1's slot: it is S1's fault without any complaint.
        {
            HCipher copied[2] = {ct[0], ct[0]};
            DeliveryResult dc = delivery_finish(P, ped, k, 77, copied, Cw, pl);
            HCipher other_run[2] = {ct[0], hel_encrypt(P.F, delivery_label("t/loc6", 1), k.pk, {77, w1, r1})};
            DeliveryResult dr = delivery_finish(P, ped, k, 77, other_run, Cw, pl);
            check(!dc.ok && dc.bad_server == 1 && dc.public_fault && !hel_well_formed(P.F, L1, k.pk, ct[0], kDeliverySize) &&
                      !dr.ok && dr.bad_server == 1 && dr.public_fault,
                  "a copy of the other server's ciphertext, or one from another slot or run, is the sender's fault with no complaint");
        }
        std::vector<mpz_class> rv;
        hel_put(rv, ct[1]);
        HCipher back;
        check(rv.size() == hel_size(kDeliverySize) && hel_get(rv, 0, kDeliverySize, back) && back.R == ct[1].R &&
                  back.c == ct[1].c && back.pok.T == ct[1].pok.T && back.pok.z == ct[1].pok.z &&
                  hel_well_formed(P.F, L1, k.pk, back, kDeliverySize),
              "ciphertext round trip through a log record");
        EcScalar s1 = ec_random_scalar(), s2, s3, big;
        big.fill(0xff);                                    // far above the group order
        check(ec_scalar_from_mpz(ec_scalar_to_mpz(s1), s2) && s2 == s1 && !ec_scalar_from_mpz(ec_scalar_to_mpz(big), s3),
              "scalars: exact round trip through the log, non-canonical scalars rejected");
    }

    std::cout << "== log and checked opening ==" << std::endl;
    auto f_open = [](Party& c) -> std::string {
        std::vector<CShared> s = share_fresh(c, {mpz_class(c.me + 5)}, "t.share");
        mpz_class v = open1(c, s[0], "t.open");
        CShared t = add_const(c, scale(c, s[0], 3), 4);                 // local ops: 3x + 4
        return v == 11 && open1(c, t, "t.open2") == 37 ? "ok" : "wrong value";
    };
    Outcome o = two_party(P, dir, f_open);
    check(o.ok(), "honest opening and local operations", both(o));
    o = two_party(P, dir, f_open, 1, {"t.open"});
    check(blames(o.s[0], 1), "wrong opening by S1 is blamed by S0", both(o));
    o = two_party(P, dir, f_open, 0, {"t.open2"});
    check(blames(o.s[1], 0), "wrong opening of a derived value by S0 is blamed by S1", both(o));

    // many values at once: one combined rho* (sharing.h), with the reveal fallback
    auto f_many = [](Party& c) -> std::string {
        const size_t n = kCombineMin + 8;
        std::vector<mpz_class> mine(n);
        for (size_t i = 0; i < n; i++) mine[i] = mpz_class(static_cast<unsigned long>(10 * i + c.me));
        std::vector<CShared> s = share_fresh(c, mine, "t.mshare");
        std::vector<mpz_class> v = open_many(c, s, "t.many");
        for (size_t i = 0; i < n; i++)
            if (v[i] != mpz_class(static_cast<unsigned long>(20 * i + 1))) return "wrong value";
        open1(c, s[0], "t.after");   // a later round, where a cheater reads the request to reveal
        return "ok";
    };
    o = two_party(P, dir, f_many);
    check(o.ok(), "combined opening of " + std::to_string(kCombineMin + 8) + " values (one rho*)", both(o));
    o = two_party(P, dir, f_many, 1, {"t.many"});
    check(blames(o.s[0], 1) && o.s[0].find("item 0 (named by its single opening") != std::string::npos,
          "combined opening, wrong share by S1: blamed, item named after the reveal", both(o));
    o = two_party(P, dir, f_many, 0, {"open.combined"});
    check(blames(o.s[1], 0) && o.s[1].find("rho* is not the sum") != std::string::npos,
          "combined opening, wrong rho* by S0: blamed, named after the reveal", both(o));
    o = two_party(P, dir, f_many, 1, {"t.many", "open.noreveal"});
    check(blames(o.s[0], 1) && o.s[0].find("gave no single openings") != std::string::npos,
          "combined opening, S1 refuses to reveal: still blamed (the combined record is the evidence)", both(o));
    // different lists with plain values in front (open_lists): S0 skips item 2, S1 skips item 5;
    // each says so in its plain values; the peer's shares are checked (one by one and combined)
    for (size_t n : {size_t(6), size_t(kCombineMin + 6)}) {
        auto f_lists = [n](Party& c) -> std::string {
            std::vector<mpz_class> mine(n);
            for (size_t i = 0; i < n; i++) mine[i] = mpz_class(static_cast<unsigned long>(10 * i + c.me));
            std::vector<CShared> s = share_fresh(c, mine, "t.lshare");
            const size_t skip = c.me == 0 ? 2 : 5;
            std::vector<const CShared*> my;
            for (size_t i = 0; i < n; i++)
                if (i != skip) my.push_back(&s[i]);
            const PeerOpening po = open_lists(c, "t.lists", {mpz_class(static_cast<unsigned long>(skip)), 777}, my,
                                              [&](const std::vector<mpz_class>& pre, std::vector<const CShared*>& items) {
                if (pre.size() != 2 || pre[0] >= static_cast<unsigned long>(n) || pre[1] != 777) return false;
                for (size_t i = 0; i < n; i++)
                    if (i != pre[0].get_ui()) items.push_back(&s[i]);
                return true;
            });
            const size_t pskip = c.me == 0 ? 5 : 2;
            if (po.shares.size() != n - 1) return "wrong count";
            for (size_t i = 0, j = 0; i < n; i++) {
                if (i == pskip) continue;
                if (po.shares[j++] != mpz_class(static_cast<unsigned long>(10 * i + c.peer()))) return "wrong share";
            }
            open1(c, s[0], "t.after");
            return "ok";
        };
        const std::string sz = std::to_string(n) + " items";
        o = two_party(P, dir, f_lists);
        check(o.ok(), "open_lists, " + sz + ": different lists, plain values first, the peer's shares checked", both(o));
        o = two_party(P, dir, f_lists, 1, {"t.lists"});
        check(blames(o.s[0], 1), "open_lists, " + sz + ": a wrong share is blamed", both(o));
    }
    {   // the compact wire form: round trip, and only the shortest form is read
        Writer w;
        w.uv(0); w.uv(127); w.uv(128); w.uv(~0ull);
        w.mpzs_c({mpz_class(0), mpz_class(255), P.p() - 1});
        Reader r(w.buf);
        bool rt = r.uv() == 0 && r.uv() == 127 && r.uv() == 128 && r.uv() == ~0ull;
        std::vector<mpz_class> v = r.mpzs_c();
        rt = rt && v.size() == 3 && v[0] == 0 && v[1] == 255 && v[2] == P.p() - 1 && r.done();
        auto fails = [](Bytes b, int what) {
            try { Reader q(b); if (what == 0) q.uv(); else q.mpz_c(); return false; } catch (const std::runtime_error&) { return true; }
        };
        check(rt && fails({0x80, 0x00}, 0) && fails({0x01, 0x00}, 1) && fails({0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02}, 0) &&
                  fails({0x05, 0x01}, 1),
              "compact wire form: round trip; long forms, leading zeros, overflow, truncation rejected");
    }

    std::cout << "== preprocessing: triples, masks, zeta (MtA with pi^enc, pi^aff, pi^dec) ==" << std::endl;
    auto f_tri = [](Party& c) -> std::string {
        PrepBatch B = gen_prep_batch(c, 3, 0, 0, 0);
        if (B.triples.size() != 3) return "wrong number of triples";
        for (const Triple& t : B.triples) {
            mpz_class a = open1(c, t.a, "chk.a"), b = open1(c, t.b, "chk.b"), g = open1(c, t.c, "chk.c");
            if (c.F().mul(a, b) != g) return "gamma != alpha * beta";
        }
        std::vector<CShared> x = share_fresh(c, {c.F().rand()}, "x"), y = share_fresh(c, {c.F().rand()}, "y");
        CShared z = mul_many(c, x, y, {B.triples[0]}, "mul")[0];
        mpz_class xv = open1(c, x[0], "ox"), yv = open1(c, y[0], "oy");
        return open1(c, z, "oz") == c.F().mul(xv, yv) ? "ok" : "Mult wrong";
    };
    o = two_party(P, dir, f_tri);
    check(o.ok(), "honest triples are correct, Mult works", both(o));
    // every deviation is caught by a proof in the round it happens; the honest server blames
    for (const char* pt : {"triple.psi", "mta.E", "mta.big", "mta.nu", "mta.Ep", "mta.dec"})
        for (int cs = 0; cs < 2; cs++) {
            o = two_party(P, dir, f_tri, cs, {pt});
            check(blames(o.s[1 - cs], cs), std::string("S") + std::to_string(1 - cs) + " blames S" + std::to_string(cs) +
                                               " for " + pt, both(o));
        }

    std::cout << "== masks, key, MPC-PRF in shared mode ==" << std::endl;
    auto f_prf = [](Party& c) -> std::string {
        PrepBatch B = gen_prep_batch(c, 2, 2, 1, 1);
        for (const WriteMask& w : B.wmasks) {
            mpz_class r = open1(c, w.r, "chk.r"), v = open1(c, w.v, "chk.v");
            if (r == 0 || c.F().mul(v, c.F().pow(r, c.P.d)) != 1) return "write mask: v != r^-d";
        }
        mpz_class r = open1(c, B.smasks[0], "chk.s");
        if (r == 0 || c.F().pow(r, c.P.d) != 1) return "setup mask: r^d != 1";
        if (B.zetas.size() != 1) return "no zeta";
        CShared key = register_key(c);
        std::vector<CShared> xs = {share_public(c, 7), share_fresh(c, {mpz_class(c.me ? 3 : 9)}, "x")[0]};
        std::vector<CShared> y = prf_shared_batch(c, key, xs, B.wmasks, B.triples);
        mpz_class k = open1(c, key, "chk.k");
        if (open1(c, y[0], "chk.y0") != c.F().pow(k + 7, c.P.d)) return "PRF on a public input wrong";
        if (open1(c, y[1], "chk.y1") != c.F().pow(k + 12, c.P.d)) return "PRF on a shared input wrong";
        return "ok";
    };
    o = two_party(P, dir, f_prf);
    check(o.ok(), "write mask v = r^-d, setup mask r^d = 1, y = (k + x)^d", both(o));
    for (int cs = 0; cs < 2; cs++) {
        o = two_party(P, dir, f_prf, cs, {"mask.pow"});
        check(blames(o.s[1 - cs], cs), "a wrong mask factor of S" + std::to_string(cs) + " fails pi^pow / pi^prod and is blamed", both(o));
    }
    o = two_party(P, dir, f_prf, 1, {"zeta.pok"});
    check(blames(o.s[0], 1), "invalid proof of knowledge for zeta is blamed", both(o));
    o = two_party(P, dir, f_prf, 0, {"key.pok"});
    check(blames(o.s[1], 0), "invalid proof of knowledge for the key share is blamed", both(o));
    o = two_party(P, dir, f_prf, 1, {"omega"});
    check(blames(o.s[0], 1), "wrong opening of omega is blamed", both(o));

    std::cout << "== MPC-PRF in delivery mode (setup) ==" << std::endl;
    {
        const EcKeyPair writer = EcKeyPair::generate();   // made before the fork, so both test processes know it
        auto f_del = [&writer](Party& c) -> std::string {
            PrepBatch B = gen_prep_batch(c, 1, 0, 1, 0);
            CShared key = register_key(c);
            const mpz_class x = 41;
            MulJob j = prf_begin(c, key, share_public(c, x), B.smasks[0], B.triples[0]);
            Opener op;
            op.add(j);
            std::vector<mpz_class> ev = op.run(c, "del.mul");
            CShared omega = with_both_commitments(c, mul_end(c, j, ev[0], ev[1]));
            HCipher mine = delivery_encrypt(c, writer.pk, x, omega, "del");
            std::vector<mpz_class> rv;
            hel_put(rv, mine);
            Round r = c.post1("del.ct", rv);
            // the writer's side, from the log only
            HCipher ct[2];
            for (int b = 0; b < 2; b++) {
                const std::vector<mpz_class>& v = c.rec(r.first(b)).values;
                if (v.size() != hel_size(kDeliverySize) || !hel_get(v, 0, kDeliverySize, ct[b])) return "malformed delivery record";
            }
            DeliveryResult d = delivery_finish(c.P, c.ped, writer, x, ct, omega.C, "del");
            if (!d.ok) {
                const int b = d.bad_server;
                if (d.public_fault) return "BLAME S" + std::to_string(b) + ": ciphertext not well formed";
                HComplaint cp = make_complaint("del", writer, ct[b]);
                return delivery_judge(c.P, c.ped, "del", writer.pk, x, omega.C[b], ct[b], cp, "del", b)
                           ? "BLAME S" + std::to_string(b) + ": complaint upheld"
                           : "complaint rejected";
            }
            mpz_class k = open1(c, key, "chk.k");
            return d.wp == c.F().pow(k + x, c.P.d) ? "ok" : "writer got a wrong WP";
        };
        o = two_party(P, dir, f_del);
        check(o.ok(), "the writer gets omega^d = (k + x)^d; omega is never opened", both(o));
        o = two_party(P, dir, f_del, 0, {"setup.deliver"});
        check(blames(o.s[0], 0) && blames(o.s[1], 0), "a wrong share to the writer: the complaint blames S0", both(o));
    }

    std::cout << std::endl << "unit tests: " << g_pass << " passed, " << g_fail << " failed" << std::endl;
    return g_fail == 0 ? 0 : 1;
}
