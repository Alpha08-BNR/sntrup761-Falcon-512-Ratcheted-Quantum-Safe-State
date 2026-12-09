#include "common.hpp"

using namespace pqc;

namespace {

struct Zap {
    SBytes &b;
    ~Zap() { wipe(b); }
};

struct SessGuard {
    Session &s;
    ~SessGuard() { session_wipe(s); }
};

Bytes frame_head(uint8_t type) {
    Bytes b;
    put_u8(b, WIRE_VER);
    put_u8(b, type);
    return b;
}

void log_ready(const Profile &P, bool resumed, const SBytes &master) {
    Fp kc = fp_of(master);
    log_event("info", "session_ready",
              {{"role", "CLIENT"},
               {"profile", P.name},
               {"kem", P.kem},
               {"sig", P.sig},
               {"kdf", P.kdf_name},
               {"aead", P.aead_name},
               {"resumed", resumed ? "1" : "0"},
               {"key_check", hex(View(kc.data(), 8))}});
}

int run(int argc, char **argv) {
    Opts o(argc, argv);
    const std::string host = o.str("host", "127.0.0.1");
    const std::string port = o.str("port", "9000");
    const uint8_t want = static_cast<uint8_t>(o.num("profile", PROFILE_IOT));
    const uint64_t min_epoch = o.num("min-epoch", MIN_EPOCH);
    const std::string dir = o.str("dir", "pki");
    const bool no_resume = o.num("no-resume", 0) != 0;
    g_log_msgs = o.num("quiet", 0) == 0;

    const Profile *Pp = profile_by_id(want);
    if (!Pp) die("Profile_ID khong hop le (1 = IOT, 2 = ENTERPRISE)");
    const Profile &P = *Pp;

    const std::string pdir = dir + "/p" + num(P.id);
    const std::string tpath = o.str("ticket", (pdir + "/ticket.bin").c_str());

    Kem kem(P.kem, P.hybrid);
    Sig sig(P.sig);

    Trust tr;
    if (!trust_load(pdir, P, ROLE_CLIENT, sig, kem, tr)) {
        log_event("error", "trust_load_failed", {{"dir", pdir}});
        die("khong tai duoc ca.pub / id.sk / id.crt cua Client");
    }
    Zap zskF{tr.skF};
    CrlStore crl;
    if (!crl.init(pdir + "/crl.bin", P, sig, tr.ca_pk)) die("khong tai duoc CRL hop le");

    Bytes pkE;
    SBytes skE;
    Zap zskE{skE};
    if (!timed(std::string("KeyGen ") + P.kem + " (khoa tam thoi)", [&] { return kem.keypair(pkE, skE); }))
        die("KeyGen KEM tam thoi that bai");

    const Fp ep = endpoint_hash(host, port);
    ClientTicket ct;
    bool have_ticket = false;
    if (!no_resume && ticket_load(tpath, P.id, ct)) {
        have_ticket = ct.expiry > static_cast<uint64_t>(std::time(nullptr)) && ct.ep == ep &&
                      ct.psk.size() == md_len(P) && !ct.ticket.empty() && ct.ticket.size() <= 0xFFFF;
        if (!have_ticket) unlink(tpath.c_str());
    }
    Zap zct{ct.psk};

    addrinfo hints{}, *res = nullptr;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host.c_str(), port.c_str(), &hints, &res) != 0 || !res) die("getaddrinfo");
    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) die("socket");
    if (connect(fd, res->ai_addr, res->ai_addrlen) < 0) die("connect");
    freeaddrinfo(res);
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    set_timeouts(fd, 15);

    Bytes nC(NONCE_LEN, 0);
    if (RAND_bytes(nC.data(), static_cast<int>(NONCE_LEN)) != 1) die("RAND_bytes");

    Bytes binder;
    if (have_ticket) binder = resume_binder(P, ct.psk, nC, ct.ticket);

    Bytes cookie, prov;
    bool want_resume = have_ticket;
    bool resumed = false;
    SBytes master;
    Zap zM{master};

    for (int attempt = 0; attempt < 4 && prov.empty() && !resumed; ++attempt) {
        Bytes hello = frame_head(want_resume ? T_RESUME : T_HELLO);
        put_u8(hello, P.id);
        app(hello, nC);
        if (want_resume) {
            Bytes ck = cookie;
            ck.resize(COOKIE_LEN, 0);
            app(hello, ck);
            put_u16(hello, static_cast<uint16_t>(ct.ticket.size()));
            app(hello, ct.ticket);
            app(hello, binder);
        } else {
            app(hello, cookie);
        }
        if (!send_frame(fd, hello)) die("gui ClientHello that bai");

        Bytes resp;
        if (!recv_frame(fd, resp)) die("nhan phan hoi Server that bai");
        Reader r(resp);
        uint8_t ver = 0, type = 0;
        if (!r.u8(ver) || !r.u8(type) || ver != WIRE_VER) die("phan hoi Server sai dinh dang");

        if (type == T_CHALLENGE) {
            const uint8_t *cp = nullptr;
            if (!r.take(COOKIE_LEN, cp) || r.left() != 0) die("CookieChallenge sai kich thuoc");
            cookie.assign(cp, cp + COOKIE_LEN);
            log_event("info", "cookie_challenge_received", {});
        } else if (type == T_RESUME_OK && want_resume) {
            uint8_t pid = 0;
            const uint8_t *sp = nullptr, *fp = nullptr;
            if (!r.u8(pid) || pid != P.id || !r.take(NONCE_LEN, sp) || !r.take(MAC_LEN, fp) || r.left() != 0)
                die("ResumeOK sai dinh dang");
            Bytes nS(sp, sp + NONCE_LEN);
            Bytes expect = resume_finished(P, ct.psk, nC, nS, binder);
            if (expect.size() != MAC_LEN || CRYPTO_memcmp(expect.data(), fp, MAC_LEN) != 0)
                die("Finished cua Server khong hop le");
            master = resume_master(P, ct.psk, nC, nS);
            resumed = true;
        } else if (type == T_RESUME_NO && want_resume) {
            log_event("info", "resume_rejected", {});
            unlink(tpath.c_str());
            want_resume = false;
        } else if (type == T_PROV && !want_resume) {
            prov = resp;
        } else {
            die("loai goi tin Server khong mong doi");
        }
    }
    if (!resumed && prov.empty()) die("Server khong hoan tat buoc ClientHello");

    Session sess;
    SessGuard sg{sess};
    SBytes kA, kE;
    Zap zA{kA}, zE{kE};
    Cert certS;

    if (resumed) {
        session_init(sess, P, kem, master, true, SBytes(), Bytes());
    } else {
        Reader pr(prov);
        uint8_t pv = 0, pt = 0, pid = 0;
        if (!pr.u8(pv) || !pr.u8(pt) || !pr.u8(pid) || pv != WIRE_VER || pt != T_PROV)
            die("goi chung chi Server sai dinh dang");
        if (pid != P.id) die("Server tra ve Profile_ID khac yeu cau (phat hien ha cap)");
        const uint8_t *cstart = pr.cur();
        const size_t clen = pr.left();
        if (!cert_decode(pr, certS) || pr.left() != 0) die("chung chi Server sai dinh dang");
        View certS_wire(cstart, clen);

        std::shared_ptr<const Crl> cl = crl.get();
        if (!cl || !cert_verify(P, sig, tr.ca_pk, certS, ROLE_SERVER, kem.pk_len(), min_epoch, *cl))
            die("chung chi Server khong hop le, het han, thap hon min_epoch hoac bi thu hoi");
        log_event("info", "server_cert_ok", {{"epoch", num(certS.epoch)}, {"fp", hex(fp_of(certS.pkF))}});

        Bytes ctA;
        if (!timed(std::string("Encaps ") + P.kem + " (K_auth, khoa tinh)",
                   [&] { return kem.encaps(certS.aux, ctA, kA); }))
            die("Encaps K_auth that bai");

        Bytes c1 = build_c1(P.id, certS_wire, tr.cert_wire, pkE, ctA, nC);
        Bytes sigC;
        if (!timed(std::string("Sign ") + P.sig + " (Sig_C)", [&] { return sig.sign(c1, tr.skF, sigC); }))
            die("Sign chu ky Client that bai");

        Bytes m1 = frame_head(T_M1);
        put_u8(m1, P.id);
        app(m1, tr.cert_wire);
        app(m1, pkE);
        app(m1, ctA);
        app(m1, sigC);
        if (!send_frame(fd, m1)) die("gui goi tin buoc 1 that bai");

        Bytes m2;
        if (!recv_frame(fd, m2)) die("nhan goi tin buoc 2 that bai");
        const size_t lC = kem.ct_len();
        Reader r2(m2);
        uint8_t v2 = 0, t2 = 0, p2 = 0;
        const uint8_t *rCt = nullptr, *rNs = nullptr, *rSg = nullptr;
        if (!r2.u8(v2) || !r2.u8(t2) || !r2.u8(p2) || v2 != WIRE_VER || t2 != T_M2 || p2 != P.id)
            die("goi tin buoc 2 sai dinh dang hoac sai Profile_ID");
        if (!r2.take(lC, rCt) || !r2.take(NONCE_LEN, rNs)) die("goi tin buoc 2 sai kich thuoc");
        const size_t sl = r2.left();
        if (sl == 0 || sl > sig.max_sig() || !r2.take(sl, rSg)) die("chu ky Server sai kich thuoc");
        Bytes ctE(rCt, rCt + lC), nS(rNs, rNs + NONCE_LEN), sigS(rSg, rSg + sl);

        Bytes th = timed("Transcript hash (SHA3-256)", [&] { return transcript(P.id, c1, sigC, ctE, nS); });
        Bytes ms = s2_message(th);
        if (!timed(std::string("Verify ") + P.sig + " (Sig_S)", [&] { return sig.verify(ms, sigS, certS.pkF); }))
            die("chu ky Server khong hop le");

        kE = timed(std::string("Decaps ") + P.kem + " (K_eph, khoa tam thoi)",
                   [&] { return kem.decaps(ctE, skE); });

        master = finish(P, kA, kE, sigC, sigS, th, nC, nS);
        session_init(sess, P, kem, master, true, std::move(skE), certS.aux);
    }

    log_ready(P, resumed, master);

    const char *msgs[2] = {"telemetry#1 temp=23.4C hum=51%", "telemetry#2 temp=23.6C hum=50%"};
    for (const char *m : msgs) {
        if (!send_msg(fd, sess, "CLIENT", KIND_DATA, View(reinterpret_cast<const uint8_t *>(m), std::strlen(m))))
            die("gui ban tin that bai");
    }

    bool acked = false;
    for (int i = 0; i < 2 && !acked; ++i) {
        uint8_t kind = 0;
        Bytes got;
        if (!recv_msg(fd, sess, "CLIENT", kind, got)) die("nhan ban tin that bai");
        if (kind == KIND_TICKET && !resumed) {
            ClientTicket nt;
            Reader tr2(got);
            if (!tr2.u64(nt.expiry) || tr2.left() == 0) die("ticket sai dinh dang");
            nt.ep = ep;
            nt.psk = derive_res_psk(P, master);
            nt.ticket.assign(tr2.cur(), tr2.cur() + tr2.left());
            if (ticket_save(tpath, P.id, nt))
                log_event("info", "ticket_saved", {{"expiry", num(nt.expiry)}});
            else
                log_event("warn", "ticket_save_failed", {{"path", tpath}});
            wipe(nt.psk);
        } else if (kind == KIND_DATA) {
            log_event("info", "plaintext", {{"role", "CLIENT"}, {"msg", std::string(got.begin(), got.end())}});
            acked = true;
        } else {
            die("loai ban tin khong mong doi");
        }
    }
    if (!acked) die("khong nhan duoc phan hoi tu Server");

    report("CLIENT");
    close(fd);
    return 0;
}

}  // namespace

int main(int argc, char **argv) {
    try {
        return run(argc, argv);
    } catch (const ProtoError &e) {
        die(e.what());
    } catch (const std::exception &e) {
        die(e.what());
    }
}
