#include "common.hpp"

using namespace pqc;

namespace {

struct Ctx {
    const Profile *P = nullptr;
    std::unique_ptr<Kem> kem;
    std::unique_ptr<Sig> sig;
    Trust trust;
    CrlStore crl;
};

struct Cfg {
    uint8_t min_prof = PROFILE_IOT;
    uint64_t min_epoch = MIN_EPOCH;
    uint64_t ticket_life = 86400;
};

struct Zap {
    SBytes &b;
    ~Zap() { wipe(b); }
};

struct SessGuard {
    Session &s;
    ~SessGuard() { session_wipe(s); }
};

using CtxList = std::vector<std::unique_ptr<Ctx>>;

Ctx *find_ctx(CtxList &v, uint8_t id, uint8_t min_prof) {
    if (id < min_prof) return nullptr;
    for (auto &c : v)
        if (c->P->id == id) return c.get();
    return nullptr;
}

Bytes frame_head(uint8_t type) {
    Bytes b;
    put_u8(b, WIRE_VER);
    put_u8(b, type);
    return b;
}

void log_ready(const Profile &P, bool resumed, const SBytes &master) {
    Fp kc = fp_of(master);
    log_event("info", "session_ready",
              {{"role", "SERVER"},
               {"profile", P.name},
               {"kem", P.kem},
               {"sig", P.sig},
               {"kdf", P.kdf_name},
               {"aead", P.aead_name},
               {"resumed", resumed ? "1" : "0"},
               {"key_check", hex(View(kc.data(), 8))}});
}

void run_session(int fd, Session &sess) {
    Bytes got;
    uint8_t kind = 0;
    for (int i = 0; i < 2; ++i) {
        if (!recv_msg(fd, sess, "SERVER", kind, got)) fail("nhan ban tin that bai");
        if (kind != KIND_DATA) fail("loai ban tin khong mong doi");
        log_event("info", "plaintext", {{"role", "SERVER"}, {"msg", std::string(got.begin(), got.end())}});
    }
    const char *reply = "ack seq=2 status=OK";
    if (!send_msg(fd, sess, "SERVER", KIND_DATA, View(reinterpret_cast<const uint8_t *>(reply), std::strlen(reply))))
        fail("gui ban tin that bai");
}

void serve(int fd, const sockaddr_in &peer, CtxList &ctxs, const StekStore &stek, const Cfg &cfg, View secret) {
    Ctx *cx = nullptr;
    Bytes nC;

    for (int attempt = 0; attempt < 4 && !cx; ++attempt) {
        Bytes h;
        if (!recv_frame(fd, h)) fail("nhan ClientHello that bai");
        Reader r(h);
        uint8_t ver = 0, type = 0, pid = 0;
        const uint8_t *np = nullptr, *cp = nullptr;
        if (!r.u8(ver) || !r.u8(type) || !r.u8(pid) || ver != WIRE_VER || !r.take(NONCE_LEN, np))
            fail("ClientHello sai dinh dang");
        Ctx *cand = find_ctx(ctxs, pid, cfg.min_prof);
        if (!cand) fail("Profile bi tu choi theo chinh sach chong ha cap");
        const Profile &P = *cand->P;
        View nv(np, NONCE_LEN);
        bool cookie_ok = false;

        if (type == T_HELLO) {
            bool has = r.left() == COOKIE_LEN && r.take(COOKIE_LEN, cp);
            if (r.left() != 0) fail("ClientHello thua byte");
            cookie_ok = has && timed("Cookie HMAC-SHA256 verify (stateless)", [&] {
                            return cookie_valid(secret, peer, pid, nv, View(cp, COOKIE_LEN));
                        });
            if (cookie_ok) {
                cx = cand;
                nC.assign(np, np + NONCE_LEN);
                break;
            }
        } else if (type == T_RESUME) {
            uint16_t tl = 0;
            const uint8_t *tp = nullptr, *bp = nullptr;
            if (!r.take(COOKIE_LEN, cp) || !r.u16(tl) || tl == 0 || !r.take(tl, tp) || !r.take(MAC_LEN, bp) ||
                r.left() != 0)
                fail("ClientResume sai dinh dang");
            cookie_ok = timed("Cookie HMAC-SHA256 verify (stateless)", [&] {
                return cookie_valid(secret, peer, pid, nv, View(cp, COOKIE_LEN));
            });
            if (cookie_ok) {
                TicketInfo ti;
                View tick(tp, tl);
                bool ok = ticket_parse(P, stek, tick, ti);
                Zap zp{ti.psk};
                if (ok) {
                    Bytes bexp = resume_binder(P, ti.psk, nv, tick);
                    std::shared_ptr<const Crl> crl = cand->crl.get();
                    uint64_t now = static_cast<uint64_t>(std::time(nullptr));
                    ok = bexp.size() == MAC_LEN && CRYPTO_memcmp(bexp.data(), bp, MAC_LEN) == 0 &&
                         ti.expiry > now && ti.epoch >= cfg.min_epoch && crl && crl->revoked(ti.fp) == 0;
                }
                if (ok) {
                    Bytes nS(NONCE_LEN, 0);
                    if (RAND_bytes(nS.data(), static_cast<int>(NONCE_LEN)) != 1) die("RAND_bytes");
                    Bytes fin = resume_finished(P, ti.psk, nv, nS, View(bp, MAC_LEN));
                    Bytes ok_msg = frame_head(T_RESUME_OK);
                    put_u8(ok_msg, P.id);
                    app(ok_msg, nS);
                    app(ok_msg, fin);
                    if (!send_frame(fd, ok_msg)) fail("gui ResumeOK that bai");

                    SBytes master = resume_master(P, ti.psk, nv, nS);
                    Zap zm{master};
                    Session sess;
                    SessGuard sg{sess};
                    session_init(sess, P, *cand->kem, master, false, SBytes(), Bytes());
                    log_ready(P, true, master);
                    run_session(fd, sess);
                    return;
                }
                Bytes no = frame_head(T_RESUME_NO);
                if (!send_frame(fd, no)) fail("gui ResumeNO that bai");
                log_event("info", "resume_rejected", {});
                continue;
            }
        } else {
            fail("loai goi tin dau tien khong mong doi");
        }

        Bytes ck = timed("Cookie HMAC-SHA256 issue (stateless)", [&] {
            return cookie_compute(secret, peer, pid, nv, time_bucket());
        });
        Bytes ch = frame_head(T_CHALLENGE);
        app(ch, ck);
        if (!send_frame(fd, ch)) fail("gui CookieChallenge that bai");
        log_event("info", "cookie_challenge", {});
    }
    if (!cx) fail("Client khong cung cap cookie hop le");

    const Profile &P = *cx->P;
    const Kem &kem = *cx->kem;
    const Sig &sig = *cx->sig;
    Trust &tr = cx->trust;
    log_event("info", "cookie_ok", {{"profile", P.name}});

    Bytes prov = frame_head(T_PROV);
    put_u8(prov, P.id);
    app(prov, tr.cert_wire);
    if (!send_frame(fd, prov)) fail("gui chung chi Server that bai");

    Bytes m1;
    if (!recv_frame(fd, m1)) fail("nhan goi tin buoc 1 that bai");
    const size_t lE = kem.pk_len(), lC = kem.ct_len();
    Reader r1(m1);
    uint8_t v1 = 0, t1 = 0, p1 = 0;
    if (!r1.u8(v1) || !r1.u8(t1) || !r1.u8(p1) || v1 != WIRE_VER || t1 != T_M1 || p1 != P.id)
        fail("goi tin buoc 1 sai dinh dang hoac sai Profile_ID");
    const uint8_t *cstart = r1.cur();
    const size_t cleft = r1.left();
    Cert certC;
    if (!cert_decode(r1, certC)) fail("chung chi Client sai dinh dang");
    View certC_wire(cstart, cleft - r1.left());
    const uint8_t *pEp = nullptr, *pCt = nullptr, *pSg = nullptr;
    if (!r1.take(lE, pEp) || !r1.take(lC, pCt)) fail("goi tin buoc 1 sai kich thuoc");
    const size_t sl = r1.left();
    if (sl == 0 || sl > sig.max_sig() || !r1.take(sl, pSg)) fail("chu ky Client sai kich thuoc");

    std::shared_ptr<const Crl> crl = cx->crl.get();
    if (!crl || !cert_verify(P, sig, tr.ca_pk, certC, ROLE_CLIENT, 0, cfg.min_epoch, *crl))
        fail("chung chi Client khong hop le, het han, thap hon min_epoch hoac bi thu hoi");
    log_event("info", "client_cert_ok", {{"epoch", num(certC.epoch)}, {"fp", hex(fp_of(certC.pkF))}});

    Bytes pkE(pEp, pEp + lE), ctA(pCt, pCt + lC), sigC(pSg, pSg + sl);
    Bytes c1 = build_c1(P.id, tr.cert_wire, certC_wire, pkE, ctA, nC);
    if (!timed(std::string("Verify ") + P.sig + " (Sig_C)", [&] { return sig.verify(c1, sigC, certC.pkF); }))
        fail("chu ky Client khong hop le");

    SBytes kA = timed(std::string("Decaps ") + P.kem + " (K_auth, khoa tinh)",
                      [&] { return kem.decaps(ctA, tr.skK); });
    Zap zA{kA};

    Bytes ctE;
    SBytes kE;
    Zap zE{kE};
    if (!timed(std::string("Encaps ") + P.kem + " (K_eph, khoa tam thoi)",
               [&] { return kem.encaps(pkE, ctE, kE); }))
        fail("Encaps K_eph that bai");

    Bytes nS(NONCE_LEN, 0);
    if (RAND_bytes(nS.data(), static_cast<int>(NONCE_LEN)) != 1) die("RAND_bytes");

    Bytes th = timed("Transcript hash (SHA3-256)", [&] { return transcript(P.id, c1, sigC, ctE, nS); });
    Bytes ms = s2_message(th);
    Bytes sigS;
    if (!timed(std::string("Sign ") + P.sig + " (Sig_S)", [&] { return sig.sign(ms, tr.skF, sigS); }))
        fail("Sign chu ky Server that bai");

    Bytes m2 = frame_head(T_M2);
    put_u8(m2, P.id);
    app(m2, ctE);
    app(m2, nS);
    app(m2, sigS);
    if (!send_frame(fd, m2)) fail("gui goi tin buoc 2 that bai");

    SBytes master = finish(P, kA, kE, sigC, sigS, th, nC, nS);
    Zap zM{master};

    Session sess;
    SessGuard sg{sess};
    session_init(sess, P, kem, master, false, tr.skK, pkE);
    log_ready(P, false, master);

    {
        SBytes psk = derive_res_psk(P, master);
        Zap zp{psk};
        Fp fpC = fp_of(certC.pkF);
        uint64_t expiry = 0;
        Bytes tk;
        if (ticket_issue(P, stek, psk, fpC, certC.epoch, cfg.ticket_life, expiry, tk)) {
            Bytes pl;
            put_u64(pl, expiry);
            app(pl, tk);
            if (!send_msg(fd, sess, "SERVER", KIND_TICKET, pl)) fail("gui ticket that bai");
        } else {
            log_event("warn", "ticket_not_issued", {});
        }
    }

    run_session(fd, sess);
}

}  // namespace

int main(int argc, char **argv) {
    Opts o(argc, argv);
    const int port = static_cast<int>(o.num("port", 9000));
    const std::string dir = o.str("dir", "pki");
    const bool once = o.num("once", 0) != 0;
    g_log_msgs = o.num("quiet", 0) == 0;

    Cfg cfg;
    cfg.min_prof = static_cast<uint8_t>(o.num("min-profile", PROFILE_IOT));
    cfg.min_epoch = o.num("min-epoch", MIN_EPOCH);
    cfg.ticket_life = o.num("ticket-life", 86400);

    CtxList ctxs;
    for (const Profile &p : PROFILES) {
        if (p.id < cfg.min_prof) continue;
        auto cx = std::make_unique<Ctx>();
        cx->P = &p;
        cx->kem.reset(new Kem(p.kem, p.hybrid));
        cx->sig.reset(new Sig(p.sig));
        const std::string pd = dir + "/p" + num(p.id);
        if (!trust_load(pd, p, ROLE_SERVER, *cx->sig, *cx->kem, cx->trust)) {
            log_event("error", "trust_load_failed", {{"dir", pd}});
            die("khong tai duoc ca.pub / id.sk / id.crt / kem.sk cua Server");
        }
        if (!cx->crl.init(pd + "/crl.bin", p, *cx->sig, cx->trust.ca_pk)) die("khong tai duoc CRL hop le");
        ctxs.push_back(std::move(cx));
    }
    if (ctxs.empty()) die("min-profile khong hop le");

    StekStore stek;
    stek.init(o.str("stek", (dir + "/stek.key").c_str()));

    SBytes cookie_secret(32, 0);
    if (RAND_bytes(cookie_secret.data(), 32) != 1) die("RAND_bytes");

    int ls = socket(AF_INET, SOCK_STREAM, 0);
    if (ls < 0) die("socket");
    int one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    a.sin_port = htons(static_cast<uint16_t>(port));
    if (bind(ls, reinterpret_cast<sockaddr *>(&a), sizeof(a)) < 0) die("bind");
    if (listen(ls, 16) < 0) die("listen");
    log_event("info", "listening", {{"port", num(static_cast<uint64_t>(port))}, {"min_profile", num(cfg.min_prof)}});

    int rc = 0;
    for (;;) {
        sockaddr_in peer{};
        socklen_t pl = sizeof(peer);
        int fd = accept(ls, reinterpret_cast<sockaddr *>(&peer), &pl);
        if (fd < 0) {
            if (errno == EINTR) continue;
            die("accept");
        }
        if (pl < sizeof(sockaddr_in) || peer.sin_family != AF_INET) {
            close(fd);
            continue;
        }
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        set_timeouts(fd, 15);

        for (auto &c : ctxs) c->crl.poll();
        stek.poll();

        try {
            serve(fd, peer, ctxs, stek, cfg, cookie_secret);
        } catch (const ProtoError &e) {
            log_event("error", "session_failed", {{"err", e.what()}});
            rc = 1;
        } catch (const std::exception &e) {
            log_event("error", "session_exception", {{"err", e.what()}});
            rc = 1;
        }
        close(fd);
        report("SERVER");
        if (once) break;
    }

    wipe(cookie_secret);
    close(ls);
    return rc;
}
