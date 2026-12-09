#pragma once

#include <oqs/oqs.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <openssl/hmac.h>
#include <openssl/crypto.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <fcntl.h>
#include <unistd.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <initializer_list>
#include <map>
#include <memory>
#include <mutex>
#include <new>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace pqc {

constexpr uint8_t PROFILE_IOT = 0x01;
constexpr uint8_t PROFILE_ENTERPRISE = 0x02;
constexpr uint8_t WIRE_VER = 0x02;
constexpr uint8_t T_HELLO = 0x10;
constexpr uint8_t T_CHALLENGE = 0x11;
constexpr uint8_t T_PROV = 0x12;
constexpr uint8_t T_M1 = 0x13;
constexpr uint8_t T_M2 = 0x14;
constexpr uint8_t T_RESUME = 0x15;
constexpr uint8_t T_RESUME_OK = 0x16;
constexpr uint8_t T_RESUME_NO = 0x17;
constexpr uint8_t T_DATA = 0x20;
constexpr uint8_t T_DATA_STEP = 0x21;
constexpr uint8_t T_DATA_OFFER = 0x22;
constexpr uint8_t KIND_DATA = 0;
constexpr uint8_t KIND_TICKET = 1;
constexpr uint8_t ROLE_CLIENT = 1;
constexpr uint8_t ROLE_SERVER = 2;
constexpr size_t NONCE_LEN = 32;
constexpr size_t COOKIE_LEN = 32;
constexpr size_t FP_LEN = 32;
constexpr size_t MAC_LEN = 32;
constexpr size_t TAG_LEN = 16;
constexpr size_t SID_LEN = 16;
constexpr size_t HDR_LEN = 36;
constexpr size_t IV_LEN = 12;
constexpr size_t AEAD_KEY_LEN = 32;
constexpr size_t MAX_PLAIN = 16384;
constexpr size_t MAX_PRE_AUTH_FRAME = 1u << 16;
constexpr uint64_t MIN_EPOCH = 1;
constexpr uint32_t NO_EPOCH = 0xFFFFFFFFu;
constexpr size_t MAX_OWN_KEYS = 4;
constexpr uint32_t STEP_REPEAT = 3;
constexpr size_t REPLAY_MAX = 256;

using Clock = std::chrono::steady_clock;

#ifdef IOT_EMBEDDED
struct NullMutex {
    void lock() {}
    void unlock() {}
};
using Mutex = NullMutex;
#else
using Mutex = std::mutex;
#endif

inline void wipe(void *p, size_t n) {
    if (!p || n == 0) return;
    OPENSSL_cleanse(p, n);
    asm volatile("" : : "r"(p) : "memory");
}

#ifdef IOT_EMBEDDED

#ifndef IOT_ARENA_BYTES
#define IOT_ARENA_BYTES 131072
#endif

class StaticArena {
public:
    static void *take(size_t bytes) {
        size_t c = cls(bytes);
        if (c >= NCLS) throw std::bad_alloc();
        size_t b = class_bytes(c);
        if (free_[c]) {
            Node *n = free_[c];
            free_[c] = n->next;
            std::memset(static_cast<void *>(n), 0, b);
            return n;
        }
        if (used_ + b > IOT_ARENA_BYTES) throw std::bad_alloc();
        void *p = buf_ + used_;
        used_ += b;
        std::memset(p, 0, b);
        return p;
    }
    static void give(void *p, size_t bytes) noexcept {
        size_t c = cls(bytes);
        if (c >= NCLS) return;
        OPENSSL_cleanse(p, class_bytes(c));
        Node *n = static_cast<Node *>(p);
        n->next = free_[c];
        free_[c] = n;
    }

private:
    struct Node {
        Node *next;
    };
    static constexpr size_t NCLS = 11;
    static size_t class_bytes(size_t c) { return static_cast<size_t>(32) << c; }
    static size_t cls(size_t bytes) {
        size_t c = 0, b = 32;
        while (b < bytes && c < NCLS) {
            b <<= 1;
            ++c;
        }
        return c;
    }
    alignas(16) static inline uint8_t buf_[IOT_ARENA_BYTES] = {};
    static inline size_t used_ = 0;
    static inline Node *free_[NCLS] = {};
};

#else

inline std::atomic<bool> g_mlock_warned{false};

#endif

template <class T>
struct SecAlloc {
    using value_type = T;
    SecAlloc() noexcept = default;
    template <class U>
    SecAlloc(const SecAlloc<U> &) noexcept {}

    T *allocate(size_t n) {
        if (n == 0) return nullptr;
        if (n > SIZE_MAX / sizeof(T)) throw std::bad_alloc();
#ifdef IOT_EMBEDDED
        return static_cast<T *>(StaticArena::take(n * sizeof(T)));
#else
        size_t pg = static_cast<size_t>(sysconf(_SC_PAGESIZE));
        size_t bytes = span(n);
        void *p = nullptr;
        if (posix_memalign(&p, pg, bytes) != 0 || !p) throw std::bad_alloc();
        std::memset(p, 0, bytes);
        if (mlock(p, bytes) != 0 && !g_mlock_warned.exchange(true))
            std::fprintf(stderr, "{\"lvl\":\"warn\",\"ev\":\"mlock_failed\",\"err\":\"%s\"}\n", std::strerror(errno));
        return static_cast<T *>(p);
#endif
    }

    void deallocate(T *p, size_t n) noexcept {
        if (!p) return;
#ifdef IOT_EMBEDDED
        StaticArena::give(p, n * sizeof(T));
#else
        size_t bytes = span(n);
        wipe(p, bytes);
        munlock(p, bytes);
        std::free(p);
#endif
    }

private:
#ifndef IOT_EMBEDDED
    static size_t span(size_t n) {
        size_t pg = static_cast<size_t>(sysconf(_SC_PAGESIZE));
        return ((n * sizeof(T) + pg - 1) / pg) * pg;
    }
#endif
};

template <class T, class U>
bool operator==(const SecAlloc<T> &, const SecAlloc<U> &) noexcept { return true; }
template <class T, class U>
bool operator!=(const SecAlloc<T> &, const SecAlloc<U> &) noexcept { return false; }

using Bytes = std::vector<uint8_t>;
using SBytes = std::vector<uint8_t, SecAlloc<uint8_t>>;

template <class A>
inline void wipe(std::vector<uint8_t, A> &b) { wipe(b.data(), b.size()); }

struct View {
    const uint8_t *p;
    size_t n;
    View(const uint8_t *p_, size_t n_) : p(p_), n(n_) {}
    template <class A>
    View(const std::vector<uint8_t, A> &v) : p(v.data()), n(v.size()) {}
};

struct ProtoError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

[[noreturn]] inline void fail(const char *m) { throw ProtoError(m); }

[[noreturn]] inline void die(const char *m) {
    std::fprintf(stderr, "{\"lvl\":\"fatal\",\"msg\":\"%s\"}\n", m);
    std::exit(1);
}

inline std::atomic<uint64_t> g_tx{0};
inline std::atomic<uint64_t> g_rx{0};
inline std::atomic<bool> g_log_msgs{true};
inline Mutex g_log_mu;

using KV = std::pair<const char *, std::string>;

inline void json_str(std::string &o, const std::string &s) {
    o += '"';
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') {
            o += '\\';
            o += static_cast<char>(c);
        } else if (c < 0x20) {
            char b[8];
            std::snprintf(b, sizeof(b), "\\u%04x", c);
            o += b;
        } else {
            o += static_cast<char>(c);
        }
    }
    o += '"';
}

inline std::string num(uint64_t v) { return std::to_string(v); }

inline std::string fmt2(double v) {
    char b[32];
    std::snprintf(b, sizeof(b), "%.2f", v);
    return b;
}

inline void log_event(const char *lvl, const char *ev, std::initializer_list<KV> kv) {
    char ts[32];
    std::time_t t = std::time(nullptr);
    std::tm tmv{};
    gmtime_r(&t, &tmv);
    std::strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", &tmv);
    std::string o = "{\"ts\":\"";
    o += ts;
    o += "\",\"lvl\":\"";
    o += lvl;
    o += "\",\"ev\":\"";
    o += ev;
    o += "\"";
    for (const KV &p : kv) {
        o += ",\"";
        o += p.first;
        o += "\":";
        json_str(o, p.second);
    }
    o += "}\n";
    std::lock_guard<Mutex> g(g_log_mu);
    std::fwrite(o.data(), 1, o.size(), stdout);
    std::fflush(stdout);
}

#ifdef IOT_EMBEDDED
constexpr size_t METRIC_SLOTS = 24;
constexpr size_t METRIC_RING = 16;
#else
constexpr size_t METRIC_SLOTS = 64;
constexpr size_t METRIC_RING = 128;
#endif

struct MetricSlot {
    char name[64];
    uint64_t count;
    double sum;
    double mn;
    double mx;
    uint32_t head;
    double ring[METRIC_RING];
};

class Metrics {
public:
    void record(const char *name, double us) {
        std::lock_guard<Mutex> g(m_);
        MetricSlot *s = find(name);
        s->count++;
        s->sum += us;
        if (us < s->mn) s->mn = us;
        if (us > s->mx) s->mx = us;
        s->ring[s->head] = us;
        s->head = static_cast<uint32_t>((s->head + 1) % METRIC_RING);
    }

    void export_json(const char *role) {
        std::lock_guard<Mutex> g(m_);
        for (size_t i = 0; i < used_; ++i) {
            const MetricSlot &s = s_[i];
            if (!s.count) continue;
            double tmp[METRIC_RING];
            size_t cnt = s.count < METRIC_RING ? static_cast<size_t>(s.count) : METRIC_RING;
            std::memcpy(tmp, s.ring, cnt * sizeof(double));
            std::sort(tmp, tmp + cnt);
            size_t i95 = (cnt * 95) / 100;
            if (i95 >= cnt) i95 = cnt - 1;
            log_event("info", "metric",
                      {{"role", role},
                       {"op", s.name},
                       {"count", num(s.count)},
                       {"avg_us", fmt2(s.sum / static_cast<double>(s.count))},
                       {"min_us", fmt2(s.mn)},
                       {"max_us", fmt2(s.mx)},
                       {"p50_us", fmt2(tmp[cnt / 2])},
                       {"p95_us", fmt2(tmp[i95])}});
        }
        log_event("info", "traffic",
                  {{"role", role}, {"tx_bytes", num(g_tx.load())}, {"rx_bytes", num(g_rx.load())}});
    }

private:
    static void init(MetricSlot &s, const char *name) {
        std::memset(&s, 0, sizeof(s));
        std::strncpy(s.name, name, sizeof(s.name) - 1);
        s.mn = 1e300;
    }

    MetricSlot *find(const char *name) {
        for (size_t i = 0; i < used_; ++i)
            if (std::strncmp(s_[i].name, name, sizeof(s_[i].name) - 1) == 0) return &s_[i];
        if (used_ < METRIC_SLOTS - 1) {
            MetricSlot &s = s_[used_++];
            init(s, name);
            return &s;
        }
        if (used_ == METRIC_SLOTS - 1) {
            MetricSlot &s = s_[used_++];
            init(s, "other");
            return &s;
        }
        return &s_[METRIC_SLOTS - 1];
    }

    Mutex m_;
    size_t used_ = 0;
    MetricSlot s_[METRIC_SLOTS];
};

inline Metrics g_metrics;

template <class F>
auto timed(const std::string &name, F &&f) {
    auto t0 = Clock::now();
    auto r = f();
    auto t1 = Clock::now();
    g_metrics.record(name.c_str(), std::chrono::duration<double, std::micro>(t1 - t0).count());
    return r;
}

inline void report(const char *role) { g_metrics.export_json(role); }

class Opts {
public:
    Opts(int argc, char **argv) {
        for (int i = 1; i < argc; ++i) {
            std::string a = argv[i];
            if (a.rfind("--", 0) != 0) continue;
            std::string v = "1";
            if (i + 1 < argc && std::strncmp(argv[i + 1], "--", 2) != 0) v = argv[++i];
            m_[a.substr(2)] = v;
        }
    }
    std::string str(const char *k, const char *d) const {
        auto it = m_.find(k);
        return it == m_.end() ? std::string(d) : it->second;
    }
    uint64_t num(const char *k, uint64_t d) const {
        auto it = m_.find(k);
        return it == m_.end() ? d : std::strtoull(it->second.c_str(), nullptr, 10);
    }

private:
    std::map<std::string, std::string> m_;
};

template <class V>
void app(V &d, View s) {
    if (s.n) d.insert(d.end(), s.p, s.p + s.n);
}

template <class V>
void app(V &d, const char *s) {
    d.insert(d.end(), s, s + std::strlen(s));
}

template <class V>
void put_u8(V &d, uint8_t x) { d.push_back(x); }

template <class V>
void put_u16(V &d, uint16_t x) {
    d.push_back(static_cast<uint8_t>(x >> 8));
    d.push_back(static_cast<uint8_t>(x));
}

template <class V>
void put_u32(V &d, uint32_t x) {
    for (int i = 24; i >= 0; i -= 8) d.push_back(static_cast<uint8_t>(x >> i));
}

template <class V>
void put_u64(V &d, uint64_t x) {
    for (int i = 56; i >= 0; i -= 8) d.push_back(static_cast<uint8_t>(x >> i));
}

inline uint32_t ct_nz(uint32_t x) { return (x | (0u - x)) >> 31; }
inline uint32_t ct_is_zero(uint32_t x) { return ct_nz(x) ^ 1u; }
inline uint32_t ct_lt_u64(uint64_t a, uint64_t b) {
    return static_cast<uint32_t>(((~a & b) | (~(a ^ b) & (a - b))) >> 63);
}
inline uint8_t ct_mask8(uint32_t bit) {
    uint32_t m = 0u - (bit & 1u);
    asm volatile("" : "+r"(m));
    return static_cast<uint8_t>(m);
}

inline std::string hex(View b) {
    static const char *d = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < b.n; ++i) {
        s += d[b.p[i] >> 4];
        s += d[b.p[i] & 15];
    }
    return s;
}

class Reader {
public:
    explicit Reader(View v) : p_(v.p), n_(v.n), o_(0) {}
    size_t left() const { return n_ - o_; }
    const uint8_t *cur() const { return p_ + o_; }
    bool take(size_t n, const uint8_t *&out) {
        if (n > left()) return false;
        out = p_ + o_;
        o_ += n;
        return true;
    }
    bool u8(uint8_t &v) {
        const uint8_t *q = nullptr;
        if (!take(1, q)) return false;
        v = q[0];
        return true;
    }
    bool u16(uint16_t &v) {
        const uint8_t *q = nullptr;
        if (!take(2, q)) return false;
        v = static_cast<uint16_t>((q[0] << 8) | q[1]);
        return true;
    }
    bool u32(uint32_t &v) {
        const uint8_t *q = nullptr;
        if (!take(4, q)) return false;
        v = 0;
        for (int i = 0; i < 4; ++i) v = (v << 8) | q[i];
        return true;
    }
    bool u64(uint64_t &v) {
        const uint8_t *q = nullptr;
        if (!take(8, q)) return false;
        v = 0;
        for (int i = 0; i < 8; ++i) v = (v << 8) | q[i];
        return true;
    }

private:
    const uint8_t *p_;
    size_t n_;
    size_t o_;
};

class H {
public:
    H() : c_(EVP_MD_CTX_new()) {
        if (!c_ || EVP_DigestInit_ex(c_, EVP_sha3_256(), nullptr) != 1) die("SHA3-256 init");
    }
    H(const H &) = delete;
    H &operator=(const H &) = delete;
    ~H() { EVP_MD_CTX_free(c_); }
    H &add(const void *p, size_t n) {
        if (EVP_DigestUpdate(c_, p, n) != 1) die("SHA3-256 update");
        return *this;
    }
    H &add(View b) { return add(b.p, b.n); }
    H &add(const char *s) { return add(s, std::strlen(s)); }
    void fin_to(uint8_t *o) {
        unsigned n = 32;
        if (EVP_DigestFinal_ex(c_, o, &n) != 1 || n != 32) die("SHA3-256 final");
    }
    Bytes fin() {
        Bytes o(32);
        fin_to(o.data());
        return o;
    }

private:
    EVP_MD_CTX *c_;
};

inline Bytes hmac_vec(const EVP_MD *md, View key, View data) {
    Bytes o(EVP_MAX_MD_SIZE);
    unsigned n = 0;
    if (!HMAC(md, key.p, static_cast<int>(key.n), data.p, data.n, o.data(), &n)) die("HMAC");
    o.resize(n);
    return o;
}

inline bool hkdf_ex(const EVP_MD *md, View ikm, View salt, View info, uint8_t *out, size_t n, bool expand_only) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
    if (!c) return false;
    size_t len = n;
    bool ok = EVP_PKEY_derive_init(c) > 0 && EVP_PKEY_CTX_set_hkdf_md(c, md) > 0;
    if (ok && expand_only) ok = EVP_PKEY_CTX_set_hkdf_mode(c, EVP_PKEY_HKDEF_MODE_EXPAND_ONLY) > 0;
    if (ok && !expand_only) ok = EVP_PKEY_CTX_set1_hkdf_salt(c, salt.p, static_cast<int>(salt.n)) > 0;
    ok = ok && EVP_PKEY_CTX_set1_hkdf_key(c, ikm.p, static_cast<int>(ikm.n)) > 0 &&
         EVP_PKEY_CTX_add1_hkdf_info(c, info.p, static_cast<int>(info.n)) > 0 &&
         EVP_PKEY_derive(c, out, &len) > 0 && len == n;
    EVP_PKEY_CTX_free(c);
    return ok;
}

inline bool hkdf_expand(const EVP_MD *md, View prk, View info, uint8_t *out, size_t n) {
    return hkdf_ex(md, prk, View(nullptr, 0), info, out, n, true);
}

struct Profile {
    uint8_t id;
    const char *name;
    const char *kem;
    const char *sig;
    bool hybrid;
    bool full_dr;
    const char *kdf_name;
    const EVP_MD *(*md)();
    const EVP_CIPHER *(*aead)();
    const char *aead_name;
    uint32_t window;
    uint32_t skip_cap;
    uint32_t kem_interval;
};

inline const Profile PROFILES[2] = {
    {PROFILE_IOT, "PROFILE_IOT", "sntrup761", "Falcon-512", false, false, "HKDF-SHA256", EVP_sha256,
     EVP_chacha20_poly1305, "ChaCha20-Poly1305", 64, 16, 100},
    {PROFILE_ENTERPRISE, "PROFILE_ENTERPRISE", "sntrup1277", "Falcon-1024", true, true, "HKDF-SHA384", EVP_sha384,
     EVP_aes_256_gcm, "AES-256-GCM", 256, 128, 0}};

inline const Profile *profile_by_id(uint8_t id) {
    for (const Profile &p : PROFILES)
        if (p.id == id) return &p;
    return nullptr;
}

inline size_t md_len(const Profile &p) { return static_cast<size_t>(EVP_MD_size(p.md())); }

inline Bytes info_for(const Profile &P, const char *label) {
    Bytes i;
    app(i, label);
    put_u8(i, P.id);
    return i;
}

inline bool write_all(int fd, const uint8_t *p, size_t n) {
    while (n > 0) {
        ssize_t w = send(fd, p, n, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (w == 0) return false;
        p += w;
        n -= static_cast<size_t>(w);
        g_tx += static_cast<uint64_t>(w);
    }
    return true;
}

inline bool read_all(int fd, uint8_t *p, size_t n) {
    while (n > 0) {
        ssize_t r = recv(fd, p, n, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (r == 0) return false;
        p += r;
        n -= static_cast<size_t>(r);
        g_rx += static_cast<uint64_t>(r);
    }
    return true;
}

inline bool send_frame(int fd, View b) {
    uint32_t l = htonl(static_cast<uint32_t>(b.n));
    return write_all(fd, reinterpret_cast<const uint8_t *>(&l), 4) && write_all(fd, b.p, b.n);
}

inline bool recv_frame(int fd, Bytes &b) {
    uint32_t l = 0;
    if (!read_all(fd, reinterpret_cast<uint8_t *>(&l), 4)) return false;
    l = ntohl(l);
    if (l > MAX_PRE_AUTH_FRAME) return false;
    b.assign(l, 0);
    return l == 0 || read_all(fd, b.data(), l);
}

inline void set_timeouts(int fd, int sec) {
    timeval tv{};
    tv.tv_sec = sec;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

inline bool aead_run(const Profile &P, bool enc, const uint8_t *key, const uint8_t *iv, View aad, const uint8_t *in,
                     size_t n, uint8_t *out, uint8_t *tag) {
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    if (!c) return false;
    int l = 0, l2 = 0;
    int e = enc ? 1 : 0;
    bool ok = EVP_CipherInit_ex(c, P.aead(), nullptr, nullptr, nullptr, e) == 1 &&
              EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_IVLEN, static_cast<int>(IV_LEN), nullptr) == 1 &&
              EVP_CipherInit_ex(c, nullptr, nullptr, key, iv, e) == 1 &&
              EVP_CipherUpdate(c, nullptr, &l, aad.p, static_cast<int>(aad.n)) == 1 &&
              EVP_CipherUpdate(c, out, &l, in, static_cast<int>(n)) == 1 && static_cast<size_t>(l) == n;
    if (ok && enc)
        ok = EVP_EncryptFinal_ex(c, out + l, &l2) == 1 && l2 == 0 &&
             EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG, static_cast<int>(TAG_LEN), tag) == 1;
    EVP_CIPHER_CTX_free(c);
    return ok;
}

inline bool aead_open(const Profile &P, const uint8_t *key, const uint8_t *iv, View aad, View ct, const uint8_t *tag,
                      SBytes &pt) {
    pt.assign(ct.n, 0);
    if (!aead_run(P, false, key, iv, aad, ct.p, ct.n, pt.data(), nullptr)) {
        wipe(pt);
        return false;
    }
    SBytes scratch(ct.n, 0);
    uint8_t tag2[TAG_LEN];
    if (!aead_run(P, true, key, iv, aad, pt.data(), pt.size(), scratch.data(), tag2)) {
        wipe(pt);
        wipe(scratch);
        return false;
    }
    int diff = CRYPTO_memcmp(tag2, tag, TAG_LEN);
    wipe(tag2, sizeof(tag2));
    wipe(scratch);
    if (diff != 0) {
        wipe(pt);
        return false;
    }
    return true;
}

inline bool x25519_keypair(uint8_t *pk, uint8_t *sk) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
    EVP_PKEY *k = nullptr;
    size_t lp = 32, ls = 32;
    bool ok = c && EVP_PKEY_keygen_init(c) > 0 && EVP_PKEY_keygen(c, &k) > 0 &&
              EVP_PKEY_get_raw_public_key(k, pk, &lp) > 0 && EVP_PKEY_get_raw_private_key(k, sk, &ls) > 0 &&
              lp == 32 && ls == 32;
    EVP_PKEY_free(k);
    EVP_PKEY_CTX_free(c);
    return ok;
}

inline bool x25519_derive(const uint8_t *sk, const uint8_t *pk, uint8_t *out) {
    EVP_PKEY *a = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, sk, 32);
    EVP_PKEY *b = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, pk, 32);
    EVP_PKEY_CTX *c = (a && b) ? EVP_PKEY_CTX_new(a, nullptr) : nullptr;
    size_t n = 32;
    bool ok = c && EVP_PKEY_derive_init(c) > 0 && EVP_PKEY_derive_set_peer(c, b) > 0 &&
              EVP_PKEY_derive(c, out, &n) > 0 && n == 32;
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(a);
    EVP_PKEY_free(b);
    return ok;
}

class Kem {
public:
    Kem(const char *name, bool hybrid) : q_(OQS_KEM_new(name)), hy_(hybrid), rej_(32, 0) {
        if (!q_) die("liboqs khong ho tro thuat toan KEM yeu cau");
        if (q_->length_shared_secret != 32) die("do dai khoa chung KEM khong hop le");
        if (RAND_bytes(rej_.data(), 32) != 1) die("RAND_bytes k_rej");
    }
    Kem(const Kem &) = delete;
    Kem &operator=(const Kem &) = delete;
    ~Kem() {
        OQS_KEM_free(q_);
        wipe(rej_);
    }

    size_t pk_len() const { return q_->length_public_key + (hy_ ? 32 : 0); }
    size_t sk_len() const { return q_->length_secret_key + (hy_ ? 32 : 0); }
    size_t ct_len() const { return q_->length_ciphertext + (hy_ ? 32 : 0); }

    bool keypair(Bytes &pk, SBytes &sk) const {
        pk.assign(pk_len(), 0);
        sk.assign(sk_len(), 0);
        bool ok = OQS_KEM_keypair(q_, pk.data(), sk.data()) == OQS_SUCCESS;
        if (hy_) {
            bool xo = x25519_keypair(pk.data() + q_->length_public_key, sk.data() + q_->length_secret_key);
            ok = ok && xo;
        }
        return ok;
    }

    bool encaps(View pk, Bytes &ct, SBytes &ss) const {
        if (pk.n != pk_len()) return false;
        ct.assign(ct_len(), 0);
        SBytes qs(q_->length_shared_secret, 0);
        bool ok = OQS_KEM_encaps(q_, ct.data(), qs.data(), pk.p) == OQS_SUCCESS;
        if (!hy_) {
            ss = std::move(qs);
            return ok;
        }
        SBytes xsk(32, 0), xs(32, 0);
        bool xo = x25519_keypair(ct.data() + q_->length_ciphertext, xsk.data());
        bool xd = x25519_derive(xsk.data(), pk.p + q_->length_public_key, xs.data());
        ss = combine(qs, xs, ct);
        wipe(xsk);
        wipe(xs);
        wipe(qs);
        return ok && xo && xd;
    }

    SBytes decaps(View ct, const SBytes &sk) const {
        SBytes qs(q_->length_shared_secret, 0), xs(32, 0), raw(32, 0), out(32, 0);
        if (ct.n != ct_len() || sk.size() != sk_len()) {
            uint8_t full[EVP_MAX_MD_SIZE];
            unsigned fl = 0;
            if (!HMAC(EVP_sha3_256(), rej_.data(), static_cast<int>(rej_.size()), ct.p, ct.n, full, &fl) || fl != 32)
                die("HMAC-SHA3-256 k_rej");
            std::memcpy(out.data(), full, 32);
            wipe(full, sizeof(full));
            return out;
        }
        uint32_t bad = static_cast<uint32_t>(OQS_KEM_decaps(q_, qs.data(), ct.p, sk.data()));
        if (hy_) {
            bool xo = x25519_derive(sk.data() + q_->length_secret_key, ct.p + q_->length_ciphertext, xs.data());
            bad |= static_cast<uint32_t>(!xo);
            Bytes cv(ct.p, ct.p + ct.n);
            raw = combine(qs, xs, cv);
        } else {
            raw = qs;
        }
        uint8_t full[EVP_MAX_MD_SIZE];
        unsigned fl = 0;
        if (!HMAC(EVP_sha3_256(), rej_.data(), static_cast<int>(rej_.size()), ct.p, ct.n, full, &fl) || fl != 32)
            die("HMAC-SHA3-256 k_rej");
        const uint8_t m = ct_mask8(ct_nz(bad));
        const uint8_t nm = static_cast<uint8_t>(~m);
        for (size_t i = 0; i < 32; ++i) out[i] = static_cast<uint8_t>((raw[i] & nm) | (full[i] & m));
        wipe(full, sizeof(full));
        wipe(qs);
        wipe(xs);
        wipe(raw);
        return out;
    }

private:
    static SBytes combine(const SBytes &a, const SBytes &b, View ct) {
        H h;
        h.add("HYBRID-KEM-V1").add(a).add(b).add(ct);
        SBytes o(32, 0);
        h.fin_to(o.data());
        return o;
    }

    OQS_KEM *q_;
    bool hy_;
    SBytes rej_;
};

class Sig {
public:
    explicit Sig(const char *name) : s_(OQS_SIG_new(name)) {
        if (!s_) die("liboqs khong ho tro thuat toan chu ky yeu cau");
    }
    Sig(const Sig &) = delete;
    Sig &operator=(const Sig &) = delete;
    ~Sig() { OQS_SIG_free(s_); }

    size_t pk_len() const { return s_->length_public_key; }
    size_t sk_len() const { return s_->length_secret_key; }
    size_t max_sig() const { return s_->length_signature; }

    bool keypair(Bytes &pk, SBytes &sk) const {
        pk.assign(pk_len(), 0);
        sk.assign(sk_len(), 0);
        return OQS_SIG_keypair(s_, pk.data(), sk.data()) == OQS_SUCCESS;
    }

    bool sign(View msg, const SBytes &sk, Bytes &sg) const {
        if (sk.size() != sk_len()) return false;
        sg.assign(max_sig(), 0);
        size_t l = sg.size();
        bool ok = OQS_SIG_sign(s_, sg.data(), &l, msg.p, msg.n, sk.data()) == OQS_SUCCESS;
        if (l > sg.size()) return false;
        sg.resize(l);
        return ok;
    }

    bool verify(View msg, View sg, View pk) const {
        if (sg.n == 0 || sg.n > max_sig() || pk.n != pk_len()) return false;
        return OQS_SIG_verify(s_, msg.p, msg.n, sg.p, sg.n, pk.p) == OQS_SUCCESS;
    }

private:
    OQS_SIG *s_;
};

using Fp = std::array<uint8_t, FP_LEN>;

inline Fp fp_of(View pk) {
    H h;
    h.add(pk);
    Fp f{};
    h.fin_to(f.data());
    return f;
}

inline View fp_view(const Fp &f) { return View(f.data(), f.size()); }

constexpr uint8_t K_CA_PUB = 1;
constexpr uint8_t K_CA_SEC = 2;
constexpr uint8_t K_ID_SEC = 3;
constexpr uint8_t K_CERT = 4;
constexpr uint8_t K_KEM_SEC = 5;
constexpr uint8_t K_CRL = 6;
constexpr uint8_t K_STEK = 7;
constexpr uint8_t K_TICKET = 8;
constexpr size_t FILE_HDR = 10;

inline bool is_secret_kind(uint8_t k) {
    return k == K_CA_SEC || k == K_ID_SEC || k == K_KEM_SEC || k == K_STEK || k == K_TICKET;
}

inline bool fd_write_all(int fd, const uint8_t *p, size_t n) {
    while (n > 0) {
        ssize_t w = ::write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        p += w;
        n -= static_cast<size_t>(w);
    }
    return true;
}

inline bool mkdirs(const std::string &path) {
    std::string cur;
    for (size_t i = 0; i <= path.size(); ++i) {
        if (i == path.size() || path[i] == '/') {
            if (!cur.empty() && mkdir(cur.c_str(), 0755) != 0 && errno != EEXIST) return false;
        }
        if (i < path.size()) cur += path[i];
    }
    return true;
}

inline bool file_write(const std::string &path, uint8_t kind, uint8_t prof, View payload) {
    SBytes buf;
    app(buf, "PQC1");
    put_u8(buf, kind);
    put_u8(buf, prof);
    put_u32(buf, static_cast<uint32_t>(payload.n));
    app(buf, payload);
    std::string tmp = path + ".tmp";
    int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, is_secret_kind(kind) ? 0600 : 0644);
    if (fd < 0) return false;
    bool ok = fd_write_all(fd, buf.data(), buf.size()) && fsync(fd) == 0;
    ok = (close(fd) == 0) && ok;
    wipe(buf);
    if (!ok) {
        unlink(tmp.c_str());
        return false;
    }
    return rename(tmp.c_str(), path.c_str()) == 0;
}

inline bool file_read(const std::string &path, uint8_t kind, uint8_t prof, SBytes &out) {
    int fd = open(path.c_str(), O_RDONLY);
    if (fd < 0) return false;
    struct stat st {};
    if (fstat(fd, &st) != 0 || st.st_size < static_cast<off_t>(FILE_HDR) || st.st_size > (64 << 20)) {
        close(fd);
        return false;
    }
    if (is_secret_kind(kind) && (st.st_mode & 0077) != 0) {
        close(fd);
        log_event("error", "insecure_key_file", {{"path", path}});
        return false;
    }
    SBytes buf(static_cast<size_t>(st.st_size), 0);
    size_t got = 0;
    while (got < buf.size()) {
        ssize_t r = ::read(fd, buf.data() + got, buf.size() - got);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        got += static_cast<size_t>(r);
    }
    close(fd);
    if (got != buf.size() || std::memcmp(buf.data(), "PQC1", 4) != 0 || buf[4] != kind || buf[5] != prof) {
        wipe(buf);
        return false;
    }
    uint32_t len = (static_cast<uint32_t>(buf[6]) << 24) | (static_cast<uint32_t>(buf[7]) << 16) |
                   (static_cast<uint32_t>(buf[8]) << 8) | buf[9];
    if (static_cast<size_t>(len) != buf.size() - FILE_HDR) {
        wipe(buf);
        return false;
    }
    out.assign(buf.begin() + FILE_HDR, buf.end());
    wipe(buf);
    return true;
}

inline bool mtime_changed(const std::string &path, long &s, long &n) {
    struct stat st {};
    if (stat(path.c_str(), &st) != 0) return false;
    long ns = static_cast<long>(st.st_mtim.tv_sec);
    long nn = static_cast<long>(st.st_mtim.tv_nsec);
    if (ns == s && nn == n) return false;
    s = ns;
    n = nn;
    return true;
}

struct Cert {
    uint8_t role = 0;
    uint64_t epoch = 0;
    uint64_t not_after = 0;
    Bytes pkF;
    Bytes aux;
    Bytes sig;
};

inline Bytes cert_body(uint8_t prof, const Cert &c) {
    Bytes b;
    app(b, "PQC-CERT-V1");
    put_u8(b, prof);
    put_u8(b, c.role);
    put_u64(b, c.epoch);
    put_u64(b, c.not_after);
    put_u16(b, static_cast<uint16_t>(c.pkF.size()));
    app(b, c.pkF);
    put_u16(b, static_cast<uint16_t>(c.aux.size()));
    app(b, c.aux);
    return b;
}

inline Bytes cert_encode(const Cert &c) {
    Bytes b;
    put_u8(b, c.role);
    put_u64(b, c.epoch);
    put_u64(b, c.not_after);
    put_u16(b, static_cast<uint16_t>(c.pkF.size()));
    app(b, c.pkF);
    put_u16(b, static_cast<uint16_t>(c.aux.size()));
    app(b, c.aux);
    put_u16(b, static_cast<uint16_t>(c.sig.size()));
    app(b, c.sig);
    return b;
}

inline bool cert_decode(Reader &r, Cert &c) {
    uint16_t a = 0, x = 0, g = 0;
    const uint8_t *p = nullptr;
    if (!r.u8(c.role) || !r.u64(c.epoch) || !r.u64(c.not_after)) return false;
    if (!r.u16(a) || !r.take(a, p)) return false;
    c.pkF.assign(p, p + a);
    if (!r.u16(x) || !r.take(x, p)) return false;
    c.aux.assign(p, p + x);
    if (!r.u16(g) || !r.take(g, p)) return false;
    c.sig.assign(p, p + g);
    return true;
}

struct Crl {
    uint64_t ver = 0;
    uint64_t issued = 0;
    std::vector<Fp> fps;

    uint32_t revoked(const Fp &f) const {
        uint32_t r = 0;
        for (const Fp &e : fps) r |= ct_is_zero(static_cast<uint32_t>(CRYPTO_memcmp(e.data(), f.data(), FP_LEN)));
        return r;
    }
};

inline Bytes crl_body(uint8_t prof, const Crl &c) {
    Bytes b;
    app(b, "PQC-CRL-V1");
    put_u8(b, prof);
    put_u64(b, c.ver);
    put_u64(b, c.issued);
    put_u32(b, static_cast<uint32_t>(c.fps.size()));
    for (const Fp &f : c.fps) app(b, fp_view(f));
    return b;
}

inline bool crl_build(const Profile &P, const Sig &sig, const SBytes &ca_sk, const Crl &c, Bytes &payload) {
    Bytes body = crl_body(P.id, c);
    Bytes sg;
    if (!sig.sign(body, ca_sk, sg)) return false;
    payload.clear();
    put_u64(payload, c.ver);
    put_u64(payload, c.issued);
    put_u32(payload, static_cast<uint32_t>(c.fps.size()));
    for (const Fp &f : c.fps) app(payload, fp_view(f));
    put_u16(payload, static_cast<uint16_t>(sg.size()));
    app(payload, sg);
    return true;
}

inline std::shared_ptr<const Crl> crl_parse(View payload, const Profile &P, const Sig &sig, View ca_pk) {
    auto c = std::make_shared<Crl>();
    Reader r(payload);
    uint32_t cnt = 0;
    if (!r.u64(c->ver) || !r.u64(c->issued) || !r.u32(cnt)) return nullptr;
    if (cnt > (1u << 22) || static_cast<size_t>(cnt) * FP_LEN > r.left()) return nullptr;
    c->fps.resize(cnt);
    for (uint32_t i = 0; i < cnt; ++i) {
        const uint8_t *p = nullptr;
        if (!r.take(FP_LEN, p)) return nullptr;
        std::memcpy(c->fps[i].data(), p, FP_LEN);
    }
    uint16_t sl = 0;
    const uint8_t *sp = nullptr;
    if (!r.u16(sl) || !r.take(sl, sp) || r.left() != 0) return nullptr;
    Bytes body = crl_body(P.id, *c);
    if (!sig.verify(body, View(sp, sl), ca_pk)) return nullptr;
    return c;
}

class CrlStore {
public:
    bool init(const std::string &path, const Profile &P, const Sig &sig, View ca_pk) {
        path_ = path;
        P_ = &P;
        sig_ = &sig;
        ca_.assign(ca_pk.p, ca_pk.p + ca_pk.n);
        return load(true);
    }

    std::shared_ptr<const Crl> get() const {
        std::lock_guard<Mutex> g(m_);
        return c_;
    }

    void poll() {
        if (!mtime_changed(path_, ms_, mn_)) return;
        load(false);
    }

private:
    bool load(bool first) {
        SBytes raw;
        if (!file_read(path_, K_CRL, P_->id, raw)) {
            if (first) log_event("error", "crl_load_failed", {{"path", path_}});
            return false;
        }
        std::shared_ptr<const Crl> n = crl_parse(raw, *P_, *sig_, ca_);
        if (!n) {
            log_event("error", "crl_invalid_signature", {{"path", path_}});
            return false;
        }
        std::lock_guard<Mutex> g(m_);
        if (c_ && n->ver < c_->ver) {
            log_event("error", "crl_rollback_rejected", {{"have", num(c_->ver)}, {"got", num(n->ver)}});
            return false;
        }
        c_ = n;
        if (first) mtime_changed(path_, ms_, mn_);
        log_event("info", "crl_loaded",
                  {{"profile", num(P_->id)}, {"version", num(n->ver)}, {"entries", num(n->fps.size())}});
        return true;
    }

    std::string path_;
    const Profile *P_ = nullptr;
    const Sig *sig_ = nullptr;
    Bytes ca_;
    mutable Mutex m_;
    std::shared_ptr<const Crl> c_;
    long ms_ = 0;
    long mn_ = 0;
};

inline bool cert_verify(const Profile &P, const Sig &sig, View ca_pk, const Cert &c, uint8_t want_role,
                        size_t want_aux, uint64_t min_epoch, const Crl &crl) {
    if (c.role != want_role || c.pkF.size() != sig.pk_len() || c.aux.size() != want_aux) return false;
    Bytes body = cert_body(P.id, c);
    if (!sig.verify(body, c.sig, ca_pk)) return false;
    Fp f = fp_of(c.pkF);
    uint32_t revoked = crl.revoked(f);
    uint32_t stale = ct_lt_u64(c.epoch, min_epoch);
    uint32_t expired = ct_lt_u64(c.not_after, static_cast<uint64_t>(std::time(nullptr)));
    return (revoked | stale | expired) == 0;
}

struct Trust {
    Bytes ca_pk;
    Cert cert;
    Bytes cert_wire;
    SBytes skF;
    SBytes skK;
    Fp fp{};
};

inline bool trust_load(const std::string &dir, const Profile &P, uint8_t role, const Sig &sig, const Kem &kem,
                       Trust &t) {
    SBytes raw;
    if (!file_read(dir + "/ca.pub", K_CA_PUB, P.id, raw)) return false;
    t.ca_pk.assign(raw.begin(), raw.end());
    if (!file_read(dir + "/id.sk", K_ID_SEC, P.id, t.skF)) return false;
    if (!file_read(dir + "/id.crt", K_CERT, P.id, raw)) return false;
    Reader r(raw);
    if (!cert_decode(r, t.cert) || r.left() != 0) return false;
    size_t want_aux = role == ROLE_SERVER ? kem.pk_len() : 0;
    if (t.cert.role != role || t.cert.pkF.size() != sig.pk_len() || t.cert.aux.size() != want_aux) return false;
    Bytes body = cert_body(P.id, t.cert);
    if (!sig.verify(body, t.cert.sig, t.ca_pk)) return false;
    if (role == ROLE_SERVER) {
        if (!file_read(dir + "/kem.sk", K_KEM_SEC, P.id, t.skK) || t.skK.size() != kem.sk_len()) return false;
    }
    Bytes probe;
    Bytes msg = {'P', 'Q', 'C', '-', 'S', 'E', 'L', 'F'};
    if (!sig.sign(msg, t.skF, probe) || !sig.verify(msg, probe, t.cert.pkF)) return false;
    t.cert_wire = cert_encode(t.cert);
    t.fp = fp_of(t.cert.pkF);
    return true;
}

struct StekEntry {
    uint32_t id = 0;
    SBytes key;
};

using StekList = std::vector<StekEntry>;

class StekStore {
public:
    bool init(const std::string &path) {
        path_ = path;
        return load(true);
    }

    void poll() {
        if (!mtime_changed(path_, ms_, mn_)) return;
        load(false);
    }

    bool seal(const Profile &P, View plain, Bytes &out) const {
        std::shared_ptr<const StekList> l = list();
        if (!l || l->empty()) return false;
        const StekEntry &e = (*l)[0];
        uint8_t iv[IV_LEN];
        if (RAND_bytes(iv, sizeof(iv)) != 1) return false;
        Bytes aad = ticket_aad(P);
        Bytes ct(plain.n, 0);
        uint8_t tag[TAG_LEN];
        if (!aead_run(P, true, e.key.data(), iv, aad, plain.p, plain.n, ct.data(), tag)) return false;
        out.clear();
        put_u32(out, e.id);
        app(out, View(iv, sizeof(iv)));
        app(out, View(tag, sizeof(tag)));
        app(out, ct);
        return true;
    }

    bool open(const Profile &P, View t, SBytes &plain) const {
        std::shared_ptr<const StekList> l = list();
        if (!l) return false;
        Reader r(t);
        uint32_t id = 0;
        const uint8_t *iv = nullptr, *tag = nullptr;
        if (!r.u32(id) || !r.take(IV_LEN, iv) || !r.take(TAG_LEN, tag) || r.left() == 0) return false;
        Bytes aad = ticket_aad(P);
        for (const StekEntry &e : *l)
            if (e.id == id) return aead_open(P, e.key.data(), iv, aad, View(r.cur(), r.left()), tag, plain);
        return false;
    }

private:
    static Bytes ticket_aad(const Profile &P) {
        Bytes a;
        app(a, "PQC-TICKET");
        put_u8(a, P.id);
        return a;
    }

    std::shared_ptr<const StekList> list() const {
        std::lock_guard<Mutex> g(m_);
        return l_;
    }

    bool load(bool first) {
        SBytes raw;
        if (!file_read(path_, K_STEK, 0, raw) || raw.empty()) {
            if (first) log_event("warn", "stek_missing", {{"path", path_}});
            return false;
        }
        auto n = std::make_shared<StekList>();
        Reader r(raw);
        uint8_t cnt = 0;
        if (!r.u8(cnt)) return false;
        for (uint8_t i = 0; i < cnt; ++i) {
            StekEntry e;
            const uint8_t *kp = nullptr;
            if (!r.u32(e.id) || !r.take(AEAD_KEY_LEN, kp)) return false;
            e.key.assign(kp, kp + AEAD_KEY_LEN);
            n->push_back(std::move(e));
        }
        std::lock_guard<Mutex> g(m_);
        l_ = n;
        if (first) mtime_changed(path_, ms_, mn_);
        log_event("info", "stek_loaded", {{"keys", num(n->size())}});
        return true;
    }

    std::string path_;
    mutable Mutex m_;
    std::shared_ptr<const StekList> l_;
    long ms_ = 0;
    long mn_ = 0;
};

inline Fp endpoint_hash(const std::string &host, const std::string &port) {
    H h;
    h.add("PQC-ENDPOINT").add(host.c_str()).add(":").add(port.c_str());
    Fp f{};
    h.fin_to(f.data());
    return f;
}

struct ClientTicket {
    uint64_t expiry = 0;
    Fp ep{};
    SBytes psk;
    Bytes ticket;
};

inline bool ticket_save(const std::string &path, uint8_t prof, const ClientTicket &t) {
    SBytes b;
    put_u64(b, t.expiry);
    app(b, fp_view(t.ep));
    put_u16(b, static_cast<uint16_t>(t.psk.size()));
    app(b, t.psk);
    put_u16(b, static_cast<uint16_t>(t.ticket.size()));
    app(b, t.ticket);
    bool ok = file_write(path, K_TICKET, prof, b);
    wipe(b);
    return ok;
}

inline bool ticket_load(const std::string &path, uint8_t prof, ClientTicket &t) {
    SBytes raw;
    if (!file_read(path, K_TICKET, prof, raw)) return false;
    Reader r(raw);
    const uint8_t *p = nullptr;
    uint16_t pl = 0, tl = 0;
    if (!r.u64(t.expiry) || !r.take(FP_LEN, p)) return false;
    std::memcpy(t.ep.data(), p, FP_LEN);
    if (!r.u16(pl) || !r.take(pl, p)) return false;
    t.psk.assign(p, p + pl);
    if (!r.u16(tl) || !r.take(tl, p) || r.left() != 0) return false;
    t.ticket.assign(p, p + tl);
    wipe(raw);
    return true;
}

inline uint64_t time_bucket() { return static_cast<uint64_t>(std::time(nullptr)) / 60; }

inline Bytes cookie_compute(View secret, const sockaddr_in &peer, uint8_t prof, View nC, uint64_t bucket) {
    Bytes m;
    app(m, View(reinterpret_cast<const uint8_t *>(&peer.sin_addr.s_addr), 4));
    app(m, View(reinterpret_cast<const uint8_t *>(&peer.sin_port), 2));
    put_u8(m, prof);
    app(m, nC);
    put_u64(m, bucket);
    return hmac_vec(EVP_sha256(), secret, m);
}

inline bool cookie_valid(View secret, const sockaddr_in &peer, uint8_t prof, View nC, View ck) {
    if (ck.n != COOKIE_LEN || nC.n != NONCE_LEN) return false;
    uint64_t b = time_bucket();
    Bytes c0 = cookie_compute(secret, peer, prof, nC, b);
    Bytes c1 = cookie_compute(secret, peer, prof, nC, b - 1);
    uint32_t d0 = static_cast<uint32_t>(CRYPTO_memcmp(c0.data(), ck.p, COOKIE_LEN));
    uint32_t d1 = static_cast<uint32_t>(CRYPTO_memcmp(c1.data(), ck.p, COOKIE_LEN));
    return (ct_is_zero(d0) | ct_is_zero(d1)) != 0;
}

inline Bytes build_c1(uint8_t prof, View certS, View certC, View pkE, View ctA, View nC) {
    Bytes m;
    app(m, "AKE-C1");
    put_u8(m, prof);
    put_u32(m, static_cast<uint32_t>(certS.n));
    app(m, certS);
    put_u32(m, static_cast<uint32_t>(certC.n));
    app(m, certC);
    app(m, pkE);
    app(m, ctA);
    app(m, nC);
    return m;
}

inline Bytes transcript(uint8_t prof, View c1, View sigC, View ctE, View nS) {
    H h;
    uint32_t l = htonl(static_cast<uint32_t>(sigC.n));
    h.add("AKE-TRANSCRIPT").add(&prof, 1).add(c1).add(&l, 4).add(sigC).add(ctE).add(nS);
    return h.fin();
}

inline Bytes s2_message(View th) {
    Bytes m;
    app(m, "AKE-S2");
    app(m, th);
    return m;
}

inline SBytes finish(const Profile &P, const SBytes &kA, const SBytes &kE, View sigC, View sigS, View th, View nC,
                     View nS) {
    SBytes kR(32, 0);
    timed("Ratchet: K_ratchet (SHA3-256)", [&] {
        H h;
        h.add("RATCHET-BIND-V2").add(sigC).add(sigS).add(th);
        h.fin_to(kR.data());
        return 0;
    });
    SBytes ikm;
    app(ikm, kA);
    app(ikm, kE);
    app(ikm, kR);
    app(ikm, th);
    Bytes salt;
    app(salt, nC);
    app(salt, nS);
    Bytes info = info_for(P, "PQC-AKE-SESSION-KEY-V2");
    SBytes key(md_len(P), 0);
    bool ok = timed(std::string(P.kdf_name) + " (EVP_PKEY_derive)",
                    [&] { return hkdf_ex(P.md(), ikm, salt, info, key.data(), key.size(), false); });
    wipe(ikm);
    wipe(kR);
    if (!ok) fail("HKDF that bai");
    return key;
}

inline SBytes derive_res_psk(const Profile &P, View master) {
    SBytes o(md_len(P), 0);
    Bytes i = info_for(P, "RESUMPTION-PSK");
    if (!hkdf_expand(P.md(), master, i, o.data(), o.size())) fail("HKDF resumption PSK that bai");
    return o;
}

inline Bytes binder_key(const Profile &P, View psk) {
    Bytes o(32, 0);
    Bytes i = info_for(P, "RES-BINDER");
    if (!hkdf_expand(P.md(), psk, i, o.data(), o.size())) fail("HKDF binder that bai");
    return o;
}

inline Bytes resume_binder(const Profile &P, View psk, View nC, View ticket) {
    Bytes bk = binder_key(P, psk);
    Bytes m;
    app(m, "RESUME-C");
    put_u8(m, P.id);
    app(m, nC);
    put_u16(m, static_cast<uint16_t>(ticket.n));
    app(m, ticket);
    Bytes r = hmac_vec(EVP_sha256(), bk, m);
    wipe(bk);
    return r;
}

inline Bytes resume_finished(const Profile &P, View psk, View nC, View nS, View binder) {
    Bytes bk = binder_key(P, psk);
    Bytes m;
    app(m, "RESUME-S");
    put_u8(m, P.id);
    app(m, nC);
    app(m, nS);
    app(m, binder);
    Bytes r = hmac_vec(EVP_sha256(), bk, m);
    wipe(bk);
    return r;
}

inline SBytes resume_master(const Profile &P, View psk, View nC, View nS) {
    Bytes salt;
    app(salt, nC);
    app(salt, nS);
    Bytes info = info_for(P, "PQC-AKE-RESUME-V1");
    SBytes key(md_len(P), 0);
    if (!hkdf_ex(P.md(), psk, salt, info, key.data(), key.size(), false)) fail("HKDF resume that bai");
    return key;
}

inline bool ticket_issue(const Profile &P, const StekStore &st, View psk, const Fp &fpC, uint64_t epochC,
                         uint64_t life, uint64_t &expiry, Bytes &out) {
    SBytes pl;
    uint64_t now = static_cast<uint64_t>(std::time(nullptr));
    expiry = now + life;
    put_u8(pl, 1);
    put_u8(pl, P.id);
    put_u64(pl, now);
    put_u64(pl, expiry);
    put_u64(pl, epochC);
    app(pl, fp_view(fpC));
    app(pl, psk);
    bool ok = st.seal(P, pl, out);
    wipe(pl);
    return ok;
}

struct TicketInfo {
    uint64_t expiry = 0;
    uint64_t epoch = 0;
    Fp fp{};
    SBytes psk;
};

inline bool ticket_parse(const Profile &P, const StekStore &st, View ticket, TicketInfo &ti) {
    SBytes pl;
    if (!st.open(P, ticket, pl)) return false;
    Reader r(pl);
    uint8_t v = 0, pid = 0;
    uint64_t issued = 0;
    const uint8_t *p = nullptr;
    bool ok = r.u8(v) && r.u8(pid) && v == 1 && pid == P.id && r.u64(issued) && r.u64(ti.expiry) &&
              r.u64(ti.epoch) && r.take(FP_LEN, p);
    if (ok) {
        std::memcpy(ti.fp.data(), p, FP_LEN);
        ok = r.take(md_len(P), p) && r.left() == 0;
    }
    if (ok) ti.psk.assign(p, p + md_len(P));
    wipe(pl);
    return ok;
}

struct Dir {
    SBytes rk;
    SBytes ck;
    uint32_t n = 0;
};

struct OwnKey {
    uint32_t epoch = NO_EPOCH;
    SBytes sk;
};

struct SkippedKey {
    uint64_t age;
    uint32_t epoch;
    uint32_t n;
    uint8_t used;
    uint8_t sid[SID_LEN];
    uint8_t mk[AEAD_KEY_LEN + IV_LEN];
};

enum WinState { WIN_FRESH = 0, WIN_LATE = 1, WIN_REJECT = 2 };

struct ReplayWin {
    static constexpr size_t WORDS = REPLAY_MAX / 64;
    uint64_t bits[WORDS] = {0, 0, 0, 0};
    uint32_t hi = 0;

    void reset() {
        std::memset(bits, 0, sizeof(bits));
        hi = 0;
    }

    static void shl(uint64_t *b, uint32_t s) {
        if (s >= WORDS * 64) {
            std::memset(b, 0, WORDS * sizeof(uint64_t));
            return;
        }
        size_t ws = s / 64, bs = s % 64;
        for (size_t i = WORDS; i-- > 0;) {
            uint64_t v = 0;
            if (i >= ws) {
                v = b[i - ws] << bs;
                if (bs && i > ws) v |= b[i - ws - 1] >> (64 - bs);
            }
            b[i] = v;
        }
    }

    WinState check(uint32_t n, uint32_t W) const {
        if (n >= hi) return (n - hi < W) ? WIN_FRESH : WIN_REJECT;
        uint32_t d = hi - 1 - n;
        if (d >= W) return WIN_REJECT;
        return ((bits[d / 64] >> (d % 64)) & 1u) ? WIN_REJECT : WIN_LATE;
    }

    void mark(uint32_t n) {
        if (n >= hi) {
            shl(bits, n + 1 - hi);
            bits[0] |= 1u;
            hi = n + 1;
        } else {
            uint32_t d = hi - 1 - n;
            bits[d / 64] |= (1ull << (d % 64));
        }
    }
};

struct Session {
    const Profile *P = nullptr;
    const Kem *kem = nullptr;

    Mutex tx_mu;
    Mutex rx_mu;
    Mutex sh_mu;

    Dir tx;
    uint32_t tx_epoch = 0;
    uint32_t tx_pn = 0;
    uint32_t since_step = 0;
    uint32_t used_peer_e = NO_EPOCH;
    bool offer_sent = false;
    Bytes ext_cache;
    uint32_t ext_left = 0;
    uint64_t seq_tx = 0;
    SBytes tx_pt;
    Bytes tx_rec;

    Dir rx;
    uint32_t rx_epoch = 0;
    ReplayWin win;
    uint64_t seq_rx = 0;
    std::vector<SkippedKey, SecAlloc<SkippedKey>> skipped;
    uint64_t skip_age = 0;

    std::array<OwnKey, MAX_OWN_KEYS> own;
    uint32_t my_e = NO_EPOCH;
    Bytes peer_pk;
    uint32_t peer_e = NO_EPOCH;

    std::atomic<uint32_t> peer_ack{0};
    std::atomic<uint32_t> rx_pub{0};
};

inline void derive_dir(const Profile &P, View master, const char *rk_l, const char *ck_l, Dir &d) {
    size_t L = md_len(P);
    d.rk.assign(L, 0);
    d.ck.assign(L, 0);
    d.n = 0;
    Bytes i1 = info_for(P, rk_l);
    Bytes i2 = info_for(P, ck_l);
    if (!hkdf_expand(P.md(), master, i1, d.rk.data(), L) || !hkdf_expand(P.md(), master, i2, d.ck.data(), L))
        fail("HKDF-Expand khoi tao ratchet that bai");
}

inline void session_init(Session &s, const Profile &P, const Kem &kem, View master, bool is_client, SBytes own_sk,
                         Bytes peer_pk) {
    Dir c2s, s2c;
    derive_dir(P, master, "C2S-RK", "C2S-CK", c2s);
    derive_dir(P, master, "S2C-RK", "S2C-CK", s2c);
    s.P = &P;
    s.kem = &kem;
    s.tx = std::move(is_client ? c2s : s2c);
    s.rx = std::move(is_client ? s2c : c2s);
    s.skipped.assign(P.skip_cap, SkippedKey{});
    s.tx_pt.reserve(MAX_PLAIN);
    s.tx_rec.reserve(HDR_LEN + 8 + kem.pk_len() + kem.ct_len() + TAG_LEN + 256);
    if (!own_sk.empty()) {
        s.own[0].epoch = 0;
        s.own[0].sk = std::move(own_sk);
        s.my_e = 0;
    }
    if (!peer_pk.empty()) {
        s.peer_pk = std::move(peer_pk);
        s.peer_e = 0;
    }
}

inline void session_wipe(Session &s) {
    wipe(s.tx.rk);
    wipe(s.tx.ck);
    wipe(s.rx.rk);
    wipe(s.rx.ck);
    wipe(s.tx_pt);
    for (OwnKey &k : s.own) wipe(k.sk);
    if (!s.skipped.empty()) wipe(s.skipped.data(), s.skipped.size() * sizeof(SkippedKey));
}

struct MsgKeys {
    uint8_t sid[SID_LEN];
    SBytes mk;
    SBytes ck_next;
    MsgKeys() { std::memset(sid, 0, sizeof(sid)); }
    ~MsgKeys() { wipe(sid, sizeof(sid)); }
};

inline void msg_keys(const Profile &P, const SBytes &ck, MsgKeys &k) {
    static const uint8_t sid_info[6] = {'Z', 'K', '-', 'S', 'I', 'D'};
    k.mk.assign(AEAD_KEY_LEN + IV_LEN, 0);
    k.ck_next.assign(md_len(P), 0);
    Bytes imk = info_for(P, "MSG-KEY");
    Bytes ick = info_for(P, "CHAIN-NEXT");
    if (!hkdf_expand(P.md(), ck, View(sid_info, sizeof(sid_info)), k.sid, SID_LEN) ||
        !hkdf_expand(P.md(), ck, imk, k.mk.data(), k.mk.size()) ||
        !hkdf_expand(P.md(), ck, ick, k.ck_next.data(), k.ck_next.size()))
        fail("HKDF-Expand ratchet doi xung that bai");
}

inline void root_step(const Profile &P, Dir &d, View ss) {
    size_t L = md_len(P);
    SBytes out(2 * L, 0);
    Bytes info = info_for(P, "KEM-RATCHET");
    if (!hkdf_ex(P.md(), ss, d.rk, info, out.data(), out.size(), false)) fail("HKDF ratchet KEM that bai");
    d.rk.assign(out.begin(), out.begin() + static_cast<std::ptrdiff_t>(L));
    d.ck.assign(out.begin() + static_cast<std::ptrdiff_t>(L), out.end());
    d.n = 0;
    wipe(out);
}

inline void skip_put(Session &s, const SkippedKey &src) {
    SkippedKey *slot = nullptr;
    SkippedKey *oldest = nullptr;
    for (SkippedKey &e : s.skipped) {
        if (!e.used) {
            slot = &e;
            break;
        }
        if (!oldest || e.age < oldest->age) oldest = &e;
    }
    if (!slot) slot = oldest;
    if (!slot) return;
    wipe(slot, sizeof(SkippedKey));
    *slot = src;
    slot->used = 1;
    slot->age = ++s.skip_age;
}

inline SkippedKey *skip_find(Session &s, uint32_t epoch, uint32_t n) {
    for (SkippedKey &e : s.skipped)
        if (e.used && e.epoch == epoch && e.n == n) return &e;
    return nullptr;
}

inline SkippedKey skip_make(uint32_t epoch, uint32_t n, const MsgKeys &k) {
    SkippedKey e;
    std::memset(&e, 0, sizeof(e));
    e.epoch = epoch;
    e.n = n;
    e.used = 1;
    std::memcpy(e.sid, k.sid, SID_LEN);
    std::memcpy(e.mk, k.mk.data(), sizeof(e.mk));
    return e;
}

inline void own_install(Session &s, uint32_t epoch, SBytes sk) {
    OwnKey *slot = nullptr;
    for (OwnKey &k : s.own)
        if (k.epoch == NO_EPOCH) {
            slot = &k;
            break;
        }
    if (!slot) {
        slot = &s.own[0];
        for (OwnKey &k : s.own)
            if (k.epoch < slot->epoch) slot = &k;
        wipe(slot->sk);
    }
    slot->epoch = epoch;
    slot->sk = std::move(sk);
}

inline OwnKey *own_find(Session &s, uint32_t epoch) {
    for (OwnKey &k : s.own)
        if (k.epoch != NO_EPOCH && k.epoch == epoch) return &k;
    return nullptr;
}

inline void own_prune_below(Session &s, uint32_t epoch) {
    for (OwnKey &k : s.own)
        if (k.epoch != NO_EPOCH && k.epoch < epoch) {
            wipe(k.sk);
            k.sk.clear();
            k.epoch = NO_EPOCH;
        }
}

inline bool send_msg(int fd, Session &s, const char *role, uint8_t kind, View data) {
    const Profile &P = *s.P;
    if (data.n + 1 > MAX_PLAIN) return false;
    std::lock_guard<Mutex> tg(s.tx_mu);

    uint8_t mode = 0;
    uint32_t target = NO_EPOCH, new_e = 0;
    Bytes peer_copy;
    {
        std::lock_guard<Mutex> sg(s.sh_mu);
        bool due;
        if (s.peer_e == NO_EPOCH)
            due = !s.offer_sent || (!P.full_dr && P.kem_interval && s.since_step >= P.kem_interval);
        else if (P.full_dr)
            due = s.peer_e != s.used_peer_e;
        else
            due = s.since_step >= P.kem_interval;
        if (due) {
            mode = s.peer_e == NO_EPOCH ? 2 : 1;
            if (mode == 1) {
                peer_copy = s.peer_pk;
                target = s.peer_e;
            }
            new_e = s.my_e == NO_EPOCH ? 0 : s.my_e + 1;
        }
    }

    Bytes new_pk, kct;
    SBytes new_sk, ss;
    if (mode) {
        bool ok = timed("Ratchet KEM: KeyGen + Encaps (TX)", [&] {
            bool a = s.kem->keypair(new_pk, new_sk);
            if (mode == 1) a = a && s.kem->encaps(peer_copy, kct, ss);
            return a;
        });
        if (!ok) return false;
    }

    uint32_t e = s.tx_epoch, n = s.tx.n, pn = s.tx_pn;
    SBytes step_rk, step_ck;
    const SBytes *ckp = &s.tx.ck;
    if (mode == 1) {
        Dir t = s.tx;
        root_step(P, t, ss);
        step_rk = t.rk;
        step_ck = t.ck;
        pn = s.tx.n;
        e = s.tx_epoch + 1;
        n = 0;
        ckp = &step_ck;
    }

    uint8_t type = T_DATA;
    Bytes ext;
    if (mode == 1) {
        type = T_DATA_STEP;
        put_u32(ext, target);
        put_u32(ext, new_e);
        app(ext, new_pk);
        app(ext, kct);
    } else if (mode == 2) {
        type = T_DATA_OFFER;
        put_u32(ext, new_e);
        app(ext, new_pk);
    } else if (s.ext_left > 0 && s.tx_epoch > 0 && !s.ext_cache.empty() && s.peer_ack.load() < s.tx_epoch) {
        type = T_DATA_STEP;
        ext = s.ext_cache;
    }

    MsgKeys k;
    timed("Ratchet doi xung: HKDF-Expand (TX)", [&] {
        msg_keys(P, *ckp, k);
        return 0;
    });

    s.tx_pt.clear();
    put_u8(s.tx_pt, kind);
    app(s.tx_pt, data);

    Bytes &rec = s.tx_rec;
    rec.clear();
    put_u8(rec, WIRE_VER);
    put_u8(rec, type);
    put_u32(rec, e);
    put_u32(rec, n);
    put_u32(rec, pn);
    put_u32(rec, s.rx_pub.load());
    app(rec, View(k.sid, SID_LEN));
    put_u16(rec, static_cast<uint16_t>(s.tx_pt.size()));
    app(rec, ext);
    size_t aad_len = rec.size();
    rec.resize(aad_len + TAG_LEN + s.tx_pt.size());
    bool ok = timed(std::string("AEAD ") + P.aead_name + " seal (TX)", [&] {
        return aead_run(P, true, k.mk.data(), k.mk.data() + AEAD_KEY_LEN, View(rec.data(), aad_len),
                        s.tx_pt.data(), s.tx_pt.size(), rec.data() + aad_len + TAG_LEN, rec.data() + aad_len);
    });
    if (!ok) {
        wipe(s.tx_pt);
        return false;
    }
    if (!write_all(fd, rec.data(), rec.size())) {
        wipe(s.tx_pt);
        return false;
    }

    s.tx.ck = std::move(k.ck_next);
    s.tx.n = n + 1;
    if (mode == 1) {
        s.tx.rk = std::move(step_rk);
        s.tx_epoch = e;
        s.tx_pn = pn;
        s.ext_cache = ext;
        s.ext_left = STEP_REPEAT - 1;
    } else if (type == T_DATA_STEP && s.ext_left > 0) {
        s.ext_left--;
    }
    if (mode) {
        std::lock_guard<Mutex> sg(s.sh_mu);
        own_install(s, new_e, std::move(new_sk));
        s.my_e = new_e;
        if (mode == 1)
            s.used_peer_e = target;
        else
            s.offer_sent = true;
        s.since_step = 0;
    } else {
        s.since_step++;
    }
    s.seq_tx++;

    if (g_log_msgs.load())
        log_event("info", "tx",
                  {{"role", role},
                   {"seq", num(s.seq_tx)},
                   {"sid", hex(View(k.sid, SID_LEN))},
                   {"tag", hex(View(rec.data() + aad_len, TAG_LEN))},
                   {"len", num(s.tx_pt.size())},
                   {"epoch", num(e)},
                   {"n", num(n)},
                   {"ratchet", mode == 1 ? "step" : (mode == 2 ? "offer" : (type == T_DATA_STEP ? "repeat" : "none"))}});
    wipe(s.tx_pt);
    wipe(ss);
    return true;
}

inline bool recv_msg(int fd, Session &s, const char *role, uint8_t &kind_out, Bytes &out) {
    const Profile &P = *s.P;
    uint8_t hdr[HDR_LEN];
    if (!read_all(fd, hdr, HDR_LEN)) return false;
    if (hdr[0] != WIRE_VER) return false;
    uint8_t type = hdr[1];
    Reader hr(View(hdr + 2, HDR_LEN - 2));
    uint32_t e = 0, n = 0, pn = 0, ack = 0;
    uint16_t len = 0;
    const uint8_t *sidp = nullptr;
    if (!hr.u32(e) || !hr.u32(n) || !hr.u32(pn) || !hr.u32(ack) || !hr.take(SID_LEN, sidp) || !hr.u16(len))
        return false;
    if (len == 0 || len > MAX_PLAIN) return false;

    size_t ext_len = 0;
    if (type == T_DATA_STEP)
        ext_len = 8 + s.kem->pk_len() + s.kem->ct_len();
    else if (type == T_DATA_OFFER)
        ext_len = 4 + s.kem->pk_len();
    else if (type != T_DATA)
        return false;

    Bytes aad(HDR_LEN + ext_len, 0);
    std::memcpy(aad.data(), hdr, HDR_LEN);
    if (ext_len && !read_all(fd, aad.data() + HDR_LEN, ext_len)) return false;
    Bytes body(TAG_LEN + len, 0);
    if (!read_all(fd, body.data(), body.size())) return false;

    uint32_t ext_target = NO_EPOCH, ext_pke = 0;
    const uint8_t *ext_pk = nullptr, *ext_ct = nullptr;
    if (type == T_DATA_STEP) {
        Reader xr(View(aad.data() + HDR_LEN, ext_len));
        if (!xr.u32(ext_target) || !xr.u32(ext_pke) || !xr.take(s.kem->pk_len(), ext_pk) ||
            !xr.take(s.kem->ct_len(), ext_ct))
            return false;
    } else if (type == T_DATA_OFFER) {
        Reader xr(View(aad.data() + HDR_LEN, ext_len));
        if (!xr.u32(ext_pke) || !xr.take(s.kem->pk_len(), ext_pk)) return false;
    }

    std::lock_guard<Mutex> rg(s.rx_mu);

    int path;
    if (e == s.rx_epoch) {
        WinState w = s.win.check(n, P.window);
        if (w == WIN_REJECT) return false;
        path = (w == WIN_FRESH) ? 0 : 1;
    } else if (e < s.rx_epoch) {
        path = 1;
    } else if (e == s.rx_epoch + 1 && type == T_DATA_STEP) {
        path = 2;
    } else {
        return false;
    }

    MsgKeys k;
    SBytes new_ck, new_rk;
    std::vector<SkippedKey, SecAlloc<SkippedKey>> pend;
    SkippedKey *hit = nullptr;
    SBytes ss;

    if (path == 1) {
        hit = skip_find(s, e, n);
        if (!hit) return false;
        k.mk.assign(hit->mk, hit->mk + sizeof(hit->mk));
        std::memcpy(k.sid, hit->sid, SID_LEN);
    } else if (path == 0) {
        timed("Ratchet doi xung: HKDF-Expand (RX)", [&] {
            SBytes ck = s.rx.ck;
            for (uint32_t i = s.win.hi; i < n; ++i) {
                MsgKeys t;
                msg_keys(P, ck, t);
                pend.push_back(skip_make(e, i, t));
                ck = t.ck_next;
            }
            msg_keys(P, ck, k);
            new_ck = k.ck_next;
            return 0;
        });
    } else {
        if (pn < s.win.hi || pn - s.win.hi >= P.window || n >= P.window) return false;
        {
            std::lock_guard<Mutex> sg(s.sh_mu);
            OwnKey *ok_ = own_find(s, ext_target);
            if (!ok_) return false;
            View cv(ext_ct, s.kem->ct_len());
            ss = timed("Ratchet KEM: Decaps + implicit rejection (RX)",
                       [&] { return s.kem->decaps(cv, ok_->sk); });
        }
        Dir t = s.rx;
        root_step(P, t, ss);
        timed("Ratchet doi xung: HKDF-Expand (RX)", [&] {
            SBytes ock = s.rx.ck;
            for (uint32_t i = s.win.hi; i < pn; ++i) {
                MsgKeys q;
                msg_keys(P, ock, q);
                pend.push_back(skip_make(s.rx_epoch, i, q));
                ock = q.ck_next;
            }
            SBytes ck = t.ck;
            for (uint32_t i = 0; i < n; ++i) {
                MsgKeys q;
                msg_keys(P, ck, q);
                pend.push_back(skip_make(e, i, q));
                ck = q.ck_next;
            }
            msg_keys(P, ck, k);
            new_ck = k.ck_next;
            return 0;
        });
        new_rk = t.rk;
    }

    if (CRYPTO_memcmp(k.sid, sidp, SID_LEN) != 0) return false;

    SBytes pt;
    bool ok = timed(std::string("AEAD ") + P.aead_name + " open (RX)", [&] {
        return aead_open(P, k.mk.data(), k.mk.data() + AEAD_KEY_LEN, View(aad.data(), aad.size()),
                         View(body.data() + TAG_LEN, len), body.data(), pt);
    });
    if (!ok) {
        wipe(ss);
        return false;
    }
    if (pt.empty() || pt[0] > KIND_TICKET) {
        wipe(pt);
        wipe(ss);
        return false;
    }

    for (const SkippedKey &sk : pend) skip_put(s, sk);
    if (path == 1) {
        wipe(hit, sizeof(SkippedKey));
        if (e == s.rx_epoch) s.win.mark(n);
    } else if (path == 0) {
        s.rx.ck = std::move(new_ck);
        s.win.mark(n);
    } else {
        s.rx.rk = std::move(new_rk);
        s.rx.ck = std::move(new_ck);
        s.rx_epoch = e;
        s.win.reset();
        s.win.mark(n);
        s.rx_pub.store(e);
        std::lock_guard<Mutex> sg(s.sh_mu);
        s.peer_pk.assign(ext_pk, ext_pk + s.kem->pk_len());
        s.peer_e = ext_pke;
        own_prune_below(s, ext_target);
    }
    if (type == T_DATA_OFFER) {
        std::lock_guard<Mutex> sg(s.sh_mu);
        if (s.peer_e == NO_EPOCH || ext_pke > s.peer_e) {
            s.peer_pk.assign(ext_pk, ext_pk + s.kem->pk_len());
            s.peer_e = ext_pke;
        }
    }
    uint32_t cur = s.peer_ack.load();
    while (ack > cur && !s.peer_ack.compare_exchange_weak(cur, ack)) {
    }
    s.seq_rx++;

    kind_out = pt[0];
    out.assign(pt.begin() + 1, pt.end());
    if (g_log_msgs.load())
        log_event("info", "rx",
                  {{"role", role},
                   {"seq", num(s.seq_rx)},
                   {"sid", hex(View(k.sid, SID_LEN))},
                   {"tag", hex(View(body.data(), TAG_LEN))},
                   {"len", num(len)},
                   {"epoch", num(e)},
                   {"n", num(n)},
                   {"path", path == 0 ? "in_order" : (path == 1 ? "late" : "ratchet_step")}});
    wipe(pt);
    wipe(ss);
    return true;
}

}
